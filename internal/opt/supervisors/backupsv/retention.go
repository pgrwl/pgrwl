package backupsv

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pglogrepl"

	"github.com/pgrwl/pgrwl/config"
	"github.com/pgrwl/pgrwl/internal/core/conv"
	"github.com/pgrwl/pgrwl/internal/core/xlog"
	"github.com/pgrwl/pgrwl/internal/opt/basebackup/backupdto"
	"github.com/pgrwl/pgrwl/internal/opt/metrics/backupmetrics"
	"github.com/pgrwl/pgrwl/internal/opt/metrics/receivemetrics"
)

// Recovery-window retention (Barman-like):
//
//   - The anchor is the newest successful backup that started at or before
//     now - recovery_window. If every backup is newer, the oldest one is the
//     anchor. The anchor moves earlier so that at least keep_last backups stay.
//   - Backups that started before the anchor are deleted.
//   - WAL before the anchor's first WAL segment is deleted.
//
// Only backups with a readable manifest count as successful. Others are never
// deleted by retention.

type backupInfo struct {
	id        string
	path      string // as listed in storage, passed to DeleteDir
	startedAt time.Time
	firstWAL  string // first WAL segment needed to restore this backup
	bytes     int64
}

// ApplyRetention deletes base backups and WAL outside the recovery window.
// It does nothing when retention is disabled.
func ApplyRetention(ctx context.Context, opts *BackupSupervisorOpts) error {
	r := opts.Cfg.Retention
	if !r.Enable {
		return nil
	}
	if r.Type != config.RetentionTypeRecoveryWindow {
		return fmt.Errorf("unsupported retention type %q: only %q is supported", r.Type, config.RetentionTypeRecoveryWindow)
	}
	l := slog.With(slog.String("component", "retention"))

	backups, err := loadBackups(ctx, opts, l)
	if err != nil {
		return err
	}
	if len(backups) == 0 {
		l.Warn("retention skipped", slog.String("cause", "no successful backups with readable manifests"))
		return nil
	}

	keepLast := 1
	if r.KeepLast != nil {
		keepLast = *r.KeepLast
	}
	anchor, toDelete := planRetention(backups, r.KeepDurationParsed, keepLast, time.Now().UTC())

	l.Info("retention plan",
		slog.Duration("recovery_window", r.KeepDurationParsed),
		slog.Int("keep_last", keepLast),
		slog.String("anchor_backup", anchor.id),
		slog.String("keep_wal_from", anchor.firstWAL),
		slog.Int("backups", len(backups)),
		slog.Int("delete_backups", len(toDelete)),
	)

	// Backups first: if this fails, no WAL is deleted.
	for _, b := range toDelete {
		if err := opts.BasebackupStor.DeleteDir(ctx, b.path); err != nil {
			return fmt.Errorf("delete backup %s: %w", b.id, err)
		}
		l.Info("backup deleted", slog.String("backup_id", b.id))
		backupmetrics.M.AddBasebackupBytesDeleted(float64(b.bytes))
	}

	return deleteWALBefore(ctx, opts, anchor.firstWAL, l)
}

// planRetention returns the anchor and the backups to delete. Pure function.
// backups must not be empty.
func planRetention(backups []backupInfo, window time.Duration, keepLast int, now time.Time) (anchor backupInfo, toDelete []backupInfo) {
	sorted := slices.Clone(backups)
	slices.SortFunc(sorted, func(a, b backupInfo) int { return a.startedAt.Compare(b.startedAt) })

	windowStart := now.Add(-window)
	idx := 0 // all backups newer than the window: keep from the oldest
	for i, b := range sorted {
		if !b.startedAt.After(windowStart) {
			idx = i
		}
	}
	if keepLast < 1 {
		keepLast = 1
	}
	if kept := len(sorted) - idx; kept < keepLast {
		idx = max(len(sorted)-keepLast, 0)
	}
	return sorted[idx], sorted[:idx]
}

// loadBackups lists backups and keeps those with a readable manifest and a
// known first WAL. Unreadable ones are logged and left alone.
func loadBackups(ctx context.Context, opts *BackupSupervisorOpts, l *slog.Logger) ([]backupInfo, error) {
	dirs, err := opts.BasebackupStor.ListTopLevelDirs(ctx, "")
	if err != nil {
		return nil, fmt.Errorf("list backups: %w", err)
	}

	backups := make([]backupInfo, 0, len(dirs))
	for path := range dirs {
		id := filepath.Base(path)
		m, err := readManifest(ctx, opts, id)
		if err != nil {
			l.Warn("backup skipped by retention", slog.String("backup_id", id), slog.String("cause", "manifest cannot be read"), slog.Any("err", err))
			continue
		}
		if m.StartedAt.IsZero() {
			l.Warn("backup skipped by retention", slog.String("backup_id", id), slog.String("cause", "started_at is empty"))
			continue
		}
		first := firstWAL(m, opts.WalSegSz)
		if first == "" {
			l.Warn("backup skipped by retention", slog.String("backup_id", id), slog.String("cause", "first WAL cannot be determined"))
			continue
		}
		backups = append(backups, backupInfo{id: id, path: path, startedAt: m.StartedAt, firstWAL: first, bytes: m.BytesTotal})
	}
	return backups, nil
}

func readManifest(ctx context.Context, opts *BackupSupervisorOpts, id string) (*backupdto.Result, error) {
	rc, err := opts.BasebackupStor.Get(ctx, id+"/"+id+".json")
	if err != nil {
		return nil, err
	}
	defer func() { _ = rc.Close() }()
	var m backupdto.Result
	if err := json.NewDecoder(rc).Decode(&m); err != nil {
		return nil, err
	}
	return &m, nil
}

// firstWAL is the WAL segment a backup's restore starts from: the first valid
// WAL range of the PostgreSQL manifest, else the backup's start LSN/timeline.
func firstWAL(m *backupdto.Result, walSegSz uint64) string {
	tli, lsn := m.TimelineID, m.StartLSN
	if m.Manifest != nil {
		for _, r := range m.Manifest.WALRanges {
			parsed, err := pglogrepl.ParseLSN(r.StartLSN)
			if err != nil || parsed == 0 {
				continue
			}
			lsn = parsed
			if r.Timeline != 0 {
				tli = r.Timeline
			}
			break
		}
	}
	if tli == 0 || lsn == 0 || walSegSz == 0 {
		return ""
	}
	return xlog.XLogFileName(conv.ToUint32(tli), xlog.XLByteToSeg(uint64(lsn), walSegSz), walSegSz)
}

// deleteWALBefore deletes WAL segments (complete or .partial) before keepFrom
// at the top level of the WAL archive. History files, nested paths and
// anything that is not a WAL segment are kept.
func deleteWALBefore(ctx context.Context, opts *BackupSupervisorOpts, keepFrom string, l *slog.Logger) error {
	files, err := opts.WalStor.ListInfoRaw(ctx, "")
	if err != nil {
		return fmt.Errorf("list WAL archive: %w", err)
	}
	deleted := 0
	for _, f := range files {
		if strings.Contains(strings.TrimPrefix(filepath.ToSlash(f.Path), "./"), "/") {
			continue
		}
		seg, ok := walSegmentName(f.Path)
		if !ok || seg >= keepFrom {
			continue
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := opts.WalStor.Delete(ctx, f.Path); err != nil {
			return fmt.Errorf("delete WAL %s: %w", f.Path, err)
		}
		receivemetrics.M.IncWALFilesDeleted()
		deleted++
	}
	l.Info("WAL retention completed", slog.String("keep_from", keepFrom), slog.Int("deleted_wals", deleted))
	return nil
}

// walSegmentName returns the upper-case 24-character segment name of a stored
// WAL object ("000000010000000A000000FF.zst.aes", "...FF.partial.gz"), or false
// for anything else (history files included).
//
// Segment names compare correctly as strings: same width, hex, timeline first.
// Across timelines this can only keep extra files, never delete a needed one:
// a newer timeline sorts after the boundary, an older one is not needed to
// restore an anchor on a newer timeline.
func walSegmentName(path string) (string, bool) {
	base := filepath.Base(path)
	for {
		trimmed := base
		for _, ext := range []string{".gz", ".zst", ".lz4", ".aes", xlog.PartialSuffix} {
			trimmed = strings.TrimSuffix(trimmed, ext)
		}
		if trimmed == base {
			break
		}
		base = trimmed
	}
	if len(base) != 24 {
		return "", false
	}
	for _, c := range base {
		if !strings.ContainsRune("0123456789abcdefABCDEF", c) {
			return "", false
		}
	}
	return strings.ToUpper(base), true
}
