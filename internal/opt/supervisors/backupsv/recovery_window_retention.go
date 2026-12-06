package backupsv

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"slices"
	"time"

	"github.com/jackc/pglogrepl"

	"github.com/pgrwl/pgrwl/internal/core/conv"
	"github.com/pgrwl/pgrwl/internal/core/xlog"
	"github.com/pgrwl/pgrwl/internal/opt/basebackup/backupdto"
)

type recoveryWindowRetention struct {
	l           *slog.Logger
	opts        *BackupSupervisorOpts
	backupStore BackupStore
	walCleaner  WALCleaner
}

func newRecoveryWindowRetention(opts *BackupSupervisorOpts) *recoveryWindowRetention {
	return &recoveryWindowRetention{
		l:           slog.With(slog.String("component", "recovery-window-retention")),
		opts:        opts,
		backupStore: NewBackupStore(opts),
		walCleaner:  NewWALCleaner(opts),
	}
}

func (r *recoveryWindowRetention) RunBeforeBackup(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	cfg := r.opts.Cfg

	r.l.Info("starting retention",
		slog.String("type", "recovery-window"),
		slog.Duration("recovery_window", cfg.Retention.KeepDurationParsed),
	)

	successful, incomplete, err := r.loadSuccessfulBackups(ctx)
	if err != nil {
		return err
	}

	if len(successful) == 0 {
		r.l.Warn("recovery-window retention skipped",
			slog.String("cause", "no successful backups with readable manifests"),
		)
		return nil
	}

	minimumBackups := 1
	if cfg.Retention.KeepLast != nil {
		minimumBackups = *cfg.Retention.KeepLast
	}

	anchor := chooseRecoveryWindowAnchor(
		successful,
		cfg.Retention.KeepDurationParsed,
		minimumBackups,
		time.Now().UTC(),
	)
	if anchor == nil {
		return nil
	}

	backupsToDelete := backupsOlderThanAnchor(successful, anchor)

	r.logPlan(anchor, backupsToDelete, len(successful), minimumBackups)

	if len(backupsToDelete) > 0 {
		if err := r.backupStore.DeleteBackups(ctx, backupsToDelete); err != nil {
			return fmt.Errorf("purge old backups: %w", err)
		}
	}

	// Newer interrupted backups are kept: one may still be in progress in another
	// process, e.g. a manual 'pgrwl backup'.
	if staleIncomplete := incompleteOlderThan(incomplete, anchor.name); len(staleIncomplete) > 0 {
		r.l.InfoContext(ctx, "deleting interrupted backups", slog.Any("backup_ids", staleIncomplete))
		if err := r.backupStore.DeleteBackups(ctx, staleIncomplete); err != nil {
			return fmt.Errorf("purge interrupted backups: %w", err)
		}
	}

	if err := r.walCleaner.DeleteBefore(ctx, anchor.beginWAL); err != nil {
		return fmt.Errorf("purge old WALs before %s: %w", anchor.beginWAL, err)
	}

	return nil
}

// loadSuccessfulBackups also returns the IDs of interrupted backups: manifest
// not found, but data present. Any other manifest error leaves a backup alone.
func (r *recoveryWindowRetention) loadSuccessfulBackups(ctx context.Context) ([]recoveryWindowBackup, []string, error) {
	backupDirs, err := r.backupStore.ListBackupDirs(ctx)
	if err != nil {
		return nil, nil, err
	}
	if len(backupDirs) == 0 {
		return nil, nil, nil
	}

	successful := make([]recoveryWindowBackup, 0, len(backupDirs))
	var incomplete []string

	for backupPath := range backupDirs {
		backupID := backupBaseName(backupPath)

		info, err := r.backupStore.ReadManifest(ctx, backupID)
		if errors.Is(err, fs.ErrNotExist) {
			hasData, hasErr := r.backupStore.HasObjects(ctx, backupID)
			if hasErr != nil {
				r.l.WarnContext(ctx, "backup skipped by retention",
					slog.String("cause", "cannot list backup objects"),
					slog.String("backup_id", backupID),
					slog.Any("err", hasErr),
				)
				continue
			}
			if hasData {
				incomplete = append(incomplete, backupID)
			}
			continue
		}
		if err != nil {
			r.l.Warn("backup skipped by retention",
				slog.String("cause", "manifest cannot be read"),
				slog.String("backup_id", backupID),
				slog.Any("err", err),
			)
			continue
		}

		if info.StartedAt.IsZero() {
			r.l.Warn("backup skipped by retention",
				slog.String("cause", "started_at is empty"),
				slog.String("backup_id", backupID),
			)
			continue
		}

		beginWAL := r.backupBeginWAL(info)
		if beginWAL == "" {
			r.l.Warn("backup skipped by retention because begin WAL cannot be determined",
				slog.String("backup_id", backupID),
				slog.String("start_lsn", info.StartLSN.String()),
				slog.Int("timeline_id", int(info.TimelineID)),
			)
			continue
		}

		successful = append(successful, recoveryWindowBackup{
			name:      backupID,
			path:      backupPath,
			startedAt: info.StartedAt,
			beginWAL:  beginWAL,
		})
	}

	return successful, incomplete, nil
}

func (r *recoveryWindowRetention) backupBeginWAL(info *backupdto.Result) string {
	walSegSz := r.opts.WalSegSz
	if info == nil || walSegSz == 0 {
		return ""
	}

	timelineID := info.TimelineID
	startLSN := info.StartLSN

	if info.Manifest != nil {
		for _, walRange := range info.Manifest.WALRanges {
			if walRange.StartLSN == "" {
				continue
			}

			lsn, err := pglogrepl.ParseLSN(walRange.StartLSN)
			if err != nil || lsn == 0 {
				continue
			}

			startLSN = lsn

			if walRange.Timeline != 0 {
				timelineID = walRange.Timeline
			}

			break
		}
	}

	if timelineID == 0 || startLSN == 0 {
		return ""
	}

	segNo := xlog.XLByteToSeg(uint64(startLSN), walSegSz)

	return xlog.XLogFileName(
		conv.ToUint32(timelineID),
		segNo,
		walSegSz,
	)
}

func (r *recoveryWindowRetention) logPlan(
	anchor *recoveryWindowBackup,
	backupsToDelete []string,
	successfulBackups int,
	minimumBackups int,
) {
	r.l.Info("recovery-window retention plan",
		slog.String("anchor_backup", anchor.name),
		slog.String("keep_wal_from", anchor.beginWAL),
		slog.Duration("recovery_window", r.opts.Cfg.Retention.KeepDurationParsed),
		slog.Int("minimum_backups", minimumBackups),
		slog.Int("successful_backups", successfulBackups),
		slog.Int("delete_backups", len(backupsToDelete)),
	)
}

// incompleteOlderThan relies on backup IDs being UTC timestamps, so string
// order is time order.
func incompleteOlderThan(incomplete []string, anchorID string) []string {
	var out []string
	for _, id := range incomplete {
		if id < anchorID {
			out = append(out, id)
		}
	}
	slices.Sort(out)
	return out
}
