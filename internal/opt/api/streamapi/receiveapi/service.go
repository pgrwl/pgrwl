package receiveapi

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"log/slog"
	"path/filepath"
	"slices"
	"strings"

	"github.com/pgrwl/pgrwl/config"

	"github.com/pgrwl/pgrwl/internal/opt/api"
	"github.com/pgrwl/pgrwl/internal/opt/basebackup/backupdto"
	st "github.com/pgrwl/pgrwl/internal/opt/shared/storecrypt"
	"github.com/pgrwl/pgrwl/internal/opt/supervisors/backupsv"

	"github.com/pgrwl/pgrwl/internal/core/xlog"
)

type Service interface {
	Status() *PgrwlStatus
	BriefConfig(ctx context.Context) (*BriefConfig, error)
	FullRedactedConfig(ctx context.Context) *config.Config
	ListWALFiles(ctx context.Context) ([]WALFile, error)
	ListBackups(ctx context.Context) ([]Backup, error)
}

type svc struct {
	l       *slog.Logger
	pgrw    xlog.PgReceiveWal // direct access to running state
	baseDir string
	storage *st.VariadicStorage

	backupStatus func() backupsv.BackupRunState
}

var _ Service = &svc{}

func NewService(opts *Opts) Service {
	return &svc{
		l:       slog.With("component", "receive-service"),
		pgrw:    opts.PGRW,
		baseDir: opts.BaseDir,
		storage: opts.Storage,

		backupStatus: opts.BackupStatus,
	}
}

func (s *svc) log() *slog.Logger {
	if s.l != nil {
		return s.l
	}
	return slog.With("component", "receive-service")
}

func (s *svc) Status() *PgrwlStatus {
	s.log().Debug("querying status")

	var streamStatusResp *StreamStatus
	if s.pgrw != nil {
		streamStatus := s.pgrw.Status()
		streamStatusResp = &StreamStatus{
			Slot:         streamStatus.Slot,
			Timeline:     streamStatus.Timeline,
			LastFlushLSN: streamStatus.LastFlushLSN,
			Uptime:       streamStatus.Uptime,
			Running:      streamStatus.Running,
		}
	}
	return &PgrwlStatus{
		StreamStatus: streamStatusResp,
	}
}

func (s *svc) BriefConfig(_ context.Context) (*BriefConfig, error) {
	cfg, err := config.Cfg()
	if err != nil {
		return nil, err
	}
	return &BriefConfig{RetentionEnable: cfg.Retention.Enable}, nil
}

func (s *svc) FullRedactedConfig(_ context.Context) *config.Config {
	c := config.RedactedCopy()
	return &c
}

// ListWALFiles returns metadata for every WAL file currently held in storage.
func (s *svc) ListWALFiles(ctx context.Context) ([]WALFile, error) {
	cfg, err := config.Cfg()
	if err != nil {
		return nil, err
	}

	encrypted := cfg.Storage.Encryption.Algo != ""

	infos, err := s.storage.ListInfoRaw(ctx, "")
	if err != nil {
		return nil, err
	}

	files := make([]WALFile, 0, len(infos))
	for _, fi := range infos {
		base := filepath.Base(fi.Path)

		// logical name (sans transform ext) is fi.Path after VariadicStorage.decodePath
		// base name without compression/encryption suffix
		logicalBase := base
		ext := ""
		for _, suffix := range []string{".gz.aes", ".zst.aes", ".aes", ".gz", ".zst"} {
			if strings.HasSuffix(base, suffix) {
				logicalBase = strings.TrimSuffix(base, suffix)
				ext = suffix
				break
			}
		}

		sizeMB := float64(fi.Size) / (1024 * 1024)
		files = append(files, WALFile{
			Name:       logicalBase,
			Ext:        ext,
			Filename:   base,
			SizeMB:     sizeMB,
			UploadedAt: fi.ModTime,
			Encrypted:  encrypted,
		})
	}
	return files, nil
}

// ListBackups returns metadata for every base backup stored in the backup subpath.
// It reads the per-backup manifest JSON to populate size and LSN fields.
func (s *svc) ListBackups(ctx context.Context) ([]Backup, error) {
	backupStor, err := api.SetupStorage(&api.SetupStorageOpts{
		BaseDir: filepath.ToSlash(s.baseDir),
		SubPath: config.BaseBackupSubpath,
	})
	if err != nil {
		return nil, err
	}

	// Each backup lives in a top-level directory named after its timestamp label.
	dirs, err := backupStor.ListTopLevelDirs(ctx, "")
	if err != nil {
		return nil, err
	}

	// The running backup's folder may not exist yet: objects appear only when
	// their upload completes.
	var running *backupsv.BackupRunState
	if s.backupStatus != nil {
		if bs := s.backupStatus(); bs.Running && bs.BackupID != "" {
			running = &bs
		}
	}

	backups := make([]Backup, 0, len(dirs)+1)
	runningListed := false
	for dir := range dirs {
		label := filepath.Base(dir)
		b, ok := s.backupEntry(ctx, backupStor, label, running)
		if !ok {
			continue
		}
		if running != nil && label == running.BackupID {
			runningListed = true
		}
		backups = append(backups, b)
	}
	if running != nil && !runningListed {
		b := Backup{Label: "pgrwl_" + running.BackupID, Status: backupStatusRunning}
		if running.StartedAt != nil {
			b.Started = *running.StartedAt
		}
		backups = append(backups, b)
	}

	// Sort newest first by label (labels are timestamp strings, so lexicographic = chronological).
	slices.SortFunc(backups, func(a, b Backup) int {
		if a.Label > b.Label {
			return -1
		}
		if a.Label < b.Label {
			return 1
		}
		return 0
	})

	return backups, nil
}

const (
	backupStatusCompleted  = "completed"
	backupStatusRunning    = "running"
	backupStatusIncomplete = "incomplete" // data but no manifest: interrupted, never restorable
	backupStatusError      = "error"      // the state could not be read, e.g. a storage error
)

// backupEntry describes one backup folder. ok is false for an empty folder,
// which SeaweedFS keeps after a backup's objects are deleted.
func (s *svc) backupEntry(ctx context.Context, stor st.Storage, label string, running *backupsv.BackupRunState) (Backup, bool) {
	b := Backup{Label: "pgrwl_" + label}

	rc, err := stor.Get(ctx, filepath.ToSlash(filepath.Join(label, label+".json")))
	if err == nil {
		defer func() { _ = rc.Close() }()
		var result backupdto.Result
		if decErr := json.NewDecoder(rc).Decode(&result); decErr != nil {
			s.log().WarnContext(ctx, "cannot decode backup manifest", slog.String("backup", label), slog.Any("err", decErr))
			b.Status = backupStatusError
			return b, true
		}
		b.Status = backupStatusCompleted
		b.SizeGB = float64(result.BytesTotal) / (1024 * 1024 * 1024)
		b.WALStartLSN = result.StartLSN.String()
		b.WALStopLSN = result.StopLSN.String()
		b.Started = result.StartedAt
		b.Finished = result.FinishedAt
		return b, true
	}

	if running != nil && label == running.BackupID {
		b.Status = backupStatusRunning
		if running.StartedAt != nil {
			b.Started = *running.StartedAt
		}
		return b, true
	}

	if !errors.Is(err, fs.ErrNotExist) {
		s.log().WarnContext(ctx, "cannot read backup manifest", slog.String("backup", label), slog.Any("err", err))
		b.Status = backupStatusError
		return b, true
	}

	files, listErr := stor.List(ctx, label)
	if listErr != nil {
		s.log().WarnContext(ctx, "cannot list backup objects", slog.String("backup", label), slog.Any("err", listErr))
		b.Status = backupStatusError
		return b, true
	}
	if len(files) == 0 {
		return b, false
	}
	b.Status = backupStatusIncomplete
	return b, true
}
