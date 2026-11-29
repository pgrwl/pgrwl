// Package backupsv runs base backups on a cron schedule (or on demand) and
// applies retention after each successful backup.
package backupsv

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"runtime/debug"
	"sync"
	"time"

	"github.com/robfig/cron/v3"

	"github.com/pgrwl/pgrwl/config"
	"github.com/pgrwl/pgrwl/internal/opt/basebackup/backup"
	st "github.com/pgrwl/pgrwl/internal/opt/shared/storecrypt"
)

var ErrBackupAlreadyRunning = errors.New("basebackup is already running")

type BackupSupervisorOpts struct {
	Directory      string
	WalSegSz       uint64
	BasebackupStor st.Storage
	WalStor        *st.VariadicStorage
	Cfg            *config.Config
}

type BaseBackupSupervisor interface {
	// RunCronDaemon runs backups on cfg.Backup.Cron and blocks until ctx is done.
	RunCronDaemon(ctx context.Context) error
	// TriggerBackupAsync starts a backup in the background. Pass the application
	// context, not a request context, or the backup is canceled with the request.
	TriggerBackupAsync(ctx context.Context, source string) (*BackupRunState, error)
	// BackupStatus returns the current or last run.
	BackupStatus() BackupRunState
}

type BackupRunStatus string

const (
	BackupRunIdle      BackupRunStatus = "idle"
	BackupRunRunning   BackupRunStatus = "running"
	BackupRunSucceeded BackupRunStatus = "succeeded"
	BackupRunFailed    BackupRunStatus = "failed"
)

type BackupRunState struct {
	Running    bool            `json:"running"`
	Status     BackupRunStatus `json:"status"`
	Source     string          `json:"source,omitempty"`
	StartedAt  *time.Time      `json:"started_at,omitempty"`
	FinishedAt *time.Time      `json:"finished_at,omitempty"`
	LastError  string          `json:"last_error,omitempty"`
}

type supervisor struct {
	l    *slog.Logger
	opts *BackupSupervisorOpts
	// createBackup is backup.CreateBaseBackup; a field only so tests can replace it.
	createBackup func(ctx context.Context, dir string) error

	mu    sync.Mutex
	state BackupRunState // guarded by mu; state.Running is the single run slot
}

func NewBaseBackupSupervisor(opts *BackupSupervisorOpts) (BaseBackupSupervisor, error) {
	switch {
	case opts == nil:
		return nil, fmt.Errorf("backup-supervisor: opts cannot be nil")
	case opts.Directory == "":
		return nil, fmt.Errorf("backup-supervisor: opts.Directory cannot be empty")
	case opts.WalSegSz == 0:
		return nil, fmt.Errorf("backup-supervisor: opts.WalSegSz cannot be 0")
	case opts.BasebackupStor == nil:
		return nil, fmt.Errorf("backup-supervisor: opts.BasebackupStor cannot be nil")
	case opts.WalStor == nil:
		return nil, fmt.Errorf("backup-supervisor: opts.WalStor cannot be nil")
	case opts.Cfg == nil:
		return nil, fmt.Errorf("backup-supervisor: opts.Cfg cannot be nil")
	}
	return &supervisor{
		l:    slog.With(slog.String("component", "basebackup-supervisor")),
		opts: opts,
		createBackup: func(ctx context.Context, dir string) error {
			_, err := backup.CreateBaseBackup(ctx, &backup.CreateBaseBackupOpts{Directory: dir})
			return err
		},
		state: BackupRunState{Status: BackupRunIdle},
	}, nil
}

func (s *supervisor) RunCronDaemon(ctx context.Context) error {
	// POSIX cron syntax "* * * * *", no seconds field.
	c := cron.New(cron.WithParser(cron.NewParser(
		cron.Minute | cron.Hour | cron.Dom | cron.Month | cron.Dow,
	)))
	if _, err := c.AddFunc(s.opts.Cfg.Backup.Cron, func() {
		if !s.begin("cron") {
			s.l.Warn("skipping scheduled basebackup", slog.String("cause", "previous basebackup still running"))
			return
		}
		s.run(ctx, "cron")
	}); err != nil {
		return fmt.Errorf("add basebackup cron job: %w", err)
	}

	c.Start()
	s.l.Info("basebackup scheduler started", slog.String("cron", s.opts.Cfg.Backup.Cron))
	<-ctx.Done()
	<-c.Stop().Done() // waits for a running backup to return
	s.l.Info("basebackup scheduler stopped")
	return nil
}

func (s *supervisor) TriggerBackupAsync(ctx context.Context, source string) (*BackupRunState, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if source == "" {
		source = "manual"
	}
	if !s.begin(source) {
		return nil, ErrBackupAlreadyRunning
	}
	state := s.BackupStatus()
	go s.run(ctx, source)
	return &state, nil
}

func (s *supervisor) BackupStatus() BackupRunState {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.state // the time pointers are never mutated after being set
}

// begin reserves the single run slot; false if a backup is already running.
func (s *supervisor) begin(source string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.state.Running {
		return false
	}
	now := time.Now().UTC()
	s.state = BackupRunState{Running: true, Status: BackupRunRunning, Source: source, StartedAt: &now}
	return true
}

// run creates a basebackup, then applies retention, and releases the slot taken
// by begin. Retention runs only after a successful backup, so a failing backup
// never makes retention delete anything.
func (s *supervisor) run(ctx context.Context, source string) {
	var err error
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("basebackup panicked: %v", r)
			s.l.Error("basebackup panicked", slog.Any("panic", r), slog.String("stack", string(debug.Stack())))
		}
		s.finish(source, err)
	}()

	s.l.Info("starting basebackup", slog.String("source", source))
	if err = s.createBackup(ctx, s.opts.Directory); err != nil {
		err = fmt.Errorf("create basebackup: %w", err)
		return
	}
	s.l.Info("basebackup completed", slog.String("source", source))

	if err = ApplyRetention(ctx, s.opts); err != nil {
		err = fmt.Errorf("retention: %w", err)
	}
}

func (s *supervisor) finish(source string, err error) {
	now := time.Now().UTC()
	s.mu.Lock()
	s.state.Running = false
	s.state.FinishedAt = &now
	s.state.Status = BackupRunSucceeded
	s.state.LastError = ""
	if err != nil {
		s.state.Status = BackupRunFailed
		s.state.LastError = err.Error()
	}
	s.mu.Unlock()

	switch {
	case err == nil:
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		s.l.Info("basebackup stopped", slog.String("source", source), slog.Any("reason", err))
	default:
		s.l.Error("basebackup run failed", slog.String("source", source), slog.Any("err", err))
	}
}
