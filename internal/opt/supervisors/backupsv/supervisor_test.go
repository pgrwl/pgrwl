package backupsv

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// newTestSupervisor wires a supervisor over real local storage; createBackup
// replaces the PostgreSQL basebackup.
func newTestSupervisor(t *testing.T, createBackup func(ctx context.Context, dir string) error) (*supervisor, *retentionEnv) {
	t.Helper()
	e := newRetentionEnv(t)
	sv, err := NewBaseBackupSupervisor(e.opts)
	require.NoError(t, err)
	s, ok := sv.(*supervisor)
	require.True(t, ok)
	s.createBackup = createBackup
	return s, e
}

func TestNewBaseBackupSupervisorValidatesOpts(t *testing.T) {
	_, err := NewBaseBackupSupervisor(nil)
	require.Error(t, err)

	e := newRetentionEnv(t)
	valid := *e.opts
	for name, mutate := range map[string]func(o *BackupSupervisorOpts){
		"directory":   func(o *BackupSupervisorOpts) { o.Directory = "" },
		"wal seg sz":  func(o *BackupSupervisorOpts) { o.WalSegSz = 0 },
		"backup stor": func(o *BackupSupervisorOpts) { o.BasebackupStor = nil },
		"wal stor":    func(o *BackupSupervisorOpts) { o.WalStor = nil },
		"cfg":         func(o *BackupSupervisorOpts) { o.Cfg = nil },
	} {
		o := valid
		mutate(&o)
		_, err := NewBaseBackupSupervisor(&o)
		require.Error(t, err, name)
	}
}

func TestBackupStatusStartsIdle(t *testing.T) {
	s, _ := newTestSupervisor(t, nil)
	st := s.BackupStatus()
	assert.False(t, st.Running)
	assert.Equal(t, BackupRunIdle, st.Status)
}

func TestOnlyOneRunAtATime(t *testing.T) {
	release := make(chan struct{})
	started := make(chan struct{})
	s, _ := newTestSupervisor(t, func(context.Context, string) error {
		close(started)
		<-release
		return nil
	})

	state, err := s.TriggerBackupAsync(context.Background(), "")
	require.NoError(t, err)
	assert.True(t, state.Running)
	assert.Equal(t, "manual", state.Source)
	<-started

	_, err = s.TriggerBackupAsync(context.Background(), "manual")
	require.ErrorIs(t, err, ErrBackupAlreadyRunning)
	assert.False(t, s.begin("cron"), "cron run is skipped while a backup runs")

	close(release)
	require.Eventually(t, func() bool { return !s.BackupStatus().Running }, 5*time.Second, 10*time.Millisecond)
	assert.Equal(t, BackupRunSucceeded, s.BackupStatus().Status)
	assert.True(t, s.begin("cron"), "slot is free again")
}

func TestTriggerRejectsCanceledContext(t *testing.T) {
	s, _ := newTestSupervisor(t, func(context.Context, string) error { return nil })
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := s.TriggerBackupAsync(ctx, "manual")
	require.ErrorIs(t, err, context.Canceled)
	assert.Equal(t, BackupRunIdle, s.BackupStatus().Status)
}

func TestRunAppliesRetentionOnlyAfterSuccessfulBackup(t *testing.T) {
	old := time.Now().Add(-48 * time.Hour)
	newer := time.Now().Add(-24 * time.Hour)

	t.Run("backup fails: nothing deleted, status failed", func(t *testing.T) {
		s, e := newTestSupervisor(t, func(context.Context, string) error { return errors.New("pg unavailable") })
		e.backup(t, "old", old, "3C/D7000028")
		e.backup(t, "new", newer, "3C/D9000028")

		require.True(t, s.begin("cron"))
		s.run(context.Background(), "cron")

		st := s.BackupStatus()
		assert.False(t, st.Running)
		assert.Equal(t, BackupRunFailed, st.Status)
		assert.Contains(t, st.LastError, "pg unavailable")
		assert.NotNil(t, st.FinishedAt)
		assert.True(t, exists(filepath.Join(e.backupDir, "old")))
	})

	t.Run("backup succeeds: retention applied", func(t *testing.T) {
		s, e := newTestSupervisor(t, func(context.Context, string) error { return nil })
		e.backup(t, "old", old, "3C/D7000028")
		e.backup(t, "new", newer, "3C/D9000028")

		require.True(t, s.begin("cron"))
		s.run(context.Background(), "cron")

		assert.Equal(t, BackupRunSucceeded, s.BackupStatus().Status)
		assert.False(t, exists(filepath.Join(e.backupDir, "old")))
		assert.True(t, exists(filepath.Join(e.backupDir, "new")))
	})
}

func TestRunRecoversFromPanic(t *testing.T) {
	s, _ := newTestSupervisor(t, func(context.Context, string) error { panic("boom") })
	require.True(t, s.begin("manual"))
	s.run(context.Background(), "manual")

	st := s.BackupStatus()
	assert.False(t, st.Running)
	assert.Equal(t, BackupRunFailed, st.Status)
	assert.Contains(t, st.LastError, "panicked")
}

func TestRunCronDaemonRejectsInvalidCron(t *testing.T) {
	s, _ := newTestSupervisor(t, nil)
	s.opts.Cfg.Backup.Cron = "not a cron"
	require.Error(t, s.RunCronDaemon(context.Background()))
}

func TestRunCronDaemonStopsOnCancel(t *testing.T) {
	s, _ := newTestSupervisor(t, nil)
	s.opts.Cfg.Backup.Cron = "0 0 1 1 *"
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.RunCronDaemon(ctx) }()
	cancel()
	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("RunCronDaemon did not stop")
	}
}
