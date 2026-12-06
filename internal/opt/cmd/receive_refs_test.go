package cmd

import (
	"context"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pgrwl/pgrwl/internal/core/xlog"
	"github.com/pgrwl/pgrwl/internal/opt/supervisors/backupsv"
)

type fakePgrw struct{}

func (fakePgrw) Run(context.Context) error      { return nil }
func (fakePgrw) Status() *xlog.StreamStatus     { return &xlog.StreamStatus{Running: true, Slot: "s"} }
func (fakePgrw) CurrentOpenWALFileName() string { return "/wal/000000010000000000000001.partial" }
func (fakePgrw) WalSegSz() uint64               { return 16 * 1024 * 1024 }
func (fakePgrw) Conn() *pgconn.PgConn           { return nil }

type fakeSupervisor struct{}

func (fakeSupervisor) RunCronDaemon(context.Context) error             { return nil }
func (fakeSupervisor) TriggerBackupSync(context.Context, string) error { return nil }
func (fakeSupervisor) BackupStatus() backupsv.BackupRunState {
	return backupsv.BackupRunState{Running: true, Status: backupsv.BackupRunRunning}
}

func (fakeSupervisor) TriggerBackupAsync(context.Context, string) (*backupsv.BackupRunState, error) {
	return &backupsv.BackupRunState{Running: true}, nil
}

func TestPgrwRefBeforeAndAfterConnect(t *testing.T) {
	r := &pgrwRef{}

	// before PostgreSQL is reachable
	assert.False(t, r.Status().Running)
	assert.Empty(t, r.CurrentOpenWALFileName(), "uploader sees no open file")
	assert.Zero(t, r.WalSegSz())
	assert.Nil(t, r.Conn())
	require.ErrorIs(t, r.Run(context.Background()), backupsv.ErrNotConnected)

	r.set(fakePgrw{})
	assert.True(t, r.Status().Running)
	assert.Equal(t, "/wal/000000010000000000000001.partial", r.CurrentOpenWALFileName())
	assert.Equal(t, uint64(16*1024*1024), r.WalSegSz())
	require.NoError(t, r.Run(context.Background()))
}

func TestBackupRefBeforeAndAfterConnect(t *testing.T) {
	r := &backupRef{}

	assert.Equal(t, backupsv.BackupRunIdle, r.BackupStatus().Status)
	_, err := r.TriggerBackupAsync(context.Background(), "manual")
	require.ErrorIs(t, err, backupsv.ErrNotConnected)
	require.ErrorIs(t, r.TriggerBackupSync(context.Background(), "manual"), backupsv.ErrNotConnected)
	require.ErrorIs(t, r.RunCronDaemon(context.Background()), backupsv.ErrNotConnected)

	r.set(fakeSupervisor{})
	assert.True(t, r.BackupStatus().Running)
	st, err := r.TriggerBackupAsync(context.Background(), "manual")
	require.NoError(t, err)
	assert.True(t, st.Running)
}
