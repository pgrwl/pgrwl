package cmd

import (
	"context"
	"sync/atomic"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/pgrwl/pgrwl/internal/core/xlog"
	"github.com/pgrwl/pgrwl/internal/opt/supervisors/backupsv"
)

// The WAL receiver and the basebackup supervisor need PostgreSQL to be
// created (the WAL segment size comes from the server). The uploader and the
// HTTP API do not, so receive mode starts them at once and hands them these
// references, which are filled in once PostgreSQL is reachable.

// pgrwRef is the WAL receiver once it exists. Until then: not running, no open
// WAL file (so the uploader handles every completed file).
type pgrwRef struct {
	p atomic.Pointer[xlog.PgReceiveWal]
}

var _ xlog.PgReceiveWal = &pgrwRef{}

func (r *pgrwRef) set(p xlog.PgReceiveWal) { r.p.Store(&p) }

func (r *pgrwRef) get() xlog.PgReceiveWal {
	if p := r.p.Load(); p != nil {
		return *p
	}
	return nil
}

func (r *pgrwRef) Run(ctx context.Context) error {
	if p := r.get(); p != nil {
		return p.Run(ctx)
	}
	return backupsv.ErrNotConnected
}

func (r *pgrwRef) Status() *xlog.StreamStatus {
	if p := r.get(); p != nil {
		return p.Status()
	}
	return &xlog.StreamStatus{Running: false}
}

func (r *pgrwRef) CurrentOpenWALFileName() string {
	if p := r.get(); p != nil {
		return p.CurrentOpenWALFileName()
	}
	return ""
}

func (r *pgrwRef) WalSegSz() uint64 {
	if p := r.get(); p != nil {
		return p.WalSegSz()
	}
	return 0
}

func (r *pgrwRef) Conn() *pgconn.PgConn {
	if p := r.get(); p != nil {
		return p.Conn()
	}
	return nil
}

// backupRef is the basebackup supervisor once it exists. Until then manual
// backups are refused and the status is idle.
type backupRef struct {
	s atomic.Pointer[backupsv.BaseBackupSupervisor]
}

var _ backupsv.BaseBackupSupervisor = &backupRef{}

func (r *backupRef) set(s backupsv.BaseBackupSupervisor) { r.s.Store(&s) }

func (r *backupRef) get() backupsv.BaseBackupSupervisor {
	if s := r.s.Load(); s != nil {
		return *s
	}
	return nil
}

func (r *backupRef) RunCronDaemon(ctx context.Context) error {
	if s := r.get(); s != nil {
		return s.RunCronDaemon(ctx)
	}
	return backupsv.ErrNotConnected
}

func (r *backupRef) TriggerBackupSync(ctx context.Context, source string) error {
	if s := r.get(); s != nil {
		return s.TriggerBackupSync(ctx, source)
	}
	return backupsv.ErrNotConnected
}

func (r *backupRef) TriggerBackupAsync(ctx context.Context, source string) (*backupsv.BackupRunState, error) {
	if s := r.get(); s != nil {
		return s.TriggerBackupAsync(ctx, source)
	}
	return nil, backupsv.ErrNotConnected
}

func (r *backupRef) BackupStatus() backupsv.BackupRunState {
	if s := r.get(); s != nil {
		return s.BackupStatus()
	}
	return backupsv.BackupRunState{Status: backupsv.BackupRunIdle}
}
