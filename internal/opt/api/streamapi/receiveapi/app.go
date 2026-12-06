package receiveapi

import (
	"github.com/pgrwl/pgrwl/config"
	"github.com/pgrwl/pgrwl/internal/core/xlog"
	st "github.com/pgrwl/pgrwl/internal/opt/shared/storecrypt"
	"github.com/pgrwl/pgrwl/internal/opt/supervisors/backupsv"
)

type Opts struct {
	PGRW    xlog.PgReceiveWal
	BaseDir string
	Storage *st.VariadicStorage
	Cfg     *config.Config
	// BackupStatus is optional; nil means no backup is listed as running.
	BackupStatus func() backupsv.BackupRunState
}
