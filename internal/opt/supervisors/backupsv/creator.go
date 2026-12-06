package backupsv

import (
	"context"

	"github.com/pgrwl/pgrwl/internal/opt/basebackup/backup"
)

type BaseBackupCreator interface {
	Create(ctx context.Context, backupID string) error
}

type basebackupCreator struct {
	Directory string
}

var _ BaseBackupCreator = &basebackupCreator{}

func (c *basebackupCreator) Create(ctx context.Context, backupID string) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	_, err := backup.CreateBaseBackup(ctx,
		&backup.CreateBaseBackupOpts{
			Directory: c.Directory,
			ID:        backupID,
		},
	)
	return err
}
