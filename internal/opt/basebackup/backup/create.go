package backup

import (
	"context"
	"log/slog"
	"path/filepath"
	"time"

	"github.com/pgrwl/pgrwl/config"
	"github.com/pgrwl/pgrwl/internal/core/xlog"
	"github.com/pgrwl/pgrwl/internal/opt/api"
	"github.com/pgrwl/pgrwl/internal/opt/basebackup/backupdto"
	"github.com/pgrwl/pgrwl/internal/opt/shared/retry"
)

const applicationName = "pgrwl_basebackup"

type CreateBaseBackupOpts struct {
	Directory string
	// ID names the backup's folder in storage; empty means NewID().
	ID string
}

// idFormat lays out a backup ID as the backup's start time in UTC.
const idFormat = "20060102150405"

func NewID() string {
	return time.Now().UTC().Format(idFormat)
}

func CreateBaseBackup(ctx context.Context, opts *CreateBaseBackupOpts) (*backupdto.Result, error) {
	var err error

	// timestamp
	ts := opts.ID
	if ts == "" {
		ts = NewID()
	}
	loggr := slog.With(slog.String("component", "basebackup"), slog.String("id", ts))

	// setup storage
	stor, err := api.SetupStorage(&api.SetupStorageOpts{
		BaseDir: opts.Directory,
		SubPath: filepath.ToSlash(filepath.Join(config.BaseBackupSubpath, ts)),
	})
	if err != nil {
		loggr.Error("cannot init storage", slog.Any("err", err))
		return nil, err
	}

	// create connection
	// NOTE: separate connection open on purpose, do not reuse connection that was opened for wal-streaming
	streamingConn, err := retry.Do(ctx, retry.Policy{
		// connect with retry (5s * 60 = 300s = 5m)
		Delay:       5 * time.Second,
		MaxAttempts: 60,
		Logger:      loggr.With("retry", "open-conn:basebackup"),
	}, func(ctx context.Context) (*xlog.StreamingConn, error) {
		return xlog.OpenReplicationConn(ctx, loggr, applicationName)
	})
	if err != nil {
		return nil, err
	}
	defer func() {
		loggr.Info("closing basebackup connection")
		xlog.CloseReplicationConn(streamingConn.Conn, loggr)
	}()

	// init module
	baseBackup, err := NewBaseBackup(streamingConn.Conn, stor, ts)
	if err != nil {
		loggr.Error("cannot init basebackup module", slog.Any("err", err))
		return nil, err
	}

	// stream basebackup to defined storage
	bbResult, err := baseBackup.StreamBackup(ctx)
	if err != nil {
		loggr.Error("cannot create basebackup", slog.Any("err", err))
		return nil, err
	}

	loggr.Info("basebackup successfully created")
	return bbResult, nil
}
