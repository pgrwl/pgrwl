package cmd

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"github.com/pgrwl/pgrwl/internal/opt/api/streamapi/backupapi"
	"github.com/pgrwl/pgrwl/internal/opt/api/streamapi/receiveapi"
	"github.com/pgrwl/pgrwl/internal/opt/shared/retry"

	"github.com/pgrwl/pgrwl/internal/opt/api/streamapi"

	"github.com/pgrwl/pgrwl/config"
	"github.com/pgrwl/pgrwl/internal/core/xlog"
	"github.com/pgrwl/pgrwl/internal/opt/api"
	"github.com/pgrwl/pgrwl/internal/opt/metrics/backupmetrics"
	"github.com/pgrwl/pgrwl/internal/opt/metrics/receivemetrics"
	st "github.com/pgrwl/pgrwl/internal/opt/shared/storecrypt"
	"github.com/pgrwl/pgrwl/internal/opt/supervisors/backupsv"
	"github.com/pgrwl/pgrwl/internal/opt/supervisors/receivesv"
)

const shutdownTimeout = 30 * time.Second

type ReceiveModeOpts struct {
	ReceiveDirectory string
	Slot             string
	NoLoop           bool
	ListenPort       int
}

func RunReceiveMode(opts *ReceiveModeOpts) error {
	cfg, err := config.Cfg()
	if err != nil {
		return fmt.Errorf("load config: %w", err)
	}

	loggr := slog.With("component", "receive-mode-runner")

	// setup context
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ctx, signalCancel := signal.NotifyContext(ctx, syscall.SIGINT, syscall.SIGTERM)
	defer signalCancel()

	// fatalErrCh is used only by critical components.
	//
	// Critical:
	//   - WAL receiver
	//   - WAL archive supervisor, when enabled
	//
	// Non-critical:
	//   - HTTP API
	//   - basebackup supervisor
	//   - manual basebackup service
	//   - metrics
	fatalErrCh := make(chan error, 1)

	sendFatalErr := func(err error) {
		if err == nil {
			return
		}

		select {
		case fatalErrCh <- err:
			cancel()
		default:
			// Another fatal error was already reported.
			cancel()
		}
	}

	//////////////////////////////////////////////////////////////////////
	// Init what does not need PostgreSQL: directories, storage, metrics.
	//
	// The uploader and the HTTP API start right away, so finished WAL keeps
	// being archived and /healthz answers even while PostgreSQL is down (for
	// example when this process restarts during a primary outage). The WAL
	// receiver and the basebackup supervisor are created in the background
	// once PostgreSQL is reachable; until then these refs stand in for them.

	loggr.InfoContext(ctx, "receiver opts", slog.Any("opts", opts))

	if err := os.MkdirAll(opts.ReceiveDirectory, 0o750); err != nil {
		return fmt.Errorf("create receive directory: %w", err)
	}

	walStor, err := initWalStorage(loggr, opts)
	if err != nil {
		return fmt.Errorf("init wal storage: %w", err)
	}

	basebackupStor, err := initBasebackupStorage(cfg.Main.Directory)
	if err != nil {
		return fmt.Errorf("init basebackup storage: %w", err)
	}

	initMetricsWhenEnabled(ctx, cfg, loggr)

	pgrw := &pgrwRef{}
	backups := &backupRef{}

	var wg sync.WaitGroup

	//////////////////////////////////////////////////////////////////////
	// Main WAL receiver loop.
	//
	// Critical component. Any error or panic is fatal. It first waits for
	// PostgreSQL (forever, or ~5 minutes with no_loop), then creates the
	// receiver and the basebackup supervisor.

	wg.Add(1)
	go func() {
		defer wg.Done()

		defer func() {
			if r := recover(); r != nil {
				sendFatalErr(fmt.Errorf("wal receiver panicked: %v", r))
			}
		}()

		runReceiver(ctx, &receiverDeps{
			opts: opts, cfg: cfg, loggr: loggr,
			pgrw: pgrw, backups: backups,
			walStor: walStor, basebackupStor: basebackupStor,
			wg: &wg, sendFatalErr: sendFatalErr,
		})
	}()

	//////////////////////////////////////////////////////////////////////
	// HTTP server.
	//
	// Non-critical. It should not cancel the main WAL receiver loop.
	//
	// This single server exposes both:
	//   - receive API
	//   - basebackup API

	wg.Add(1)
	go func() {
		defer wg.Done()

		defer func() {
			if r := recover(); r != nil {
				loggr.Error("http server panicked",
					slog.Any("panic", r),
					slog.String("goroutine", "http-server"),
				)
			}
		}()

		handlers := streamapi.Init(&streamapi.Opts{
			Receive: &receiveapi.Opts{
				PGRW:    pgrw,
				BaseDir: opts.ReceiveDirectory,
				Storage: walStor,
				Cfg:     cfg,

				BackupStatus: backups.BackupStatus,
			},
			Backup: &backupapi.Opts{
				Supervisor: backups,
				AppCtx:     ctx,
			},
			Cfg: cfg,
		})

		srv := api.NewHTTPServer(opts.ListenPort, handlers)

		if err := srv.Run(ctx); err != nil {
			if errors.Is(err, context.Canceled) {
				return
			}

			loggr.Error("http server failed", slog.Any("err", err))
		}
	}()

	//////////////////////////////////////////////////////////////////////
	// ArchiveSupervisor. Responsible for managing wal-directory (compress/encrypt/upload).

	wg.Add(1)
	go func() {
		defer wg.Done()

		defer func() {
			if r := recover(); r != nil {
				sendFatalErr(fmt.Errorf("wal archive supervisor panicked: %v", r))
			}
		}()

		u := receivesv.NewArchiveSupervisor(cfg, walStor, &receivesv.Opts{
			ReceiveDirectory: opts.ReceiveDirectory,
			PGRW:             pgrw,
		})

		if err := u.Run(ctx); err != nil {
			if errors.Is(err, context.Canceled) {
				return
			}

			sendFatalErr(fmt.Errorf("run wal archive supervisor: %w", err))
			return
		}
	}()

	//////////////////////////////////////////////////////////////////////
	// Wait for shutdown reason:
	//   - signal/context cancellation
	//   - fatal error from critical component

	var runErr error

	select {
	case <-ctx.Done():
		// Could be SIGINT/SIGTERM or cancellation caused by sendFatalErr().
		// Try to prefer real fatal error if one was sent.
		select {
		case runErr = <-fatalErrCh:
		default:
			runErr = ctx.Err()
		}

	case runErr = <-fatalErrCh:
		cancel()
	}

	loggr.Info("shutting down components",
		slog.String("note", "waiting for goroutines..."),
	)

	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(shutdownTimeout):
		return fmt.Errorf("shutdown timeout: some goroutines did not stop")
	}

	// A fatal error may have appeared while goroutines were shutting down.
	select {
	case err := <-fatalErrCh:
		if err != nil {
			runErr = err
		}
	default:
	}

	if runErr == nil {
		loggr.Info("all components shut down cleanly")
		return nil
	}

	if errors.Is(runErr, context.Canceled) {
		loggr.Info("all components shut down cleanly", slog.String("reason", "shutdown requested"))
		return nil
	}

	loggr.Error("receive mode stopped with error", slog.Any("err", runErr))
	return runErr
}

// receiverDeps is what the receiver goroutine needs to create the WAL receiver
// and the basebackup supervisor once PostgreSQL is reachable.
type receiverDeps struct {
	opts           *ReceiveModeOpts
	cfg            *config.Config
	loggr          *slog.Logger
	pgrw           *pgrwRef
	backups        *backupRef
	walStor        *st.VariadicStorage
	basebackupStor st.Storage
	wg             *sync.WaitGroup
	sendFatalErr   func(error)
}

// runReceiver waits for PostgreSQL, creates the WAL receiver and the
// basebackup supervisor, publishes them through the refs, starts the backup
// cron in the background, then runs the receiver until ctx is done or it fails.
func runReceiver(ctx context.Context, d *receiverDeps) {
	streamingConn, err := connectPostgres(ctx, d.loggr, d.opts)
	if err != nil {
		if errors.Is(err, context.Canceled) {
			return
		}
		d.sendFatalErr(fmt.Errorf("connect to postgres: %w", err))
		return
	}

	receiver := xlog.NewPgReceiver(ctx, streamingConn, &xlog.PgReceiveWalOpts{
		ReceiveDirectory: d.opts.ReceiveDirectory,
		Slot:             d.opts.Slot,
		NoLoop:           d.opts.NoLoop,
	})
	d.pgrw.set(receiver)

	basebackupSupervisor, err := backupsv.NewBaseBackupSupervisor(&backupsv.BackupSupervisorOpts{
		Directory:      d.opts.ReceiveDirectory,
		WalSegSz:       streamingConn.StartupInfo.WalSegSz,
		BasebackupStor: d.basebackupStor,
		WalStor:        d.walStor,
		Cfg:            d.cfg,
	})
	if err != nil {
		d.sendFatalErr(fmt.Errorf("init basebackup supervisor: %w", err))
		return
	}
	d.backups.set(basebackupSupervisor)

	//////////////////////////////////////////////////////////////////
	// Basebackup supervisor.
	//
	// Optional/non-critical component in merged receive mode.
	// If it fails, WAL receiving must continue. Errors are logged only.

	d.wg.Add(1)
	go func() {
		defer d.wg.Done()

		defer func() {
			if r := recover(); r != nil {
				d.loggr.Error("basebackup supervisor panicked",
					slog.Any("panic", r),
					slog.String("goroutine", "basebackup-supervisor"),
				)
			}
		}()

		if err := basebackupSupervisor.RunCronDaemon(ctx); err != nil {
			if errors.Is(err, context.Canceled) {
				return
			}

			d.loggr.Error("basebackup supervisor failed", slog.Any("err", err))
			return
		}
	}()

	d.loggr.Info("wal-receiver started")

	if err := receiver.Run(ctx); err != nil {
		if errors.Is(err, context.Canceled) {
			d.loggr.Info("wal-receiver stopped", slog.String("reason", "context canceled"))
			return
		}

		d.sendFatalErr(fmt.Errorf("streaming failed: %w", err))
		return
	}

	d.loggr.Info("wal-receiver stopped")
}

// connectPostgres opens the replication connection used by the WAL receiver,
// retrying until PostgreSQL is reachable. With no_loop it gives up after ~5
// minutes, as before; otherwise it waits until shutdown.
//
// NOTE: pgrw is responsible for closing it, even during reconnects.
// NOTE: do not share this connection between wal-streaming and basebackup-streaming.
func connectPostgres(ctx context.Context, loggr *slog.Logger, opts *ReceiveModeOpts) (*xlog.StreamingConn, error) {
	maxAttempts := 0 // until ctx is done
	if opts.NoLoop {
		maxAttempts = 60 // 5s * 60 = 5m
	}
	streamingConn, err := retry.Do(ctx, retry.Policy{
		Delay:       5 * time.Second,
		MaxAttempts: maxAttempts,
		Logger:      loggr.With("retry", "open-conn:mode-receive"),
	}, func(ctx context.Context) (*xlog.StreamingConn, error) {
		return xlog.OpenReplicationConn(ctx, loggr, opts.Slot)
	})
	if err != nil {
		return nil, err
	}
	if err := checkStreamingConn(streamingConn); err != nil {
		return nil, err
	}
	return streamingConn, nil
}

func initMetricsWhenEnabled(ctx context.Context, cfg *config.Config, loggr *slog.Logger) {
	if cfg.Metrics.Enable {
		loggr.Debug("init prom metrics")
		receivemetrics.InitPromMetrics(ctx)
		backupmetrics.InitPromMetrics(ctx)
	}
}

func checkStreamingConn(streamingConn *xlog.StreamingConn) error {
	// ensure required props
	if streamingConn.StartupInfo == nil {
		return fmt.Errorf("pgrw initialization: streamingConn.StartupInfo cannot be nil")
	}
	if streamingConn.StartupInfo.WalSegSz == 0 {
		return fmt.Errorf("pgrw initialization: streamingConn.WalSegSz cannot be 0")
	}
	return nil
}

// walUploadPartSize is the S3 multipart part size for streamed (compressed
// and/or encrypted) WAL uploads. It equals the default WAL segment size, so a
// default segment is one part; larger segments simply use several parts. It is
// fixed so WAL storage can be set up before PostgreSQL is reachable.
const walUploadPartSize = 16 * 1024 * 1024

func initWalStorage(loggr *slog.Logger, opts *ReceiveModeOpts) (*st.VariadicStorage, error) {
	loggr.Info("init wal storage", slog.Int64("multipart_part_size", walUploadPartSize))

	return api.SetupStorage(&api.SetupStorageOpts{
		BaseDir:         opts.ReceiveDirectory,
		SubPath:         config.LocalFSStorageSubpath,
		S3PartSizeBytes: walUploadPartSize,
	})
}

func initBasebackupStorage(baseDir string) (st.Storage, error) {
	return api.SetupStorage(&api.SetupStorageOpts{
		BaseDir: filepath.ToSlash(baseDir),
		SubPath: config.BaseBackupSubpath,
	})
}
