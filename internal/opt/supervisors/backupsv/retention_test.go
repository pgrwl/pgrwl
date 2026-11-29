package backupsv

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/jackc/pglogrepl"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pgrwl/pgrwl/config"
	"github.com/pgrwl/pgrwl/internal/opt/basebackup/backupdto"
	st "github.com/pgrwl/pgrwl/internal/opt/shared/storecrypt"
)

const testWalSegSz = 16 * 1024 * 1024

func ids(bs []backupInfo) []string {
	out := make([]string, 0, len(bs))
	for _, b := range bs {
		out = append(out, b.id)
	}
	return out
}

func TestPlanRetention(t *testing.T) {
	now := time.Date(2026, 5, 2, 8, 0, 0, 0, time.UTC)
	at := func(h int) time.Time { return now.Add(-time.Duration(h) * time.Hour) }
	backups := []backupInfo{ // unsorted on purpose
		{id: "b3", startedAt: at(1)},
		{id: "b1", startedAt: at(10)},
		{id: "b2", startedAt: at(5)},
	}

	tests := []struct {
		name       string
		window     time.Duration
		keepLast   int
		wantAnchor string
		wantDelete []string
	}{
		{"newest backup at or before window start is the anchor", 6 * time.Hour, 1, "b1", []string{}},
		{"older backups than the anchor are deleted", 2 * time.Hour, 1, "b2", []string{"b1"}},
		{"backup exactly at window start is the anchor", 5 * time.Hour, 1, "b2", []string{"b1"}},
		{"all backups before the window start: newest is the anchor", 30 * time.Minute, 1, "b3", []string{"b1", "b2"}},
		{"keep_last moves the anchor earlier", 30 * time.Minute, 2, "b2", []string{"b1"}},
		{"keep_last above the count keeps everything", 30 * time.Minute, 10, "b1", []string{}},
		{"keep_last below 1 means 1", 30 * time.Minute, 0, "b3", []string{"b1", "b2"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			anchor, del := planRetention(backups, tt.window, tt.keepLast, now)
			assert.Equal(t, tt.wantAnchor, anchor.id)
			assert.Equal(t, tt.wantDelete, ids(del))
		})
	}

	t.Run("every backup newer than the window start: oldest is the anchor", func(t *testing.T) {
		anchor, del := planRetention(backups, 24*time.Hour, 1, now)
		assert.Equal(t, "b1", anchor.id)
		assert.Empty(t, del)
	})
}

func TestWalSegmentName(t *testing.T) {
	tests := []struct {
		path string
		want string
		ok   bool
	}{
		{"00000001000000140000003B", "00000001000000140000003B", true},
		{"00000001000000140000003b", "00000001000000140000003B", true},
		{"00000001000000140000003B.gz", "00000001000000140000003B", true},
		{"00000001000000140000003B.zst.aes", "00000001000000140000003B", true},
		{"00000001000000140000003B.partial", "00000001000000140000003B", true},
		{"00000001000000140000003B.partial.zst.aes", "00000001000000140000003B", true},
		{"some/dir/00000001000000140000003B", "00000001000000140000003B", true},
		{"00000002.history", "", false},
		{"00000002.history.gz", "", false},
		{"README.txt", "", false},
		{"00000001000000140000003", "", false},
		{"0000000100000014000000ZZ", "", false},
	}
	for _, tt := range tests {
		got, ok := walSegmentName(tt.path)
		assert.Equal(t, tt.ok, ok, tt.path)
		assert.Equal(t, tt.want, got, tt.path)
	}
}

func TestFirstWAL(t *testing.T) {
	lsn := func(s string) pglogrepl.LSN {
		l, err := pglogrepl.ParseLSN(s)
		require.NoError(t, err)
		return l
	}

	t.Run("start LSN and timeline", func(t *testing.T) {
		m := &backupdto.Result{TimelineID: 1, StartLSN: lsn("3C/D7000028")}
		assert.Equal(t, "000000010000003C000000D7", firstWAL(m, testWalSegSz))
	})
	t.Run("first valid manifest WAL range wins, with its timeline", func(t *testing.T) {
		m := &backupdto.Result{
			TimelineID: 1, StartLSN: lsn("3C/D7000028"),
			Manifest: &backupdto.BackupManifest{WALRanges: []backupdto.ManifestWALRange{
				{Timeline: 3, StartLSN: "garbage"},
				{Timeline: 2, StartLSN: "3C/D9000028"},
				{Timeline: 2, StartLSN: "3C/DA000028"},
			}},
		}
		assert.Equal(t, "000000020000003C000000D9", firstWAL(m, testWalSegSz))
	})
	t.Run("unknown", func(t *testing.T) {
		assert.Empty(t, firstWAL(&backupdto.Result{}, testWalSegSz))
		assert.Empty(t, firstWAL(&backupdto.Result{TimelineID: 1, StartLSN: lsn("3C/D7000028")}, 0))
	})
}

// --- ApplyRetention against real local storage ---

type retentionEnv struct {
	backupDir, walDir string
	opts              *BackupSupervisorOpts
}

// newRetentionEnv: local backup and WAL storage, recovery window 1h, keep_last 1.
func newRetentionEnv(t *testing.T) *retentionEnv {
	t.Helper()
	root := t.TempDir()
	e := &retentionEnv{backupDir: filepath.Join(root, "backups"), walDir: filepath.Join(root, "wal")}

	backupStor, err := st.NewLocal(&st.LocalStorageOpts{BaseDir: e.backupDir})
	require.NoError(t, err)
	walLocal, err := st.NewLocal(&st.LocalStorageOpts{BaseDir: e.walDir})
	require.NoError(t, err)
	walStor, err := st.NewVariadicStorage(walLocal, st.Algorithms{}, "")
	require.NoError(t, err)

	keepLast := 1
	e.opts = &BackupSupervisorOpts{
		Directory:      root,
		WalSegSz:       testWalSegSz,
		BasebackupStor: backupStor,
		WalStor:        walStor,
		Cfg: &config.Config{Retention: config.RetentionConfig{
			Enable:             true,
			Type:               config.RetentionTypeRecoveryWindow,
			KeepDurationParsed: time.Hour,
			KeepLast:           &keepLast,
		}},
	}
	return e
}

func (e *retentionEnv) file(t *testing.T, path, content string) {
	t.Helper()
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o750))
	require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
}

func (e *retentionEnv) backup(t *testing.T, id string, startedAt time.Time, startLSN string) {
	t.Helper()
	lsn, err := pglogrepl.ParseLSN(startLSN)
	require.NoError(t, err)
	data, err := json.Marshal(backupdto.Result{TimelineID: 1, StartLSN: lsn, StartedAt: startedAt, BytesTotal: 42})
	require.NoError(t, err)
	e.file(t, filepath.Join(e.backupDir, id, id+".json"), string(data))
	e.file(t, filepath.Join(e.backupDir, id, "base.tar"), "payload")
}

func exists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

func TestApplyRetention(t *testing.T) {
	now := time.Now().UTC()
	e := newRetentionEnv(t)

	e.backup(t, "20260502065500", now.Add(-4*time.Hour), "3C/D7000028")    // older than anchor: deleted
	e.backup(t, "20260502070500", now.Add(-2*time.Hour), "3C/D9000028")    // anchor
	e.backup(t, "20260502071500", now.Add(-30*time.Minute), "3C/DA000028") // newer: kept
	e.file(t, filepath.Join(e.backupDir, "20260502070000", "20260502070000.json"), "{broken")

	for _, name := range []string{
		"000000010000003C000000D7",         // before anchor: deleted
		"000000010000003C000000D8.partial", // before anchor: deleted
		"000000010000003C000000D9",         // anchor's first WAL: kept
		"000000010000003C000000DA",
		"000000010000003C000000DC.partial",
		"00000002.history",
		"README.txt",
		"nested/000000010000003C000000D7",
	} {
		e.file(t, filepath.Join(e.walDir, name), "x")
	}

	require.NoError(t, ApplyRetention(context.Background(), e.opts))

	assert.False(t, exists(filepath.Join(e.backupDir, "20260502065500")))
	assert.True(t, exists(filepath.Join(e.backupDir, "20260502070500")))
	assert.True(t, exists(filepath.Join(e.backupDir, "20260502071500")))
	assert.True(t, exists(filepath.Join(e.backupDir, "20260502070000")), "broken backups are never deleted")

	assert.False(t, exists(filepath.Join(e.walDir, "000000010000003C000000D7")))
	assert.False(t, exists(filepath.Join(e.walDir, "000000010000003C000000D8.partial")))
	for _, kept := range []string{
		"000000010000003C000000D9", "000000010000003C000000DA", "000000010000003C000000DC.partial",
		"00000002.history", "README.txt", "nested/000000010000003C000000D7",
	} {
		assert.True(t, exists(filepath.Join(e.walDir, kept)), kept)
	}
}

func TestApplyRetentionDisabled(t *testing.T) {
	e := newRetentionEnv(t)
	e.opts.Cfg.Retention.Enable = false
	e.backup(t, "old", time.Now().Add(-48*time.Hour), "3C/D7000028")
	e.backup(t, "new", time.Now().Add(-24*time.Hour), "3C/D9000028")

	require.NoError(t, ApplyRetention(context.Background(), e.opts))
	assert.True(t, exists(filepath.Join(e.backupDir, "old")))
}

func TestApplyRetentionUnsupportedType(t *testing.T) {
	e := newRetentionEnv(t)
	e.opts.Cfg.Retention.Type = "keep_forever"
	require.Error(t, ApplyRetention(context.Background(), e.opts))
}

type failingDeleteDir struct{ st.Storage }

func (failingDeleteDir) DeleteDir(context.Context, string) error { return errors.New("boom") }

func TestApplyRetentionBackupDeleteFailureKeepsWAL(t *testing.T) {
	e := newRetentionEnv(t)
	e.opts.BasebackupStor = failingDeleteDir{e.opts.BasebackupStor}
	e.backup(t, "old", time.Now().Add(-48*time.Hour), "3C/D7000028")
	e.backup(t, "new", time.Now().Add(-24*time.Hour), "3C/D9000028")
	e.file(t, filepath.Join(e.walDir, "000000010000003C000000D7"), "x")

	require.Error(t, ApplyRetention(context.Background(), e.opts))
	assert.True(t, exists(filepath.Join(e.walDir, "000000010000003C000000D7")), "no WAL deleted when backup deletion fails")
}

func TestApplyRetentionNoBackups(t *testing.T) {
	e := newRetentionEnv(t)
	e.file(t, filepath.Join(e.walDir, "000000010000003C000000D7"), "x")
	require.NoError(t, ApplyRetention(context.Background(), e.opts))
	assert.True(t, exists(filepath.Join(e.walDir, "000000010000003C000000D7")))
}
