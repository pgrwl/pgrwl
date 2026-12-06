package receiveapi

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pgrwl/pgrwl/internal/opt/basebackup/backupdto"
	st "github.com/pgrwl/pgrwl/internal/opt/shared/storecrypt"
	"github.com/pgrwl/pgrwl/internal/opt/supervisors/backupsv"
)

func TestBackupEntryStatus(t *testing.T) {
	dir := t.TempDir()
	local, err := st.NewLocal(&st.LocalStorageOpts{BaseDir: dir})
	require.NoError(t, err)
	stor, err := st.NewVariadicStorage(local, st.Algorithms{}, "")
	require.NoError(t, err)

	manifest, err := json.Marshal(backupdto.Result{BytesTotal: 1024 * 1024 * 1024})
	require.NoError(t, err)
	writeFile(t, filepath.Join(dir, "20261206032900", "20261206032900.json"), string(manifest))
	writeFile(t, filepath.Join(dir, "20261206032900", "base.tar"), "data")
	writeFile(t, filepath.Join(dir, "20261206033000", "base.tar"), "data")
	writeFile(t, filepath.Join(dir, "20261206032200", "base.tar"), "data")
	require.NoError(t, os.MkdirAll(filepath.Join(dir, "20261206032300"), 0o750))
	writeFile(t, filepath.Join(dir, "20261206032400", "20261206032400.json"), string(manifest))

	runStarted := time.Date(2026, 12, 6, 3, 30, 0, 0, time.UTC)
	running := &backupsv.BackupRunState{Running: true, BackupID: "20261206033000", StartedAt: &runStarted}

	tests := []struct {
		name       string
		stor       st.Storage
		label      string
		running    *backupsv.BackupRunState
		wantListed bool
		wantStatus string
	}{
		{"manifest present", stor, "20261206032900", running, true, backupStatusCompleted},
		{"current run", stor, "20261206033000", running, true, backupStatusRunning},
		{"data without manifest", stor, "20261206032200", running, true, backupStatusIncomplete},
		{"data without manifest and no scheduler status", stor, "20261206033000", nil, true, backupStatusIncomplete},
		{"empty folder of a deleted backup", stor, "20261206032300", running, false, ""},
		{"manifest read error", failingGet{Storage: stor, label: "20261206032400"}, "20261206032400", running, true, backupStatusError},
	}

	s := &svc{l: slog.New(slog.NewTextHandler(io.Discard, nil))}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			b, listed := s.backupEntry(context.Background(), tt.stor, tt.label, tt.running)
			require.Equal(t, tt.wantListed, listed)
			if !listed {
				return
			}
			assert.Equal(t, tt.wantStatus, b.Status)
			assert.Equal(t, "pgrwl_"+tt.label, b.Label)
		})
	}

	t.Run("completed backup carries manifest data", func(t *testing.T) {
		b, _ := s.backupEntry(context.Background(), stor, "20261206032900", nil)
		assert.InDelta(t, 1.0, b.SizeGB, 0.001)
	})

	t.Run("current run carries its start time", func(t *testing.T) {
		b, _ := s.backupEntry(context.Background(), stor, "20261206033000", running)
		assert.Equal(t, runStarted, b.Started)
	})
}
