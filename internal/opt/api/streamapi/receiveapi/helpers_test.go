package receiveapi

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	st "github.com/pgrwl/pgrwl/internal/opt/shared/storecrypt"
)

// failingGet fails every Get under one backup with an error other than "not found".
type failingGet struct {
	st.Storage
	label string
}

func (f failingGet) Get(ctx context.Context, path string) (io.ReadCloser, error) {
	if strings.HasPrefix(path, f.label+"/") {
		return nil, errors.New("503 slow down")
	}
	return f.Storage.Get(ctx, path)
}

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o750))
	require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
}
