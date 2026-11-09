package middleware

import (
	"fmt"
	"net/http"
	"testing"

	"emperror.dev/errors"

	"github.com/pterodactyl/wings/internal/ufs"
)

func TestAsFilesystemErrorMapsMissingPathsTo404(t *testing.T) {
	missing := &ufs.PathError{Op: "openat2", Path: "a.dat", Err: ufs.ErrNotExist}

	for name, err := range map[string]error{
		"raw":     missing,
		"stacked": errors.WithStackDepthIf(missing, 1),
	} {
		if status, _ := NewError(err).asFilesystemError(); status != http.StatusNotFound {
			t.Errorf("%s: expected 404, got %d", name, status)
		}
	}
}

func TestAsFilesystemErrorLeavesOtherFailuresAlone(t *testing.T) {
	if status, msg := NewError(fmt.Errorf("permission denied")).asFilesystemError(); status != 0 || msg != "" {
		t.Errorf("expected no mapping, got %d %q", status, msg)
	}
}
