package router

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestSymlinkRoutes(t *testing.T) {
	d := newDenylistTest(t)
	readlink := func(name string) string {
		target, err := os.Readlink(filepath.Join(d.root, name))
		require.NoError(t, err)
		return target
	}

	// Wine keeps its drive letters as links to directories.
	require.NoError(t, os.MkdirAll(filepath.Join(d.root, ".wine/drive_c"), 0o755))
	require.NoError(t, os.MkdirAll(filepath.Join(d.root, ".wine/dosdevices"), 0o755))
	require.NoError(t, os.Symlink("../drive_c", filepath.Join(d.root, ".wine/dosdevices/c:")))
	require.NoError(t, os.Symlink("/", filepath.Join(d.root, ".wine/dosdevices/z:")))

	t.Run("reads the raw target without following it", func(t *testing.T) {
		status, body := d.do(t, http.MethodGet, "/symlink?file=/.wine/dosdevices/c:", nil)
		require.Equal(t, http.StatusOK, status, string(body))
		var out struct{ Target string }
		require.NoError(t, json.Unmarshal(body, &out))
		require.Equal(t, "../drive_c", out.Target)

		status, body = d.do(t, http.MethodGet, "/symlink?file=.wine/dosdevices/z:", nil)
		require.Equal(t, http.StatusOK, status, string(body))
		require.NoError(t, json.Unmarshal(body, &out))
		require.Equal(t, "/", out.Target)
	})

	t.Run("refuses what is not a readable link", func(t *testing.T) {
		status, _ := d.do(t, http.MethodGet, "/symlink?file=/open.txt", nil)
		require.Equal(t, http.StatusBadRequest, status)
		status, _ = d.do(t, http.MethodGet, "/symlink?file=/.wine", nil)
		require.Equal(t, http.StatusBadRequest, status)
		status, _ = d.do(t, http.MethodGet, "/symlink?file=/missing", nil)
		require.Equal(t, http.StatusNotFound, status)
		status, _ = d.do(t, http.MethodGet, "/symlink?file=/blocked.txt", nil)
		require.Equal(t, http.StatusForbidden, status)
	})

	t.Run("creates relative links inside the server", func(t *testing.T) {
		status, body := d.do(t, http.MethodPost, "/symlink", map[string]string{"path": "/copy/dosdevices/c:", "target": "../drive_c"})
		require.Equal(t, http.StatusNoContent, status, string(body))
		require.Equal(t, "../drive_c", readlink("copy/dosdevices/c:"))

		// Same link again is a no-op; a different target replaces the link.
		status, _ = d.do(t, http.MethodPost, "/symlink", map[string]string{"path": "copy/dosdevices/c:", "target": "../drive_c"})
		require.Equal(t, http.StatusNoContent, status)
		status, _ = d.do(t, http.MethodPost, "/symlink", map[string]string{"path": "copy/dosdevices/c:", "target": "../drive_d"})
		require.Equal(t, http.StatusNoContent, status)
		require.Equal(t, "../drive_d", readlink("copy/dosdevices/c:"))

		status, _ = d.do(t, http.MethodPost, "/symlink", map[string]string{"path": "link.txt", "target": "sub/ok.txt"})
		require.Equal(t, http.StatusNoContent, status)
		require.Equal(t, "sub/ok.txt", readlink("link.txt"))
	})

	t.Run("refuses links that leave the server", func(t *testing.T) {
		for _, target := range []string{"/", "/etc/passwd", "..", "../..", "../../etc", "sub/../../x"} {
			status, _ := d.do(t, http.MethodPost, "/symlink", map[string]string{"path": "bad", "target": target})
			require.Equal(t, http.StatusBadRequest, status, target)
			_, err := os.Lstat(filepath.Join(d.root, "bad"))
			require.True(t, os.IsNotExist(err), target)
		}
		status, _ := d.do(t, http.MethodPost, "/symlink", map[string]string{"path": "a/b/bad", "target": "../../../x"})
		require.Equal(t, http.StatusBadRequest, status)
	})

	t.Run("respects the denylist and existing entries", func(t *testing.T) {
		status, _ := d.do(t, http.MethodPost, "/symlink", map[string]string{"path": "to-blocked", "target": "blocked.txt"})
		require.Equal(t, http.StatusForbidden, status)
		status, _ = d.do(t, http.MethodPost, "/symlink", map[string]string{"path": "protected/link", "target": "../open.txt"})
		require.Equal(t, http.StatusForbidden, status)

		status, _ = d.do(t, http.MethodPost, "/symlink", map[string]string{"path": "open.txt", "target": "sub/ok.txt"})
		require.Equal(t, http.StatusConflict, status)
		content, err := os.ReadFile(filepath.Join(d.root, "open.txt"))
		require.NoError(t, err)
		require.Equal(t, "public", string(content))

		status, _ = d.do(t, http.MethodPost, "/symlink", map[string]string{"path": "sub", "target": "open.txt"})
		require.Equal(t, http.StatusConflict, status)
	})
}
