package router

import (
	"archive/tar"
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/klauspost/pgzip"
	"github.com/stretchr/testify/require"

	"github.com/pterodactyl/wings/config"
	"github.com/pterodactyl/wings/internal/bandwidth"
	"github.com/pterodactyl/wings/remote"
	"github.com/pterodactyl/wings/server"
)

const (
	migrateSourceUuid = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	migrateDestUuid   = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
)

type migrateTest struct {
	engine     http.Handler
	sourceRoot string
	destRoot   string
}

func newMigrateTest(t *testing.T) *migrateTest {
	t.Helper()
	previous := config.Get()
	t.Cleanup(func() { config.Set(previous) })
	t.Cleanup(func() { bandwidth.SetMbps(0) })

	cfg, err := config.NewAtPath(filepath.Join(t.TempDir(), "config.yml"))
	require.NoError(t, err)
	cfg.AuthenticationToken = "test-token"
	cfg.PanelLocation = "http://panel.test"
	cfg.System.Data = t.TempDir()
	cfg.System.User.Uid = os.Getuid()
	cfg.System.User.Gid = os.Getgid()
	config.Set(cfg)
	initTestDatabase(t)

	manager := server.NewEmptyManager(nil)
	add := func(id string, denylist []string) *server.Server {
		settings, err := json.Marshal(map[string]any{"uuid": id, "egg": map[string]any{"file_denylist": denylist}})
		require.NoError(t, err)
		s, err := manager.InitServer(id, remote.ServerConfigurationResponse{Settings: settings, ProcessConfiguration: &remote.ProcessConfiguration{}})
		require.NoError(t, err)
		t.Cleanup(s.CtxCancel)
		manager.Add(s)
		return s
	}
	src := add(migrateSourceUuid, []string{"secret.txt"})
	dst := add(migrateDestUuid, nil)

	m := &migrateTest{engine: Configure(manager, nil), sourceRoot: src.Filesystem().Path(), destRoot: dst.Filesystem().Path()}
	for name, content := range map[string]string{
		"server.properties":                "motd=hi",
		"world/region/r.0.0.mca":           string(bytes.Repeat([]byte{1, 2, 3}, 200_000)),
		".wine/drive_c/windows/system.ini": "[boot]",
		"secret.txt":                       "hidden",
	} {
		p := filepath.Join(m.sourceRoot, name)
		require.NoError(t, os.MkdirAll(filepath.Dir(p), 0o755))
		require.NoError(t, os.WriteFile(p, []byte(content), 0o644))
	}
	require.NoError(t, os.MkdirAll(filepath.Join(m.sourceRoot, "empty"), 0o755))
	require.NoError(t, os.MkdirAll(filepath.Join(m.sourceRoot, ".wine/dosdevices"), 0o755))
	require.NoError(t, os.Symlink("../drive_c", filepath.Join(m.sourceRoot, ".wine/dosdevices/c:")))
	return m
}

func (m *migrateTest) do(t *testing.T, method, serverUuid, path string, body any) (int, map[string]any) {
	t.Helper()
	var r bytes.Buffer
	if body != nil {
		require.NoError(t, json.NewEncoder(&r).Encode(body))
	}
	req := httptest.NewRequest(method, "/api/servers/"+serverUuid+"/files"+path, &r)
	req.Header.Set("Authorization", "Bearer test-token")
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	m.engine.ServeHTTP(w, req)
	out := map[string]any{}
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	return w.Code, out
}

// wait polls the job until it is no longer running.
func (m *migrateTest) wait(t *testing.T, id string) map[string]any {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		status, job := m.do(t, http.MethodGet, migrateDestUuid, "/migrate-from/"+id, nil)
		require.Equal(t, http.StatusOK, status)
		if job["status"] != "running" {
			return job
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("migration did not finish")
	return nil
}

func (m *migrateTest) requireCopied(t *testing.T) {
	t.Helper()
	read := func(name string) string {
		b, err := os.ReadFile(filepath.Join(m.destRoot, name))
		require.NoError(t, err, name)
		return string(b)
	}
	require.Equal(t, "motd=hi", read("server.properties"))
	require.Equal(t, string(bytes.Repeat([]byte{1, 2, 3}, 200_000)), read("world/region/r.0.0.mca"))
	require.Equal(t, "[boot]", read(".wine/drive_c/windows/system.ini"))
	st, err := os.Stat(filepath.Join(m.destRoot, "empty"))
	require.NoError(t, err)
	require.True(t, st.IsDir())
	target, err := os.Readlink(filepath.Join(m.destRoot, ".wine/dosdevices/c:"))
	require.NoError(t, err)
	require.Equal(t, "../drive_c", target)
	_, err = os.Stat(filepath.Join(m.destRoot, "secret.txt"))
	require.True(t, os.IsNotExist(err), "denylisted source files are not sent")
}

func TestMigrateFromSameNode(t *testing.T) {
	m := newMigrateTest(t)
	status, job := m.do(t, http.MethodPost, migrateDestUuid, "/migrate-from", map[string]any{
		"source_server": migrateSourceUuid, "bandwidth_limit_mbps": 500,
	})
	require.Equal(t, http.StatusAccepted, status, job)
	require.EqualValues(t, 500, bandwidth.Mbps())

	job = m.wait(t, job["id"].(string))
	require.Equal(t, "completed", job["status"], job)
	require.EqualValues(t, 3, job["files"])
	require.Greater(t, job["bytes"].(float64), float64(600_000))
	m.requireCopied(t)

	// A second migration over the same files overwrites them.
	status, job = m.do(t, http.MethodPost, migrateDestUuid, "/migrate-from", map[string]any{"source_server": migrateSourceUuid})
	require.Equal(t, http.StatusAccepted, status)
	require.Equal(t, "completed", m.wait(t, job["id"].(string))["status"])
	m.requireCopied(t)
}

func TestMigrateFromRemoteNode(t *testing.T) {
	m := newMigrateTest(t)
	source := httptest.NewServer(m.engine)
	defer source.Close()

	status, job := m.do(t, http.MethodPost, migrateDestUuid, "/migrate-from", map[string]any{
		"source_server": migrateSourceUuid, "source_url": source.URL, "source_token": "test-token", "bandwidth_limit_mbps": 0,
	})
	require.Equal(t, http.StatusAccepted, status, job)
	job = m.wait(t, job["id"].(string))
	require.Equal(t, "completed", job["status"], job)
	require.Greater(t, job["received"].(float64), float64(0))
	m.requireCopied(t)
}

func TestMigrateFromRemoteRequiresTheCompletionTrailer(t *testing.T) {
	m := newMigrateTest(t)
	// A well-formed archive without the source's "ok" trailer is what a source
	// that failed part-way sends; it must not count as a finished migration.
	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		gz := pgzip.NewWriter(w)
		tw := tar.NewWriter(gz)
		_ = tw.WriteHeader(&tar.Header{Name: "partial.txt", Mode: 0o644, Size: 2, Typeflag: tar.TypeReg})
		_, _ = tw.Write([]byte("hi"))
		_ = tw.Close()
		_ = gz.Close()
	}))
	defer fake.Close()

	status, job := m.do(t, http.MethodPost, migrateDestUuid, "/migrate-from", map[string]any{
		"source_server": migrateSourceUuid, "source_url": fake.URL, "source_token": "x",
	})
	require.Equal(t, http.StatusAccepted, status)
	job = m.wait(t, job["id"].(string))
	require.Equal(t, "failed", job["status"])
	require.Contains(t, job["error"], "could not send every file")
}

func TestMigrateFromValidatesTheRequest(t *testing.T) {
	m := newMigrateTest(t)
	status, _ := m.do(t, http.MethodPost, migrateDestUuid, "/migrate-from", map[string]any{"source_server": "nope"})
	require.Equal(t, http.StatusBadRequest, status)
	status, _ = m.do(t, http.MethodPost, migrateDestUuid, "/migrate-from", map[string]any{"source_server": migrateDestUuid})
	require.Equal(t, http.StatusBadRequest, status)
	status, _ = m.do(t, http.MethodPost, migrateDestUuid, "/migrate-from", map[string]any{"source_server": migrateSourceUuid, "source_url": "ftp://x"})
	require.Equal(t, http.StatusBadRequest, status)
	status, _ = m.do(t, http.MethodGet, migrateDestUuid, "/migrate-from/unknown", nil)
	require.Equal(t, http.StatusNotFound, status)
}
