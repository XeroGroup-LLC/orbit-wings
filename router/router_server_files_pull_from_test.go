package router

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/pterodactyl/wings/config"
	"github.com/pterodactyl/wings/remote"
	"github.com/pterodactyl/wings/server"
)

const (
	pullFromDestUuid   = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	pullFromSourceUuid = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
	pullFromToken      = "test-token"
)

type pullFromNode struct {
	url   string
	roots map[string]string
}

func setupPullFromConfig(t *testing.T) {
	t.Helper()
	previous := config.Get()
	t.Cleanup(func() { config.Set(previous) })
	cfg, err := config.NewAtPath(filepath.Join(t.TempDir(), "config.yml"))
	require.NoError(t, err)
	cfg.AuthenticationToken = pullFromToken
	cfg.PanelLocation = "http://panel.test"
	cfg.System.Data = t.TempDir()
	cfg.System.User.Uid = os.Getuid()
	cfg.System.User.Gid = os.Getgid()
	config.Set(cfg)
	initTestDatabase(t)
}

// newPullFromNode starts a Wings router hosting the given servers.
func newPullFromNode(t *testing.T, uuids ...string) *pullFromNode {
	t.Helper()
	manager := server.NewEmptyManager(nil)
	roots := map[string]string{}
	for _, id := range uuids {
		settings, err := json.Marshal(map[string]any{"uuid": id, "build": map[string]any{"disk_space": 0}})
		require.NoError(t, err)
		s, err := manager.InitServer(id, remote.ServerConfigurationResponse{Settings: settings, ProcessConfiguration: &remote.ProcessConfiguration{}})
		require.NoError(t, err)
		t.Cleanup(s.CtxCancel)
		manager.Add(s)
		require.NoError(t, os.MkdirAll(s.Filesystem().Path(), 0o755))
		roots[id] = s.Filesystem().Path()
	}
	srv := httptest.NewServer(Configure(manager, nil))
	t.Cleanup(srv.Close)
	return &pullFromNode{url: srv.URL, roots: roots}
}

func pullFromDo(t *testing.T, method, url string, body any) (int, map[string]any) {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		require.NoError(t, json.NewEncoder(&buf).Encode(body))
	}
	req, err := http.NewRequest(method, url, &buf)
	require.NoError(t, err)
	req.Header.Set("Authorization", "Bearer "+pullFromToken)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	res, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	defer res.Body.Close()
	out := map[string]any{}
	_ = json.NewDecoder(res.Body).Decode(&out)
	return res.StatusCode, out
}

func pullFromWait(t *testing.T, node *pullFromNode, id string) map[string]any {
	t.Helper()
	var last map[string]any
	require.Eventually(t, func() bool {
		code, body := pullFromDo(t, http.MethodGet, node.url+"/api/servers/"+pullFromDestUuid+"/files/pull-from/"+id, nil)
		require.Equal(t, http.StatusOK, code)
		last = body
		return body["status"] != "running"
	}, 10*time.Second, 20*time.Millisecond)
	return last
}

func writeRandom(t *testing.T, p string, size int) []byte {
	t.Helper()
	b := make([]byte, size)
	_, _ = rand.Read(b)
	require.NoError(t, os.MkdirAll(filepath.Dir(p), 0o755))
	require.NoError(t, os.WriteFile(p, b, 0o644))
	return b
}

func TestPullFromSameNode(t *testing.T) {
	setupPullFromConfig(t)
	node := newPullFromNode(t, pullFromDestUuid, pullFromSourceUuid)
	want := writeRandom(t, filepath.Join(node.roots[pullFromSourceUuid], "world", "region.dat"), 3<<20)

	code, body := pullFromDo(t, http.MethodPost, node.url+"/api/servers/"+pullFromDestUuid+"/files/pull-from", map[string]any{
		"source_server": pullFromSourceUuid,
		"source_path":   "/world/region.dat",
		"destination":   "/imported/world/region.dat",
		"expected_size": len(want),
		"mode":          0o640,
	})
	require.Equal(t, http.StatusAccepted, code, body)
	require.Equal(t, "running", body["status"])

	final := pullFromWait(t, node, body["id"].(string))
	require.Equal(t, "completed", final["status"], final)
	require.EqualValues(t, len(want), final["total"])
	require.EqualValues(t, len(want), final["transferred"])

	dest := filepath.Join(node.roots[pullFromDestUuid], "imported", "world", "region.dat")
	got, err := os.ReadFile(dest)
	require.NoError(t, err)
	require.True(t, bytes.Equal(want, got))
	st, err := os.Stat(dest)
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0o640), st.Mode().Perm())
}

func TestPullFromRemoteNode(t *testing.T) {
	setupPullFromConfig(t)
	source := newPullFromNode(t, pullFromSourceUuid)
	dest := newPullFromNode(t, pullFromDestUuid)
	want := writeRandom(t, filepath.Join(source.roots[pullFromSourceUuid], "big file.bin"), 5<<20)

	code, body := pullFromDo(t, http.MethodPost, dest.url+"/api/servers/"+pullFromDestUuid+"/files/pull-from", map[string]any{
		"source_server": pullFromSourceUuid,
		"source_path":   "/big file.bin",
		"destination":   "/big file.bin",
		"expected_size": len(want),
		"mode":          0o644,
		"source_url":    source.url,
		"source_token":  pullFromToken,
	})
	require.Equal(t, http.StatusAccepted, code, body)

	final := pullFromWait(t, dest, body["id"].(string))
	require.Equal(t, "completed", final["status"], final)
	got, err := os.ReadFile(filepath.Join(dest.roots[pullFromDestUuid], "big file.bin"))
	require.NoError(t, err)
	require.True(t, bytes.Equal(want, got))
}

func TestPullFromSizeMismatchKeepsExistingFile(t *testing.T) {
	setupPullFromConfig(t)
	node := newPullFromNode(t, pullFromDestUuid, pullFromSourceUuid)
	writeRandom(t, filepath.Join(node.roots[pullFromSourceUuid], "a.bin"), 1000)
	existing := writeRandom(t, filepath.Join(node.roots[pullFromDestUuid], "a.bin"), 10)

	code, body := pullFromDo(t, http.MethodPost, node.url+"/api/servers/"+pullFromDestUuid+"/files/pull-from", map[string]any{
		"source_server": pullFromSourceUuid,
		"source_path":   "a.bin",
		"destination":   "a.bin",
		"expected_size": 999,
	})
	require.Equal(t, http.StatusAccepted, code, body)
	final := pullFromWait(t, node, body["id"].(string))
	require.Equal(t, "failed", final["status"])
	require.Contains(t, final["error"], "changed size")

	got, err := os.ReadFile(filepath.Join(node.roots[pullFromDestUuid], "a.bin"))
	require.NoError(t, err)
	require.Equal(t, existing, got)
}

func TestPullFromRemoteShortBodyRemovesPartialFile(t *testing.T) {
	setupPullFromConfig(t)
	dest := newPullFromNode(t, pullFromDestUuid)
	// A source that promises nothing about length and then sends too little.
	source := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		require.Equal(t, "Bearer "+pullFromToken, r.Header.Get("Authorization"))
		require.Equal(t, "/api/servers/"+pullFromSourceUuid+"/files/contents", r.URL.Path)
		w.(http.Flusher).Flush()
		_, _ = w.Write(make([]byte, 100))
	}))
	t.Cleanup(source.Close)

	code, body := pullFromDo(t, http.MethodPost, dest.url+"/api/servers/"+pullFromDestUuid+"/files/pull-from", map[string]any{
		"source_server": pullFromSourceUuid,
		"source_path":   "x.bin",
		"destination":   "x.bin",
		"expected_size": 5000,
		"source_url":    source.URL,
		"source_token":  pullFromToken,
	})
	require.Equal(t, http.StatusAccepted, code, body)
	final := pullFromWait(t, dest, body["id"].(string))
	require.Equal(t, "failed", final["status"])
	_, err := os.Stat(filepath.Join(dest.roots[pullFromDestUuid], "x.bin"))
	require.True(t, os.IsNotExist(err))
}

func TestPullFromCancel(t *testing.T) {
	setupPullFromConfig(t)
	dest := newPullFromNode(t, pullFromDestUuid)
	release := make(chan struct{})
	source := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "1000000")
		_, _ = w.Write(make([]byte, 1000))
		w.(http.Flusher).Flush()
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	t.Cleanup(func() { close(release); source.Close() })

	code, body := pullFromDo(t, http.MethodPost, dest.url+"/api/servers/"+pullFromDestUuid+"/files/pull-from", map[string]any{
		"source_server": pullFromSourceUuid,
		"source_path":   "slow.bin",
		"destination":   "slow.bin",
		"expected_size": 1000000,
		"source_url":    source.URL,
		"source_token":  pullFromToken,
	})
	require.Equal(t, http.StatusAccepted, code, body)
	id := body["id"].(string)

	require.Eventually(t, func() bool {
		_, b := pullFromDo(t, http.MethodGet, dest.url+"/api/servers/"+pullFromDestUuid+"/files/pull-from/"+id, nil)
		return b["transferred"].(float64) >= 1000
	}, 5*time.Second, 20*time.Millisecond)

	code, _ = pullFromDo(t, http.MethodDelete, dest.url+"/api/servers/"+pullFromDestUuid+"/files/pull-from/"+id, nil)
	require.Equal(t, http.StatusNoContent, code)
	final := pullFromWait(t, dest, id)
	require.Equal(t, "cancelled", final["status"])
	_, err := os.Stat(filepath.Join(dest.roots[pullFromDestUuid], "slow.bin"))
	require.True(t, os.IsNotExist(err))
}

func TestPullFromNeverAnswers404ForBadInput(t *testing.T) {
	setupPullFromConfig(t)
	node := newPullFromNode(t, pullFromDestUuid)
	base := node.url + "/api/servers/" + pullFromDestUuid + "/files/pull-from"

	// The panel treats a 404 on POST as "node does not support pull-from".
	code, _ := pullFromDo(t, http.MethodPost, base, map[string]any{})
	require.Equal(t, http.StatusBadRequest, code)
	code, body := pullFromDo(t, http.MethodPost, base, map[string]any{
		"source_server": pullFromSourceUuid, "source_path": "a", "destination": "a", "expected_size": 1,
	})
	require.Equal(t, http.StatusBadRequest, code)
	require.Contains(t, body["error"], "does not exist on this node")
	code, _ = pullFromDo(t, http.MethodPost, base, map[string]any{
		"source_server": "../../etc", "source_path": "a", "destination": "a", "expected_size": 1,
	})
	require.Equal(t, http.StatusBadRequest, code)
	code, _ = pullFromDo(t, http.MethodPost, base, map[string]any{
		"source_server": pullFromSourceUuid, "source_path": "a", "destination": "a", "expected_size": 1,
		"source_url": "file:///etc/passwd", "source_token": "x",
	})
	require.Equal(t, http.StatusBadRequest, code)

	// Unknown jobs are a 404, which the panel handles as "restart this entry".
	code, _ = pullFromDo(t, http.MethodGet, base+"/does-not-exist", nil)
	require.Equal(t, http.StatusNotFound, code)
	code, _ = pullFromDo(t, http.MethodDelete, base+"/does-not-exist", nil)
	require.Equal(t, http.StatusNotFound, code)
}
