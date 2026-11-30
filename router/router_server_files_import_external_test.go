package router

import (
	"bufio"
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pkg/sftp"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"
)

const extTestPassword = "s3cret"

func allowLocalImports(t *testing.T) {
	t.Helper()
	prev := externalImportHostAllowed
	externalImportHostAllowed = func(net.IP) bool { return true }
	t.Cleanup(func() { externalImportHostAllowed = prev })
}

// startTestSFTP serves the real filesystem over SFTP on 127.0.0.1.
func startTestSFTP(t *testing.T) int {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	signer, err := ssh.NewSignerFromKey(key)
	require.NoError(t, err)
	cfg := &ssh.ServerConfig{
		PasswordCallback: func(_ ssh.ConnMetadata, pw []byte) (*ssh.Permissions, error) {
			if string(pw) == extTestPassword {
				return nil, nil
			}
			return nil, fmt.Errorf("denied")
		},
	}
	cfg.AddHostKey(signer)

	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			nc, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				_, chans, reqs, err := ssh.NewServerConn(nc, cfg)
				if err != nil {
					return
				}
				go ssh.DiscardRequests(reqs)
				for nch := range chans {
					ch, reqs, err := nch.Accept()
					if err != nil {
						continue
					}
					go func() {
						for req := range reqs {
							ok := req.Type == "subsystem" && string(req.Payload[4:]) == "sftp"
							_ = req.Reply(ok, nil)
							if ok {
								srv, _ := sftp.NewServer(ch)
								_ = srv.Serve()
								_ = ch.Close()
							}
						}
					}()
				}
			}()
		}
	}()
	return l.Addr().(*net.TCPAddr).Port
}

// testFTP is a minimal passive-mode FTP server over a map of files.
type testFTP struct {
	files map[string][]byte
	// dropFirst makes the first RETR of each listed file send half the data
	// and then drop the connection.
	dropFirst map[string]bool
	dropped   sync.Map
	// hold makes RETR of the listed file send 1 KiB and then wait forever.
	hold   map[string]bool
	logins atomic.Int32
}

func startTestFTP(t *testing.T, f *testFTP) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go f.serve(c)
		}
	}()
	return l.Addr().(*net.TCPAddr).Port
}

func (f *testFTP) serve(c net.Conn) {
	defer c.Close()
	r := bufio.NewReader(c)
	reply := func(s string) { _, _ = fmt.Fprintf(c, "%s\r\n", s) }
	reply("220 test")
	var data net.Listener
	authed := false
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		line = strings.TrimRight(line, "\r\n")
		cmd, arg, _ := strings.Cut(line, " ")
		switch strings.ToUpper(cmd) {
		case "USER":
			reply("331 password")
		case "PASS":
			if arg != extTestPassword {
				reply("530 denied")
				continue
			}
			authed = true
			f.logins.Add(1)
			reply("230 ok")
		case "TYPE", "OPTS":
			reply("200 ok")
		case "SIZE":
			b, ok := f.files[arg]
			if !authed || !ok {
				reply("550 no")
				continue
			}
			reply("213 " + strconv.Itoa(len(b)))
		case "EPSV":
			if data != nil {
				_ = data.Close()
			}
			data, err = net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				reply("425 no")
				continue
			}
			reply(fmt.Sprintf("229 Entering Extended Passive Mode (|||%d|)", data.Addr().(*net.TCPAddr).Port))
		case "RETR":
			b, ok := f.files[arg]
			if !authed || !ok || data == nil {
				reply("550 no")
				continue
			}
			reply("150 sending")
			dc, err := data.Accept()
			_ = data.Close()
			data = nil
			if err != nil {
				return
			}
			if f.hold[arg] {
				_, _ = dc.Write(b[:1024])
				time.Sleep(time.Hour)
			}
			if f.dropFirst[arg] {
				if _, seen := f.dropped.LoadOrStore(arg, true); !seen {
					_, _ = dc.Write(b[:len(b)/2])
					_ = dc.Close()
					return // drop the control connection too
				}
			}
			_, _ = dc.Write(b)
			_ = dc.Close()
			reply("226 done")
		case "QUIT":
			reply("221 bye")
			return
		default:
			reply("502 not implemented")
		}
	}
}

func startImport(t *testing.T, node *pullFromNode, body map[string]any) (int, map[string]any) {
	t.Helper()
	return pullFromDo(t, http.MethodPost, node.url+"/api/servers/"+pullFromDestUuid+"/files/import-external", body)
}

func waitImport(t *testing.T, node *pullFromNode, id string) map[string]any {
	t.Helper()
	var last map[string]any
	require.Eventually(t, func() bool {
		code, body := pullFromDo(t, http.MethodGet, node.url+"/api/servers/"+pullFromDestUuid+"/files/import-external/"+id, nil)
		require.Equal(t, http.StatusOK, code)
		last = body
		return body["status"] != "running"
	}, 20*time.Second, 20*time.Millisecond)
	return last
}

func TestImportExternalSFTP(t *testing.T) {
	setupPullFromConfig(t)
	allowLocalImports(t)
	node := newPullFromNode(t, pullFromDestUuid)
	port := startTestSFTP(t)

	src := t.TempDir()
	big := writeRandom(t, filepath.Join(src, "world", "region", "r.0.0.mca"), 4<<20)
	small := writeRandom(t, filepath.Join(src, "server.properties"), 300)
	grown := writeRandom(t, filepath.Join(src, "logs", "latest.log"), 900)
	require.NoError(t, os.MkdirAll(filepath.Join(src, "plugins", "empty"), 0o755))

	entries := []map[string]any{
		{"source": src + "/world", "destination": "world", "size": 0, "mode": 0o755, "kind": "directory"},
		{"source": src + "/world/region", "destination": "world/region", "size": 0, "mode": 0o755, "kind": "directory"},
		{"source": src + "/world/region/r.0.0.mca", "destination": "world/region/r.0.0.mca", "size": len(big), "mode": 0o644, "kind": "file"},
		{"source": src + "/server.properties", "destination": "server.properties", "size": len(small), "mode": 0o600, "kind": "file"},
		{"source": src + "/logs", "destination": "logs", "size": 0, "mode": 0o755, "kind": "directory"},
		// Listed smaller than it is now, like a log that kept growing.
		{"source": src + "/logs/latest.log", "destination": "logs/latest.log", "size": 500, "mode": 0o644, "kind": "file"},
		{"source": src + "/plugins", "destination": "plugins", "size": 0, "mode": 0o755, "kind": "directory"},
		{"source": src + "/plugins/empty", "destination": "plugins/empty", "size": 0, "mode": 0o755, "kind": "directory"},
	}
	code, body := startImport(t, node, map[string]any{
		"protocol": "sftp", "host": "127.0.0.1", "port": port,
		"username": "u", "password": extTestPassword, "entries": entries,
	})
	require.Equal(t, http.StatusAccepted, code, body)

	final := waitImport(t, node, body["id"].(string))
	require.Equal(t, "completed", final["status"], final)
	require.EqualValues(t, len(entries), final["files_total"])
	require.EqualValues(t, len(entries), final["files_transferred"])
	require.EqualValues(t, len(big)+len(small)+len(grown), final["transferred"])
	require.EqualValues(t, final["transferred"], final["total"])

	root := node.roots[pullFromDestUuid]
	for p, want := range map[string][]byte{"world/region/r.0.0.mca": big, "server.properties": small, "logs/latest.log": grown} {
		got, err := os.ReadFile(filepath.Join(root, p))
		require.NoError(t, err, p)
		require.Equal(t, want, got, p)
	}
	st, err := os.Stat(filepath.Join(root, "server.properties"))
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0o600), st.Mode().Perm())
	st, err = os.Stat(filepath.Join(root, "plugins", "empty"))
	require.NoError(t, err)
	require.True(t, st.IsDir())
}

func TestImportExternalFTPWithRetry(t *testing.T) {
	setupPullFromConfig(t)
	allowLocalImports(t)
	node := newPullFromNode(t, pullFromDestUuid)

	a := make([]byte, 3<<20)
	b := make([]byte, 1000)
	_, _ = rand.Read(a)
	_, _ = rand.Read(b)
	ftpSrv := &testFTP{
		files:     map[string][]byte{"/a.bin": a, "/dir/b.txt": b},
		dropFirst: map[string]bool{"/a.bin": true},
	}
	port := startTestFTP(t, ftpSrv)

	code, body := startImport(t, node, map[string]any{
		"protocol": "ftp", "host": "127.0.0.1", "port": port,
		"username": "u", "password": extTestPassword,
		"entries": []map[string]any{
			{"source": "/dir", "destination": "dir", "kind": "directory", "mode": 0o755},
			{"source": "/a.bin", "destination": "a.bin", "size": len(a), "kind": "file", "mode": 0o644},
			{"source": "/dir/b.txt", "destination": "dir/b.txt", "size": len(b), "kind": "file", "mode": 0o644},
		},
	})
	require.Equal(t, http.StatusAccepted, code, body)
	final := waitImport(t, node, body["id"].(string))
	require.Equal(t, "completed", final["status"], final)
	require.EqualValues(t, len(a)+len(b), final["transferred"], "a dropped attempt must not be double counted")
	require.GreaterOrEqual(t, ftpSrv.logins.Load(), int32(2), "the dropped connection should have been replaced")

	got, err := os.ReadFile(filepath.Join(node.roots[pullFromDestUuid], "a.bin"))
	require.NoError(t, err)
	require.Equal(t, a, got)
	got, err = os.ReadFile(filepath.Join(node.roots[pullFromDestUuid], "dir", "b.txt"))
	require.NoError(t, err)
	require.Equal(t, b, got)
}

func TestImportExternalBadPassword(t *testing.T) {
	setupPullFromConfig(t)
	allowLocalImports(t)
	node := newPullFromNode(t, pullFromDestUuid)
	port := startTestSFTP(t)

	code, body := startImport(t, node, map[string]any{
		"protocol": "sftp", "host": "127.0.0.1", "port": port, "username": "u", "password": "wrong",
		"entries": []map[string]any{{"source": "/x", "destination": "x", "size": 1, "kind": "file"}},
	})
	require.Equal(t, http.StatusAccepted, code, body)
	final := waitImport(t, node, body["id"].(string))
	require.Equal(t, "failed", final["status"])
	require.Contains(t, final["error"], "could not connect")
	require.NotContains(t, final["error"], "wrong")
	_, err := os.Stat(filepath.Join(node.roots[pullFromDestUuid], "x"))
	require.True(t, os.IsNotExist(err))
}

func TestImportExternalCancelIsImmediate(t *testing.T) {
	setupPullFromConfig(t)
	allowLocalImports(t)
	node := newPullFromNode(t, pullFromDestUuid)
	port := startTestFTP(t, &testFTP{
		files: map[string][]byte{"/slow.bin": make([]byte, 1<<20)},
		hold:  map[string]bool{"/slow.bin": true},
	})

	code, body := startImport(t, node, map[string]any{
		"protocol": "ftp", "host": "127.0.0.1", "port": port, "username": "u", "password": extTestPassword,
		"entries": []map[string]any{{"source": "/slow.bin", "destination": "slow.bin", "size": 1 << 20, "kind": "file"}},
	})
	require.Equal(t, http.StatusAccepted, code, body)
	id := body["id"].(string)
	base := node.url + "/api/servers/" + pullFromDestUuid + "/files/import-external/" + id
	require.Eventually(t, func() bool {
		_, b := pullFromDo(t, http.MethodGet, base, nil)
		return b["transferred"].(float64) >= 1024
	}, 5*time.Second, 20*time.Millisecond)

	started := time.Now()
	code, _ = pullFromDo(t, http.MethodDelete, base, nil)
	require.Equal(t, http.StatusNoContent, code)
	final := waitImport(t, node, id)
	require.Equal(t, "cancelled", final["status"])
	require.Less(t, time.Since(started), 5*time.Second)
	_, err := os.Stat(filepath.Join(node.roots[pullFromDestUuid], "slow.bin"))
	require.True(t, os.IsNotExist(err))
}

func TestImportExternalValidation(t *testing.T) {
	setupPullFromConfig(t)
	node := newPullFromNode(t, pullFromDestUuid)
	entry := []map[string]any{{"source": "/a", "destination": "a", "size": 1, "kind": "file"}}

	for _, tc := range []map[string]any{
		{"protocol": "sftp", "host": "127.0.0.1", "port": 22, "entries": entry},
		{"protocol": "sftp", "host": "10.0.0.5", "port": 22, "entries": entry},
		{"protocol": "sftp", "host": "169.254.169.254", "port": 22, "entries": entry},
		{"protocol": "sftp", "host": "example.com", "port": 22, "entries": entry},
		{"protocol": "http", "host": "8.8.8.8", "port": 22, "entries": entry},
		{"protocol": "sftp", "host": "8.8.8.8", "port": 0, "entries": entry},
		{"protocol": "sftp", "host": "8.8.8.8", "port": 22, "entries": []map[string]any{}},
		{"protocol": "sftp", "host": "8.8.8.8", "port": 22, "entries": []map[string]any{{"source": "/a", "destination": "a", "kind": "symlink"}}},
	} {
		code, _ := startImport(t, node, tc)
		require.Equal(t, http.StatusBadRequest, code, tc)
	}

	code, _ := pullFromDo(t, http.MethodGet, node.url+"/api/servers/"+pullFromDestUuid+"/files/import-external/nope", nil)
	require.Equal(t, http.StatusNotFound, code)
	code, _ = pullFromDo(t, http.MethodDelete, node.url+"/api/servers/"+pullFromDestUuid+"/files/import-external/nope", nil)
	require.Equal(t, http.StatusNotFound, code)
}
