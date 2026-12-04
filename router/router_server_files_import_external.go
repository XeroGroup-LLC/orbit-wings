package router

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"path"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/jlaffaye/ftp"
	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"

	"github.com/pterodactyl/wings/internal/bandwidth"
	"github.com/pterodactyl/wings/internal/ufs"
	"github.com/pterodactyl/wings/router/middleware"
	"github.com/pterodactyl/wings/server"
)

// External SFTP/FTP imports ("import-external").
//
// The panel's Server Importer lists the remote source itself, then hands the
// list to the destination node, which connects to the source and writes every
// entry straight into the server's filesystem:
//
//	POST   /api/servers/:server/files/import-external        start
//	GET    /api/servers/:server/files/import-external/:job   progress
//	DELETE /api/servers/:server/files/import-external/:job   cancel
//
// The panel has already resolved the host to a validated public IP, so the
// node never resolves names itself. FTP passive-mode data connections are
// always sent to that same IP, whatever address the server advertises.
//
// As with pull-from, a 404 on POST means "this node does not support external
// imports" to the panel, so bad input is answered with 400.

const (
	externalImportRetention    = time.Hour
	externalImportIdleTimeout  = 2 * time.Minute
	externalImportDialTimeout  = 20 * time.Second
	externalImportFileAttempts = 3
	externalImportSFTPWorkers  = 4
	externalImportFTPWorkers   = 2
)

// externalImportHostAllowed rejects addresses that are not on the public
// internet. A variable so tests can point imports at local test servers.
var externalImportHostAllowed = func(ip net.IP) bool {
	return !(ip.IsLoopback() || ip.IsPrivate() || ip.IsUnspecified() || ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() || ip.IsInterfaceLocalMulticast() || ip.IsMulticast())
}

type externalImportEntry struct {
	Source      string `json:"source"`
	Destination string `json:"destination"`
	Size        int64  `json:"size"`
	Mode        uint32 `json:"mode"`
	Kind        string `json:"kind"`
}

type externalImportJob struct {
	id       string
	serverID string

	total            atomic.Int64
	transferred      atomic.Int64
	filesTotal       int64
	filesTransferred atomic.Int64

	mu         sync.Mutex
	status     string
	current    string
	err        string
	finishedAt time.Time
	cancel     context.CancelFunc
}

func (j *externalImportJob) snapshot() gin.H {
	j.mu.Lock()
	defer j.mu.Unlock()
	h := gin.H{
		"id":                j.id,
		"status":            j.status,
		"total":             j.total.Load(),
		"transferred":       j.transferred.Load(),
		"files_total":       j.filesTotal,
		"files_transferred": j.filesTransferred.Load(),
		"current":           j.current,
	}
	if j.err != "" {
		h["error"] = j.err
	}
	return h
}

func (j *externalImportJob) setCurrent(p string) {
	j.mu.Lock()
	j.current = p
	j.mu.Unlock()
}

func (j *externalImportJob) finish(status, err string) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.status != pullFromRunning {
		return
	}
	j.status = status
	j.err = err
	j.current = ""
	j.finishedAt = time.Now()
}

func (j *externalImportJob) isRunning() bool {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.status == pullFromRunning
}

var externalImportJobs = struct {
	sync.Mutex
	m map[string]*externalImportJob
}{m: make(map[string]*externalImportJob)}

// externalImportRegister adds the job unless the server already has one
// running, and forgets finished jobs past their retention period.
func externalImportRegister(j *externalImportJob) bool {
	externalImportJobs.Lock()
	defer externalImportJobs.Unlock()
	for id, other := range externalImportJobs.m {
		other.mu.Lock()
		expired := other.status != pullFromRunning && time.Since(other.finishedAt) > externalImportRetention
		busy := other.status == pullFromRunning && other.serverID == j.serverID
		other.mu.Unlock()
		if busy {
			return false
		}
		if expired {
			delete(externalImportJobs.m, id)
		}
	}
	externalImportJobs.m[j.id] = j
	return true
}

func externalImportLookup(s *server.Server, id string) *externalImportJob {
	externalImportJobs.Lock()
	defer externalImportJobs.Unlock()
	if j, ok := externalImportJobs.m[id]; ok && j.serverID == s.ID() {
		return j
	}
	return nil
}

// idleConn fails any read or write that makes no progress for the idle
// timeout, so a source that silently stops sending cannot hang a worker.
type idleConn struct {
	net.Conn
	timeout time.Duration
}

func (c idleConn) Read(p []byte) (int, error) {
	_ = c.Conn.SetDeadline(time.Now().Add(c.timeout))
	return c.Conn.Read(p)
}

func (c idleConn) Write(p []byte) (int, error) {
	_ = c.Conn.SetDeadline(time.Now().Add(c.timeout))
	return c.Conn.Write(p)
}

// externalSource is one connection to the remote server.
type externalSource interface {
	// Open returns the file contents and its size at the time it was opened.
	Open(p string) (io.ReadCloser, int64, error)
	// Close ends the session politely.
	Close() error
	// Abort drops every socket immediately, unblocking any read in progress.
	Abort()
}

type externalCredentials struct {
	Protocol string
	Host     string
	Port     int
	Username string
	Password string
}

func (c externalCredentials) addr() string {
	return net.JoinHostPort(c.Host, strconv.Itoa(c.Port))
}

func dialExternal(ctx context.Context, address string) (net.Conn, error) {
	d := net.Dialer{Timeout: externalImportDialTimeout, KeepAlive: 30 * time.Second}
	conn, err := d.DialContext(ctx, "tcp", address)
	if err != nil {
		return nil, err
	}
	return idleConn{Conn: conn, timeout: externalImportIdleTimeout}, nil
}

// --- SFTP ---------------------------------------------------------------

type sftpSource struct {
	ssh  *ssh.Client
	sftp *sftp.Client
}

func connectSFTP(ctx context.Context, c externalCredentials) (externalSource, error) {
	conn, err := dialExternal(ctx, c.addr())
	if err != nil {
		return nil, err
	}
	cfg := &ssh.ClientConfig{
		User: c.Username,
		Auth: []ssh.AuthMethod{
			ssh.Password(c.Password),
			ssh.KeyboardInteractive(func(_, _ string, questions []string, _ []bool) ([]string, error) {
				answers := make([]string, len(questions))
				for i := range answers {
					answers[i] = c.Password
				}
				return answers, nil
			}),
		},
		// The panel's own SFTP client does not pin host keys either; there is
		// no known key to compare against for a one-off import source.
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         externalImportDialTimeout,
	}
	sc, chans, reqs, err := ssh.NewClientConn(conn, c.addr(), cfg)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	client := ssh.NewClient(sc, chans, reqs)
	sf, err := sftp.NewClient(client)
	if err != nil {
		_ = client.Close()
		return nil, err
	}
	return &sftpSource{ssh: client, sftp: sf}, nil
}

func (s *sftpSource) Open(p string) (io.ReadCloser, int64, error) {
	f, err := s.sftp.Open(p)
	if err != nil {
		return nil, 0, err
	}
	st, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, 0, err
	}
	if !st.Mode().IsRegular() {
		_ = f.Close()
		return nil, 0, fmt.Errorf("%s is not a regular file", p)
	}
	return f, st.Size(), nil
}

func (s *sftpSource) Close() error {
	_ = s.sftp.Close()
	return s.ssh.Close()
}

func (s *sftpSource) Abort() {
	// Closing the SSH client closes its TCP connection.
	_ = s.ssh.Close()
}

// --- FTP ----------------------------------------------------------------

type ftpSource struct {
	conn *ftp.ServerConn

	mu  sync.Mutex
	raw []net.Conn // control and data sockets, closed by Abort
}

func (s *ftpSource) track(c net.Conn) {
	s.mu.Lock()
	defer s.mu.Unlock()
	// The first socket is the control connection; after that only the
	// current data connection matters (earlier ones are already closed).
	s.raw = append(s.raw[:min(len(s.raw), 1)], c)
}

func connectFTP(ctx context.Context, c externalCredentials) (externalSource, error) {
	src := &ftpSource{}
	conn, err := ftp.Dial(c.addr(),
		ftp.DialWithContext(ctx),
		ftp.DialWithTimeout(externalImportDialTimeout),
		ftp.DialWithDialFunc(func(_, address string) (net.Conn, error) {
			// Passive replies can advertise any address, including internal
			// ones. Only the port is taken from them.
			_, port, err := net.SplitHostPort(address)
			if err != nil {
				return nil, err
			}
			nc, err := dialExternal(ctx, net.JoinHostPort(c.Host, port))
			if err == nil {
				src.track(nc)
			}
			return nc, err
		}),
	)
	if err != nil {
		src.Abort()
		return nil, err
	}
	src.conn = conn
	if err := conn.Login(c.Username, c.Password); err != nil {
		src.Abort()
		return nil, err
	}
	return src, nil
}

func (s *ftpSource) Open(p string) (io.ReadCloser, int64, error) {
	size, sizeErr := s.conn.FileSize(p)
	r, err := s.conn.Retr(p)
	if err != nil {
		return nil, 0, err
	}
	if sizeErr != nil {
		size = -1
	}
	return r, size, nil
}

func (s *ftpSource) Close() error {
	err := s.conn.Quit()
	s.Abort()
	return err
}

func (s *ftpSource) Abort() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, c := range s.raw {
		_ = c.Close()
	}
	s.raw = nil
}

func connectExternal(ctx context.Context, c externalCredentials) (externalSource, error) {
	if c.Protocol == "ftp" {
		return connectFTP(ctx, c)
	}
	return connectSFTP(ctx, c)
}

// --- Handlers -------------------------------------------------------------

func postServerImportExternal(c *gin.Context) {
	s := ExtractServer(c)
	var data struct {
		Protocol string                `json:"protocol"`
		Host     string                `json:"host"`
		Port     int                   `json:"port"`
		Username string                `json:"username"`
		Password string                `json:"password"`
		Entries  []externalImportEntry `json:"entries"`
		// BandwidthLimitMbps is the panel's node-wide migration cap.
		BandwidthLimitMbps *int64 `json:"bandwidth_limit_mbps"`
	}
	if err := c.ShouldBindJSON(&data); err != nil {
		c.AbortWithStatusJSON(http.StatusBadRequest, gin.H{"error": "Invalid import request: " + err.Error()})
		return
	}
	if data.Protocol != "sftp" && data.Protocol != "ftp" {
		c.AbortWithStatusJSON(http.StatusBadRequest, gin.H{"error": "protocol must be sftp or ftp."})
		return
	}
	// The panel pins the host to a validated public IP; refuse anything else
	// so this endpoint never resolves names or reaches internal addresses.
	ip := net.ParseIP(strings.Trim(data.Host, "[]"))
	if ip == nil || !externalImportHostAllowed(ip) {
		c.AbortWithStatusJSON(http.StatusBadRequest, gin.H{"error": "host must be a public IP address."})
		return
	}
	if data.Port < 1 || data.Port > 65535 {
		c.AbortWithStatusJSON(http.StatusBadRequest, gin.H{"error": "port is out of range."})
		return
	}
	applyBandwidthLimit(data.BandwidthLimitMbps)
	if len(data.Entries) == 0 {
		c.AbortWithStatusJSON(http.StatusBadRequest, gin.H{"error": "There is nothing to import."})
		return
	}

	var totalBytes int64
	for i := range data.Entries {
		e := &data.Entries[i]
		if e.Kind == "" {
			e.Kind = "file"
		}
		if e.Kind != "file" && e.Kind != "directory" {
			c.AbortWithStatusJSON(http.StatusBadRequest, gin.H{"error": "Unsupported entry kind: " + e.Kind})
			return
		}
		e.Destination = cleanServerPath(e.Destination)
		if e.Source == "" || e.Destination == "" {
			c.AbortWithStatusJSON(http.StatusBadRequest, gin.H{"error": "Every entry needs a source and a destination."})
			return
		}
		if err := s.Filesystem().IsIgnored(e.Destination); err != nil {
			middleware.CaptureAndAbort(c, err)
			return
		}
		if e.Kind == "file" && e.Size > 0 {
			totalBytes += e.Size
		}
	}

	creds := externalCredentials{
		Protocol: data.Protocol,
		Host:     ip.String(),
		Port:     data.Port,
		Username: data.Username,
		Password: data.Password,
	}

	ctx, cancel := context.WithCancel(s.Context())
	job := &externalImportJob{
		id:         uuid.NewString(),
		serverID:   s.ID(),
		filesTotal: int64(len(data.Entries)),
		status:     pullFromRunning,
		cancel:     cancel,
	}
	job.total.Store(totalBytes)
	if !externalImportRegister(job) {
		cancel()
		c.AbortWithStatusJSON(http.StatusConflict, gin.H{"error": "An external import is already running for this server."})
		return
	}

	log := s.Log().WithField("import_job", job.id).WithField("protocol", creds.Protocol).WithField("host", creds.Host)
	log.WithField("entries", len(data.Entries)).WithField("bytes", totalBytes).Info("starting external import")

	go func() {
		defer cancel()
		err := runExternalImport(ctx, s, job, creds, data.Entries)
		switch {
		case err == nil:
			job.finish(pullFromCompleted, "")
			log.WithField("bytes", job.transferred.Load()).Info("completed external import")
		case ctx.Err() != nil:
			job.finish(pullFromCancelled, "The import was cancelled.")
			log.Info("cancelled external import")
		default:
			job.finish(pullFromFailed, err.Error())
			log.WithField("error", err).Warn("external import failed")
		}
	}()

	c.JSON(http.StatusAccepted, job.snapshot())
}

func getServerImportExternal(c *gin.Context) {
	job := externalImportLookup(ExtractServer(c), c.Param("job"))
	if job == nil {
		c.AbortWithStatusJSON(http.StatusNotFound, gin.H{"error": "No such import job on this node."})
		return
	}
	c.JSON(http.StatusOK, job.snapshot())
}

func deleteServerImportExternal(c *gin.Context) {
	job := externalImportLookup(ExtractServer(c), c.Param("job"))
	if job == nil {
		c.AbortWithStatusJSON(http.StatusNotFound, gin.H{"error": "No such import job on this node."})
		return
	}
	if job.isRunning() {
		job.cancel()
	}
	c.Status(http.StatusNoContent)
}

// --- Transfer ---------------------------------------------------------------

// connTracker closes every open source connection when the job ends, which
// is what makes cancel immediate even while a read is blocked on the network.
type connTracker struct {
	mu     sync.Mutex
	conns  map[externalSource]struct{}
	closed bool
}

func (t *connTracker) connect(ctx context.Context, creds externalCredentials) (externalSource, error) {
	c, err := connectExternal(ctx, creds)
	if err != nil {
		return nil, err
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		_ = c.Close()
		return nil, context.Canceled
	}
	t.conns[c] = struct{}{}
	return c, nil
}

func (t *connTracker) release(c externalSource) {
	t.mu.Lock()
	delete(t.conns, c)
	t.mu.Unlock()
	_ = c.Close()
}

func (t *connTracker) closeAll() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.closed = true
	for c := range t.conns {
		c.Abort()
	}
	t.conns = map[externalSource]struct{}{}
}

func runExternalImport(ctx context.Context, s *server.Server, job *externalImportJob, creds externalCredentials, entries []externalImportEntry) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	tracker := &connTracker{conns: map[externalSource]struct{}{}}
	go func() {
		<-ctx.Done()
		tracker.closeAll()
	}()

	// Fail fast on bad credentials before touching the destination.
	first, err := tracker.connect(ctx, creds)
	if err != nil {
		return fmt.Errorf("could not connect to the source server: %w", err)
	}

	// Directories first, so empty folders exist and every file has a parent.
	var files []externalImportEntry
	for _, e := range entries {
		if e.Kind != "directory" {
			files = append(files, e)
			continue
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := createImportDirectory(s, e); err != nil {
			return fmt.Errorf("could not create %s: %w", e.Destination, err)
		}
		job.filesTransferred.Add(1)
	}

	workers := externalImportSFTPWorkers
	if creds.Protocol == "ftp" {
		workers = externalImportFTPWorkers
	}
	workers = max(1, min(workers, len(files)))

	queue := make(chan externalImportEntry)
	var (
		wg       sync.WaitGroup
		errOnce  sync.Once
		firstErr error
	)
	fail := func(err error) {
		errOnce.Do(func() { firstErr = err; cancel() })
	}

	for i := 0; i < workers; i++ {
		wg.Add(1)
		var conn externalSource
		if i == 0 {
			conn = first
		}
		go func(conn externalSource) {
			defer wg.Done()
			defer func() {
				if conn != nil {
					tracker.release(conn)
				}
			}()
			for e := range queue {
				if err := importExternalFile(ctx, s, job, creds, tracker, &conn, e); err != nil {
					fail(err)
					return
				}
			}
		}(conn)
	}
feed:
	for _, e := range files {
		select {
		case queue <- e:
		case <-ctx.Done():
			break feed
		}
	}
	close(queue)
	wg.Wait()

	if firstErr != nil {
		return firstErr
	}
	return ctx.Err()
}

func createImportDirectory(s *server.Server, e externalImportEntry) error {
	parent, name := path.Split(e.Destination)
	if err := s.Filesystem().CreateDirectory(name, parent); err != nil {
		return err
	}
	if m := e.Mode & 0o777; m != 0 {
		return s.Filesystem().Chmod(e.Destination, ufs.FileMode(m)|0o700)
	}
	return nil
}

// importExternalFile copies one file, reconnecting and retrying when the
// connection drops. *conn is the worker's connection, replaced as needed.
func importExternalFile(ctx context.Context, s *server.Server, job *externalImportJob, creds externalCredentials, tracker *connTracker, conn *externalSource, e externalImportEntry) error {
	job.setCurrent(e.Destination)
	var lastErr error
	for attempt := 1; attempt <= externalImportFileAttempts; attempt++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		if *conn == nil {
			c, err := tracker.connect(ctx, creds)
			if err != nil {
				lastErr = fmt.Errorf("could not reconnect to the source server: %w", err)
				sleepCtx(ctx, time.Duration(attempt)*3*time.Second)
				continue
			}
			*conn = c
		}

		n, err := copyExternalFile(ctx, s, job, *conn, e)
		if err == nil {
			job.filesTransferred.Add(1)
			return nil
		}
		// Undo this attempt's progress so the byte counter stays accurate.
		job.transferred.Add(-n)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		var fatal *externalFatalError
		if errors.As(err, &fatal) {
			return fmt.Errorf("%s: %w", e.Source, fatal.err)
		}
		lastErr = err
		tracker.release(*conn)
		*conn = nil
		sleepCtx(ctx, time.Duration(attempt)*2*time.Second)
	}
	return fmt.Errorf("%s: %w", e.Source, lastErr)
}

// externalFatalError is a failure that retrying cannot fix, such as running
// out of disk space on the destination.
type externalFatalError struct{ err error }

func (e *externalFatalError) Error() string { return e.err.Error() }

func copyExternalFile(ctx context.Context, s *server.Server, job *externalImportJob, conn externalSource, e externalImportEntry) (int64, error) {
	r, size, err := conn.Open(e.Source)
	if err != nil {
		return 0, err
	}
	defer r.Close()
	if size < 0 {
		// Unknown (FTP without SIZE): fall back to the listed size.
		size = e.Size
	}
	// A live source (logs, worlds) can change size between listing and
	// copying. Copy what is there now and keep the progress total honest.
	if size != e.Size {
		job.total.Add(size - e.Size)
	}

	mode := ufs.FileMode(0o644)
	if m := e.Mode & 0o777; m != 0 {
		mode = ufs.FileMode(m)
	}

	counter := &externalCounter{r: bandwidth.Reader(ctx, ctxReader{ctx: ctx, r: r}), job: job}
	if err := s.Filesystem().Write(e.Destination, counter, size, mode); err != nil {
		if counter.n == 0 && !counter.touched {
			// Never reached the data (e.g. no disk space): nothing to retry.
			return 0, &externalFatalError{err: err}
		}
		_ = s.Filesystem().Delete(e.Destination)
		return counter.n, err
	}
	if counter.n != size {
		_ = s.Filesystem().Delete(e.Destination)
		return counter.n, fmt.Errorf("received %d of %d bytes", counter.n, size)
	}
	if err := s.Filesystem().Chmod(e.Destination, mode); err != nil {
		return counter.n, &externalFatalError{err: err}
	}
	return counter.n, nil
}

type externalCounter struct {
	r       io.Reader
	job     *externalImportJob
	n       int64
	touched bool
}

func (c *externalCounter) Read(p []byte) (int, error) {
	c.touched = true
	n, err := c.r.Read(p)
	if n > 0 {
		c.n += int64(n)
		c.job.transferred.Add(int64(n))
	}
	return n, err
}

func sleepCtx(ctx context.Context, d time.Duration) {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
	case <-t.C:
	}
}
