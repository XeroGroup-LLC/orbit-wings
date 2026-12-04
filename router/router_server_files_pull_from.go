package router

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"path"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/pterodactyl/wings/internal/bandwidth"
	"github.com/pterodactyl/wings/internal/ufs"
	"github.com/pterodactyl/wings/router/middleware"
	"github.com/pterodactyl/wings/server"
)

// Panel-to-panel file copies ("pull-from").
//
// The panel's Server Importer uses these endpoints to move a single (usually
// large) file from a source server into the destination server without
// relaying it through PHP or the panel host's disk:
//
//	POST   /api/servers/:server/files/pull-from        start a job
//	GET    /api/servers/:server/files/pull-from/:job   job progress
//	DELETE /api/servers/:server/files/pull-from/:job   cancel a job
//
// :server is always the DESTINATION. When the source server lives on this same
// node the panel omits source_url/source_token and the file is copied disk to
// disk. Otherwise the destination streams the file from the source node's
// existing /files/contents endpoint using the source node's token, which only
// ever travels panel -> destination Wings and is never stored.
//
// A 404 on POST tells the panel this node does not support the feature, so the
// handlers below never answer 404 for anything except an unknown destination
// server (handled by middleware) or an unknown job id.

const (
	pullFromMaxJobsPerServer = 3
	pullFromJobRetention     = time.Hour
	pullFromStallTimeout     = 2 * time.Minute
)

const (
	pullFromRunning   = "running"
	pullFromCompleted = "completed"
	pullFromFailed    = "failed"
	pullFromCancelled = "cancelled"
)

type pullFromJob struct {
	id       string
	serverID string
	expected int64

	transferred atomic.Int64
	lastActive  atomic.Int64 // unix nanos of the last byte received
	// touched is set once the destination has been truncated and is being
	// written, so a failure before that never deletes an existing file.
	touched atomic.Bool

	mu         sync.Mutex
	status     string
	total      int64
	err        string
	finishedAt time.Time
	cancel     context.CancelFunc
}

func (j *pullFromJob) snapshot() gin.H {
	j.mu.Lock()
	defer j.mu.Unlock()
	h := gin.H{
		"id":          j.id,
		"status":      j.status,
		"total":       j.total,
		"transferred": j.transferred.Load(),
	}
	if j.err != "" {
		h["error"] = j.err
	}
	return h
}

func (j *pullFromJob) finish(status string, total int64, err string) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.status != pullFromRunning {
		return
	}
	j.status = status
	j.total = total
	j.err = err
	j.finishedAt = time.Now()
}

func (j *pullFromJob) isRunning() bool {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.status == pullFromRunning
}

var pullFromJobs = struct {
	sync.Mutex
	m map[string]*pullFromJob
}{m: make(map[string]*pullFromJob)}

// pullFromRegister adds a job for the server, enforcing the per-server limit,
// and forgets finished jobs past their retention period.
func pullFromRegister(j *pullFromJob) bool {
	pullFromJobs.Lock()
	defer pullFromJobs.Unlock()
	running := 0
	for id, other := range pullFromJobs.m {
		other.mu.Lock()
		expired := other.status != pullFromRunning && time.Since(other.finishedAt) > pullFromJobRetention
		active := other.status == pullFromRunning && other.serverID == j.serverID
		other.mu.Unlock()
		if expired {
			delete(pullFromJobs.m, id)
		} else if active {
			running++
		}
	}
	if running >= pullFromMaxJobsPerServer {
		return false
	}
	pullFromJobs.m[j.id] = j
	return true
}

func pullFromLookup(s *server.Server, id string) *pullFromJob {
	pullFromJobs.Lock()
	defer pullFromJobs.Unlock()
	if j, ok := pullFromJobs.m[id]; ok && j.serverID == s.ID() {
		return j
	}
	return nil
}

// pullFromCounter counts bytes as they are read and records when the last one
// arrived so a stalled source can be detected.
type pullFromCounter struct {
	r   io.Reader
	job *pullFromJob
}

func (c pullFromCounter) Read(p []byte) (int, error) {
	c.job.touched.Store(true)
	n, err := c.r.Read(p)
	if n > 0 {
		c.job.transferred.Add(int64(n))
		c.job.lastActive.Store(time.Now().UnixNano())
	}
	return n, err
}

// ctxReader stops a copy as soon as the job is cancelled, even if the source
// is a local file that would otherwise be read to the end.
type ctxReader struct {
	ctx context.Context
	r   io.Reader
}

func (c ctxReader) Read(p []byte) (int, error) {
	if err := c.ctx.Err(); err != nil {
		return 0, err
	}
	return c.r.Read(p)
}

var pullFromHTTPClient = &http.Client{
	Transport: &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		DialContext:           (&net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		TLSHandshakeTimeout:   15 * time.Second,
		ResponseHeaderTimeout: time.Minute,
		MaxIdleConnsPerHost:   4,
	},
	// No overall timeout: multi-GB files are expected. Stalls are handled by
	// the job's own watchdog instead.
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

func cleanServerPath(p string) string {
	return strings.TrimLeft(path.Clean("/"+p), "/")
}

// postServerPullFromServer starts copying a file from another server into this
// one. It answers immediately; progress is read with getServerPullFromServer.
func postServerPullFromServer(c *gin.Context) {
	s := ExtractServer(c)
	var data struct {
		SourceServer string `json:"source_server" binding:"required"`
		SourcePath   string `json:"source_path" binding:"required"`
		Destination  string `json:"destination" binding:"required"`
		ExpectedSize int64  `json:"expected_size"`
		Mode         uint32 `json:"mode"`
		SourceURL    string `json:"source_url"`
		SourceToken  string `json:"source_token"`
		// BandwidthLimitMbps is the panel's node-wide migration cap.
		BandwidthLimitMbps *int64 `json:"bandwidth_limit_mbps"`
	}
	if err := c.ShouldBindJSON(&data); err != nil {
		c.AbortWithStatusJSON(http.StatusBadRequest, gin.H{"error": "Invalid pull-from request: " + err.Error()})
		return
	}
	if _, err := uuid.Parse(data.SourceServer); err != nil {
		c.AbortWithStatusJSON(http.StatusBadRequest, gin.H{"error": "source_server must be a server UUID."})
		return
	}
	if data.ExpectedSize < 0 {
		c.AbortWithStatusJSON(http.StatusBadRequest, gin.H{"error": "expected_size cannot be negative."})
		return
	}

	srcPath := cleanServerPath(data.SourcePath)
	dest := cleanServerPath(data.Destination)
	if dest == "" || srcPath == "" {
		c.AbortWithStatusJSON(http.StatusBadRequest, gin.H{"error": "source_path and destination must name a file."})
		return
	}
	if err := s.Filesystem().IsIgnored(dest); err != nil {
		middleware.CaptureAndAbort(c, err)
		return
	}

	remoteSource := data.SourceURL != ""
	var source *server.Server
	var remoteURL *url.URL
	if remoteSource {
		u, err := url.Parse(strings.TrimRight(data.SourceURL, "/"))
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			c.AbortWithStatusJSON(http.StatusBadRequest, gin.H{"error": "source_url must be an http(s) Wings address."})
			return
		}
		if data.SourceToken == "" {
			c.AbortWithStatusJSON(http.StatusBadRequest, gin.H{"error": "source_token is required with source_url."})
			return
		}
		remoteURL = u.JoinPath("api", "servers", data.SourceServer, "files", "contents")
		remoteURL.RawQuery = url.Values{"file": {"/" + srcPath}}.Encode()
	} else {
		var ok bool
		source, ok = middleware.ExtractManager(c).Get(data.SourceServer)
		if !ok {
			// Deliberately not a 404: the panel reads 404 as "this node does
			// not support pull-from".
			c.AbortWithStatusJSON(http.StatusBadRequest, gin.H{"error": "The source server does not exist on this node."})
			return
		}
		if source.ID() == s.ID() && srcPath == dest {
			c.AbortWithStatusJSON(http.StatusBadRequest, gin.H{"error": "The source and destination are the same file."})
			return
		}
	}

	applyBandwidthLimit(data.BandwidthLimitMbps)

	ctx, cancel := context.WithCancel(s.Context())
	job := &pullFromJob{
		id:       uuid.NewString(),
		serverID: s.ID(),
		expected: data.ExpectedSize,
		status:   pullFromRunning,
		total:    data.ExpectedSize,
		cancel:   cancel,
	}
	job.lastActive.Store(time.Now().UnixNano())
	if !pullFromRegister(job) {
		cancel()
		c.AbortWithStatusJSON(http.StatusTooManyRequests, gin.H{
			"error": fmt.Sprintf("This server already has %d file copies running. Wait for one to finish.", pullFromMaxJobsPerServer),
		})
		return
	}

	log := s.Log().WithField("pull_from_job", job.id).WithField("source_server", data.SourceServer).WithField("destination", dest)
	log.WithField("remote", remoteSource).WithField("expected_size", data.ExpectedSize).Info("starting panel copy from server")

	go func() {
		defer cancel()
		// Watchdog: abort when no byte has arrived for pullFromStallTimeout.
		var stalled atomic.Bool
		go func() {
			t := time.NewTicker(10 * time.Second)
			defer t.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-t.C:
					if time.Since(time.Unix(0, job.lastActive.Load())) > pullFromStallTimeout {
						stalled.Store(true)
						cancel()
						return
					}
				}
			}
		}()

		var err error
		if remoteSource {
			err = pullFromRemote(ctx, s, job, remoteURL, data.SourceToken, dest, data.ExpectedSize, data.Mode)
		} else {
			err = pullFromLocal(ctx, s, source, job, srcPath, dest, data.ExpectedSize, data.Mode)
		}

		switch {
		case err == nil:
			job.finish(pullFromCompleted, job.transferred.Load(), "")
			log.WithField("bytes", job.transferred.Load()).Info("completed panel copy from server")
			return
		case stalled.Load():
			err = fmt.Errorf("the source stopped sending data for %s", pullFromStallTimeout)
		}
		if job.touched.Load() {
			_ = s.Filesystem().Delete(dest)
		}
		if ctx.Err() != nil && !stalled.Load() {
			job.finish(pullFromCancelled, job.transferred.Load(), "The copy was cancelled.")
			log.Info("cancelled panel copy from server")
			return
		}
		job.finish(pullFromFailed, job.transferred.Load(), err.Error())
		log.WithField("error", err).Warn("panel copy from server failed")
	}()

	c.JSON(http.StatusAccepted, job.snapshot())
}

func pullFromLocal(ctx context.Context, dst, src *server.Server, job *pullFromJob, srcPath, dest string, expected int64, mode uint32) error {
	f, st, err := src.Filesystem().File(srcPath)
	if err != nil {
		return fmt.Errorf("could not open the source file: %w", err)
	}
	defer f.Close()
	if !st.Mode().IsRegular() {
		return fmt.Errorf("the source path is not a regular file")
	}
	if st.Size() != expected {
		return fmt.Errorf("the source file changed size (expected %d bytes, found %d)", expected, st.Size())
	}
	return pullFromWrite(ctx, dst, job, f, dest, expected, mode)
}

func pullFromRemote(ctx context.Context, dst *server.Server, job *pullFromJob, u *url.URL, token, dest string, expected int64, mode uint32) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/octet-stream")
	res, err := pullFromHTTPClient.Do(req)
	if err != nil {
		return fmt.Errorf("could not reach the source node: %w", err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(io.LimitReader(res.Body, 512))
		return fmt.Errorf("the source node answered HTTP %d: %s", res.StatusCode, strings.TrimSpace(string(msg)))
	}
	if res.ContentLength >= 0 && res.ContentLength != expected {
		return fmt.Errorf("the source file changed size (expected %d bytes, found %d)", expected, res.ContentLength)
	}
	return pullFromWrite(ctx, dst, job, res.Body, dest, expected, mode)
}

func pullFromWrite(ctx context.Context, dst *server.Server, job *pullFromJob, r io.Reader, dest string, expected int64, mode uint32) error {
	fileMode := ufs.FileMode(0o644)
	if m := mode & 0o777; m != 0 {
		fileMode = ufs.FileMode(m)
	}
	reader := pullFromCounter{r: bandwidth.Reader(ctx, ctxReader{ctx: ctx, r: r}), job: job}
	if err := dst.Filesystem().Write(dest, reader, expected, fileMode); err != nil {
		return err
	}
	if got := job.transferred.Load(); got != expected {
		return fmt.Errorf("the source file changed size (expected %d bytes, received %d)", expected, got)
	}
	// Write only applies the mode when it creates the file; an existing file
	// keeps its old mode otherwise.
	if err := dst.Filesystem().Chmod(dest, fileMode); err != nil {
		return fmt.Errorf("could not set file mode: %w", err)
	}
	return nil
}

// getServerPullFromServer returns the progress of a copy job.
func getServerPullFromServer(c *gin.Context) {
	job := pullFromLookup(ExtractServer(c), c.Param("job"))
	if job == nil {
		c.AbortWithStatusJSON(http.StatusNotFound, gin.H{"error": "No such copy job on this node."})
		return
	}
	c.JSON(http.StatusOK, job.snapshot())
}

// deleteServerPullFromServer cancels a running copy job. The partially written
// destination file is removed by the job itself.
func deleteServerPullFromServer(c *gin.Context) {
	job := pullFromLookup(ExtractServer(c), c.Param("job"))
	if job == nil {
		c.AbortWithStatusJSON(http.StatusNotFound, gin.H{"error": "No such copy job on this node."})
		return
	}
	if job.isRunning() {
		job.cancel()
	}
	c.Status(http.StatusNoContent)
}
