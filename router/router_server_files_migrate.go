package router

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/klauspost/pgzip"

	"github.com/pterodactyl/wings/internal/bandwidth"
	"github.com/pterodactyl/wings/router/middleware"
	"github.com/pterodactyl/wings/server"
	"github.com/pterodactyl/wings/server/filesystem"
)

// Whole-server migrations ("migrate-from").
//
// The panel's Server Importer moves every file of a source server into the
// destination server as one gzipped tar stream, node to node, instead of one
// request per file through the panel:
//
//	GET    /api/servers/:server/files/migrate-archive      (source) stream the archive
//	POST   /api/servers/:server/files/migrate-from         (destination) start a job
//	GET    /api/servers/:server/files/migrate-from/:job    job progress
//	DELETE /api/servers/:server/files/migrate-from/:job    cancel a job
//
// The job runs inside Wings, so it does not depend on the browser that started
// it. When both servers are on this node the archive is streamed in memory;
// otherwise the destination fetches it from the source node with the source
// node's token, which the panel passes in and which is never stored.
//
// Traffic on both ends counts against the node-wide migration cap (see
// internal/bandwidth). A 404 on POST tells the panel this node does not support
// whole-server migrations, so it falls back to copying file by file.

const (
	migrateJobRetention  = time.Hour
	migrateStallTimeout  = 2 * time.Minute
	migrateStatusTrailer = "X-Orbit-Migrate-Status"
)

type migrateJob struct {
	id       string
	serverID string

	received atomic.Int64 // archive bytes read from the source (on the wire)
	bytes    atomic.Int64 // uncompressed archive bytes extracted
	files    atomic.Int64 // regular files written
	// lastActive is the unix nanos of the last archive byte received.
	lastActive atomic.Int64

	mu         sync.Mutex
	status     string
	err        string
	finishedAt time.Time
	cancel     context.CancelFunc
}

func (j *migrateJob) snapshot() gin.H {
	j.mu.Lock()
	defer j.mu.Unlock()
	h := gin.H{
		"id":       j.id,
		"status":   j.status,
		"received": j.received.Load(),
		"bytes":    j.bytes.Load(),
		"files":    j.files.Load(),
	}
	if j.err != "" {
		h["error"] = j.err
	}
	return h
}

func (j *migrateJob) finish(status, err string) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.status != pullFromRunning {
		return
	}
	j.status = status
	j.err = err
	j.finishedAt = time.Now()
}

func (j *migrateJob) isRunning() bool {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.status == pullFromRunning
}

var migrateJobs = struct {
	sync.Mutex
	m map[string]*migrateJob
}{m: make(map[string]*migrateJob)}

// migrateRegister adds a job unless the server already has one running, and
// forgets finished jobs past their retention period.
func migrateRegister(j *migrateJob) bool {
	migrateJobs.Lock()
	defer migrateJobs.Unlock()
	for id, other := range migrateJobs.m {
		other.mu.Lock()
		expired := other.status != pullFromRunning && time.Since(other.finishedAt) > migrateJobRetention
		active := other.status == pullFromRunning && other.serverID == j.serverID
		other.mu.Unlock()
		if expired {
			delete(migrateJobs.m, id)
		} else if active {
			return false
		}
	}
	migrateJobs.m[j.id] = j
	return true
}

func migrateLookup(s *server.Server, id string) *migrateJob {
	migrateJobs.Lock()
	defer migrateJobs.Unlock()
	if j, ok := migrateJobs.m[id]; ok && j.serverID == s.ID() {
		return j
	}
	return nil
}

// applyBandwidthLimit updates the node-wide migration cap when the panel sent
// one. Nil leaves the current cap alone.
func applyBandwidthLimit(mbps *int64) {
	if mbps != nil {
		bandwidth.SetMbps(*mbps)
	}
}

// migrateArchive is the archive of a whole server as a migration sends it.
// Empty directories are kept; denylisted files are left out, as they are from
// directory listings.
func migrateArchive(s *server.Server) *filesystem.Archive {
	return &filesystem.Archive{Filesystem: s.Filesystem(), SkipDenylisted: true, IncludeDirectories: true}
}

// getServerMigrateArchive streams the server's files as a gzipped tar. Once
// the archive is complete, a trailer reports whether it holds every file: an
// error part-way still closes the archive cleanly, so without the trailer the
// destination could not tell a failed archive from a finished one.
func getServerMigrateArchive(c *gin.Context) {
	s := ExtractServer(c)
	if v := c.Query("bandwidth_limit_mbps"); v != "" {
		if mbps, err := strconv.ParseInt(v, 10, 64); err == nil {
			bandwidth.SetMbps(mbps)
		}
	}

	c.Header("Trailer", migrateStatusTrailer)
	c.Header("Content-Type", "application/gzip")
	c.Status(http.StatusOK)

	ctx := c.Request.Context()
	err := migrateArchive(s).Stream(ctx, bandwidth.Writer(ctx, c.Writer))
	if err != nil {
		s.Log().WithField("error", err).Warn("migration archive stream failed")
		c.Writer.Header().Set(migrateStatusTrailer, "error: "+err.Error())
		return
	}
	c.Writer.Header().Set(migrateStatusTrailer, "ok")
}

// migrateCounter counts archive bytes as they are read and records when the
// last one arrived, so a stalled source can be detected.
type migrateCounter struct {
	r       io.Reader
	n       *atomic.Int64
	touched *atomic.Int64
}

func (c migrateCounter) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	if n > 0 {
		c.n.Add(int64(n))
		if c.touched != nil {
			c.touched.Store(time.Now().UnixNano())
		}
	}
	return n, err
}

// postServerMigrateFrom starts copying every file of another server into this
// one. It answers immediately; progress is read with getServerMigrateFrom.
func postServerMigrateFrom(c *gin.Context) {
	s := ExtractServer(c)
	var data struct {
		SourceServer       string `json:"source_server" binding:"required"`
		SourceURL          string `json:"source_url"`
		SourceToken        string `json:"source_token"`
		BandwidthLimitMbps *int64 `json:"bandwidth_limit_mbps"`
	}
	if err := c.ShouldBindJSON(&data); err != nil {
		c.AbortWithStatusJSON(http.StatusBadRequest, gin.H{"error": "Invalid migration request: " + err.Error()})
		return
	}
	if _, err := uuid.Parse(data.SourceServer); err != nil {
		c.AbortWithStatusJSON(http.StatusBadRequest, gin.H{"error": "source_server must be a server UUID."})
		return
	}

	var source *server.Server
	var remoteURL *url.URL
	if data.SourceURL != "" {
		u, err := url.Parse(strings.TrimRight(data.SourceURL, "/"))
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			c.AbortWithStatusJSON(http.StatusBadRequest, gin.H{"error": "source_url must be an http(s) Wings address."})
			return
		}
		if data.SourceToken == "" {
			c.AbortWithStatusJSON(http.StatusBadRequest, gin.H{"error": "source_token is required with source_url."})
			return
		}
		remoteURL = u.JoinPath("api", "servers", data.SourceServer, "files", "migrate-archive")
		if data.BandwidthLimitMbps != nil {
			remoteURL.RawQuery = url.Values{"bandwidth_limit_mbps": {strconv.FormatInt(*data.BandwidthLimitMbps, 10)}}.Encode()
		}
	} else {
		var ok bool
		source, ok = middleware.ExtractManager(c).Get(data.SourceServer)
		if !ok {
			// Deliberately not a 404: the panel reads 404 as "this node does
			// not support migrate-from".
			c.AbortWithStatusJSON(http.StatusBadRequest, gin.H{"error": "The source server does not exist on this node."})
			return
		}
		if source.ID() == s.ID() {
			c.AbortWithStatusJSON(http.StatusBadRequest, gin.H{"error": "The source and destination are the same server."})
			return
		}
	}
	applyBandwidthLimit(data.BandwidthLimitMbps)

	ctx, cancel := context.WithCancel(s.Context())
	job := &migrateJob{id: uuid.NewString(), serverID: s.ID(), status: pullFromRunning, cancel: cancel}
	job.lastActive.Store(time.Now().UnixNano())
	if !migrateRegister(job) {
		cancel()
		c.AbortWithStatusJSON(http.StatusConflict, gin.H{"error": "This server already has a migration running."})
		return
	}

	log := s.Log().WithField("migrate_job", job.id).WithField("source_server", data.SourceServer)
	log.WithField("remote", remoteURL != nil).WithField("bandwidth_limit_mbps", bandwidth.Mbps()).Info("starting server migration")

	go func() {
		defer cancel()
		var stalled atomic.Bool
		go func() {
			t := time.NewTicker(10 * time.Second)
			defer t.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-t.C:
					if time.Since(time.Unix(0, job.lastActive.Load())) > migrateStallTimeout {
						stalled.Store(true)
						cancel()
						return
					}
				}
			}
		}()

		var err error
		if remoteURL != nil {
			err = migrateFromRemote(ctx, s, job, remoteURL, data.SourceToken)
		} else {
			err = migrateFromLocal(ctx, s, source, job)
		}

		switch {
		case err == nil:
			job.finish(pullFromCompleted, "")
			log.WithField("files", job.files.Load()).WithField("bytes", job.bytes.Load()).Info("completed server migration")
			return
		case stalled.Load():
			err = fmt.Errorf("the source stopped sending data for %s", migrateStallTimeout)
		case ctx.Err() != nil:
			job.finish(pullFromCancelled, "The migration was cancelled.")
			log.Info("cancelled server migration")
			return
		}
		job.finish(pullFromFailed, err.Error())
		log.WithField("error", err).Warn("server migration failed")
	}()

	c.JSON(http.StatusAccepted, job.snapshot())
}

// migrateExtract unpacks a gzipped migration archive into dst and reads it to
// the very end, so the gzip checksum (and, remotely, the trailer) is checked.
func migrateExtract(ctx context.Context, dst *server.Server, job *migrateJob, r io.Reader) error {
	gz, err := pgzip.NewReader(r)
	if err != nil {
		return fmt.Errorf("the source did not send a valid archive: %w", err)
	}
	defer gz.Close()

	tarStream := migrateCounter{r: ctxReader{ctx: ctx, r: gz}, n: &job.bytes}
	onFile := func(int64) { job.files.Add(1) }
	if err := dst.Filesystem().ExtractMigration(ctx, tarStream, onFile); err != nil {
		return err
	}
	if _, err := io.Copy(io.Discard, tarStream); err != nil {
		return fmt.Errorf("the archive from the source is incomplete: %w", err)
	}
	return nil
}

func migrateFromLocal(ctx context.Context, dst, src *server.Server, job *migrateJob) error {
	pr, pw := io.Pipe()
	go func() {
		pw.CloseWithError(migrateArchive(src).Stream(ctx, pw))
	}()
	defer pr.Close()

	r := migrateCounter{r: bandwidth.Reader(ctx, pr), n: &job.received, touched: &job.lastActive}
	if err := migrateExtract(ctx, dst, job, r); err != nil {
		return err
	}
	// The archive is complete only if the source also finished without error.
	if _, err := io.Copy(io.Discard, r); err != nil {
		return fmt.Errorf("could not read every file of the source server: %w", err)
	}
	return nil
}

func migrateFromRemote(ctx context.Context, dst *server.Server, job *migrateJob, u *url.URL, token string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/gzip")
	res, err := pullFromHTTPClient.Do(req)
	if err != nil {
		return fmt.Errorf("could not reach the source node: %w", err)
	}
	defer res.Body.Close()
	if res.StatusCode == http.StatusNotFound {
		return fmt.Errorf("the source node must be updated before it can send whole-server migrations")
	}
	if res.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(io.LimitReader(res.Body, 512))
		return fmt.Errorf("the source node answered HTTP %d: %s", res.StatusCode, strings.TrimSpace(string(msg)))
	}

	r := migrateCounter{r: bandwidth.Reader(ctx, res.Body), n: &job.received, touched: &job.lastActive}
	if err := migrateExtract(ctx, dst, job, r); err != nil {
		return err
	}
	// Trailers are only available once the body has been read to the end.
	if _, err := io.Copy(io.Discard, r); err != nil {
		return fmt.Errorf("the archive from the source is incomplete: %w", err)
	}
	if status := res.Trailer.Get(migrateStatusTrailer); status != "ok" {
		if status == "" {
			status = "the source did not confirm that the archive is complete"
		}
		return fmt.Errorf("the source node could not send every file: %s", status)
	}
	return nil
}

// getServerMigrateFrom returns the progress of a migration job.
func getServerMigrateFrom(c *gin.Context) {
	job := migrateLookup(ExtractServer(c), c.Param("job"))
	if job == nil {
		c.AbortWithStatusJSON(http.StatusNotFound, gin.H{"error": "No such migration job on this node."})
		return
	}
	c.JSON(http.StatusOK, job.snapshot())
}

// deleteServerMigrateFrom cancels a running migration job. Files already
// written stay in place.
func deleteServerMigrateFrom(c *gin.Context) {
	job := migrateLookup(ExtractServer(c), c.Param("job"))
	if job == nil {
		c.AbortWithStatusJSON(http.StatusNotFound, gin.H{"error": "No such migration job on this node."})
		return
	}
	if job.isRunning() {
		job.cancel()
	}
	c.Status(http.StatusNoContent)
}
