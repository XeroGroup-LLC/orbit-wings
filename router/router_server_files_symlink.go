package router

import (
	"net/http"
	"strings"

	"emperror.dev/errors"
	"github.com/gin-gonic/gin"

	"github.com/pterodactyl/wings/router/middleware"
	"github.com/pterodactyl/wings/server/filesystem"
)

// getServerSymlink returns the raw target of a symbolic link without following
// it. The Server Importer uses it to recreate links on the destination
// instead of copying what they point to (a link to a directory, such as Wine's
// dosdevices/c:, cannot be read as a file at all).
func getServerSymlink(c *gin.Context) {
	s := ExtractServer(c)
	p := strings.TrimLeft(c.Query("file"), "/")
	if err := s.Filesystem().IsIgnored(p); err != nil {
		middleware.CaptureAndAbort(c, err)
		return
	}

	target, err := s.Filesystem().ReadSymlink(p)
	if errors.Is(err, filesystem.ErrNotSymlink) {
		c.AbortWithStatusJSON(http.StatusBadRequest, gin.H{"error": "The requested file is not a symbolic link."})
		return
	}
	if err != nil {
		middleware.CaptureAndAbort(c, err)
		return
	}

	c.JSON(http.StatusOK, gin.H{"target": target})
}

// postServerSymlink creates a symbolic link. Only relative targets that stay
// inside the server are accepted.
func postServerSymlink(c *gin.Context) {
	s := ExtractServer(c)

	var data struct {
		Path   string `json:"path" binding:"required"`
		Target string `json:"target" binding:"required"`
	}
	if err := c.BindJSON(&data); err != nil {
		return
	}

	err := s.Filesystem().CreateSymlink(strings.TrimLeft(data.Path, "/"), data.Target)
	switch {
	case err == nil:
		c.Status(http.StatusNoContent)
	case errors.Is(err, filesystem.ErrUnsafeSymlinkTarget):
		c.AbortWithStatusJSON(http.StatusBadRequest, gin.H{"error": "The symbolic link target must be a relative path inside the server."})
	case errors.Is(err, filesystem.ErrSymlinkConflict):
		c.AbortWithStatusJSON(http.StatusConflict, gin.H{"error": "A file or directory already exists at that path."})
	default:
		middleware.CaptureAndAbort(c, err)
	}
}
