package filesystem

import (
	"path"
	"strings"

	"emperror.dev/errors"

	"github.com/pterodactyl/wings/internal/ufs"
)

// maxSymlinkTarget matches Linux's PATH_MAX.
const maxSymlinkTarget = 4095

var (
	// ErrNotSymlink is returned when a symbolic-link operation is given a path
	// that exists but is not a symbolic link.
	ErrNotSymlink = errors.Sentinel("filesystem: not a symbolic link")

	// ErrUnsafeSymlinkTarget is returned when a symbolic link would be absolute
	// or would resolve to a path outside of the server's root directory.
	ErrUnsafeSymlinkTarget = errors.Sentinel("filesystem: symbolic link target is not a relative path inside the server")

	// ErrSymlinkConflict is returned when the link path already exists as
	// something other than a symbolic link.
	ErrSymlinkConflict = errors.Sentinel("filesystem: a file or directory already exists at the symbolic link path")
)

// cleanServerPath normalises p to a server-relative path without a leading
// slash. The root itself becomes the empty string.
func cleanServerPath(p string) string {
	return strings.TrimPrefix(path.Clean("/"+p), "/")
}

// ResolveSymlinkTarget returns the server-relative path that a symbolic link at
// p pointing to target resolves to. It only accepts relative targets that stay
// inside the server's root directory once resolved lexically, which is what
// keeps a copied link from pointing at the host or at another server.
func ResolveSymlinkTarget(p, target string) (string, error) {
	p = cleanServerPath(p)
	if p == "" || target == "" || len(target) > maxSymlinkTarget || strings.ContainsRune(target, 0) {
		return "", ErrUnsafeSymlinkTarget
	}
	if path.IsAbs(target) {
		return "", ErrUnsafeSymlinkTarget
	}

	resolved := path.Clean(path.Join(path.Dir(p), target))
	if resolved == ".." || strings.HasPrefix(resolved, "../") {
		return "", ErrUnsafeSymlinkTarget
	}
	if resolved == "." {
		return "", nil
	}
	return resolved, nil
}

// ReadSymlink returns the raw target of the symbolic link at p, without
// following it.
func (fs *Filesystem) ReadSymlink(p string) (string, error) {
	p = cleanServerPath(p)
	if p == "" {
		return "", ErrNotSymlink
	}

	st, err := fs.unixFS.Lstat(p)
	if err != nil {
		return "", err
	}
	if st.Mode()&ufs.ModeSymlink == 0 {
		return "", ErrNotSymlink
	}
	return fs.unixFS.Readlink(p)
}

// CreateSymlink creates a symbolic link at p pointing to target. The target
// must be relative and stay inside the server (see ResolveSymlinkTarget), and
// neither the link nor what it points to may be on the denylist. Missing
// parent directories are created. An existing symbolic link at p is replaced;
// any other existing entry is left alone and ErrSymlinkConflict is returned.
func (fs *Filesystem) CreateSymlink(p, target string) error {
	p = cleanServerPath(p)
	resolved, err := ResolveSymlinkTarget(p, target)
	if err != nil {
		return err
	}
	if err := fs.IsIgnored(p, resolved); err != nil {
		return err
	}

	if dir := path.Dir(p); dir != "." {
		if err := fs.mkdirAll(dir, 0o755); err != nil {
			return err
		}
	}

	st, err := fs.unixFS.Lstat(p)
	switch {
	case err == nil && st.Mode()&ufs.ModeSymlink == 0:
		return ErrSymlinkConflict
	case err == nil:
		if current, err := fs.unixFS.Readlink(p); err == nil && current == target {
			return nil
		}
		if err := fs.unixFS.Remove(p); err != nil {
			return err
		}
	case !errors.Is(err, ufs.ErrNotExist):
		return err
	}

	if err := fs.unixFS.Symlink(target, p); err != nil {
		return err
	}
	return fs.chownFile(p)
}
