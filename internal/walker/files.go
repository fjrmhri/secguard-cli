package walker

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// ErrTooLarge is returned by ReadBounded when a file exceeds its limit.
var ErrTooLarge = errors.New("file exceeds size limit")

// binarySniffLen is how many leading bytes are checked for a NUL byte.
const binarySniffLen = 512

// ReadBounded reads the regular file at path, failing with ErrTooLarge rather
// than reading more than limit bytes. Non-regular files (FIFOs, devices) are
// refused up front because opening them can block forever.
func ReadBounded(ctx context.Context, path string, limit int64) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	info, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("stat %s: %w", path, err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("read %s: not a regular file", path)
	}

	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", path, err)
	}
	defer f.Close()

	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("read %s: %w", path, ErrTooLarge)
	}
	return data, nil
}

// IsBinaryContent reports whether data looks binary: a NUL byte within the
// first 512 bytes.
func IsBinaryContent(data []byte) bool {
	return bytes.IndexByte(data[:min(binarySniffLen, len(data))], 0) >= 0
}

// isBinaryExtension reports whether name has an extension that is almost
// always binary data.
func isBinaryExtension(name string) bool {
	switch strings.ToLower(filepath.Ext(name)) {
	case ".exe", ".dll", ".so", ".dylib", ".a", ".o", ".obj", ".bin", ".class", ".jar", ".pyc", ".wasm",
		".png", ".jpg", ".jpeg", ".gif", ".bmp", ".ico", ".webp", ".tiff", ".psd",
		".mp3", ".mp4", ".mov", ".avi", ".mkv", ".wav", ".flac", ".ogg",
		".zip", ".gz", ".tgz", ".tar", ".bz2", ".xz", ".7z", ".rar", ".iso", ".dmg",
		".pdf", ".woff", ".woff2", ".ttf", ".otf", ".eot":
		return true
	default:
		return false
	}
}
