// Package filehygiene implements the SG-FIL rules: sensitive files tracked by
// Git (read natively from the index, without running git) and private keys
// with permissive file modes.
package filehygiene

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/fjrmhri/secguard-cli/internal/walker"
)

const (
	indexSignature = "DIRC"
	// maxIndexSize bounds the index read; the largest real repositories have
	// indexes of a few hundred megabytes at most.
	maxIndexSize = 256 << 20
	// gitFileLimit bounds the read of a ".git" file that holds "gitdir: <path>".
	gitFileLimit = 4096

	headerSize     = 12
	fixedEntrySize = 62 // ctime..size (40) + object id (20) + flags (2), SHA-1 repositories
	minEntrySize   = fixedEntrySize + 1

	flagExtended = 0x4000
	modeTypeReg  = 0x8 // upper nibble of a regular file's mode
)

// ErrCorruptIndex is returned when a Git index cannot be parsed.
var ErrCorruptIndex = errors.New("corrupt git index")

// TrackedFiles returns the regular files tracked by the Git repository at root.
// found is false, with no error, when root has no .git entry. A ".git" file
// pointing elsewhere with "gitdir:" is followed. Only SHA-1 repositories are
// supported; an index in another format is reported as corrupt.
func TrackedFiles(ctx context.Context, root string) (paths []string, found bool, err error) {
	gitDir, found, err := resolveGitDir(ctx, root)
	if err != nil || !found {
		return nil, false, err
	}

	data, err := walker.ReadBounded(ctx, filepath.Join(gitDir, "index"), maxIndexSize)
	if errors.Is(err, fs.ErrNotExist) {
		// A repository with nothing staged has no index yet; Git treats that as
		// empty. A Git directory that does not exist is a broken repository.
		if info, statErr := os.Stat(gitDir); statErr == nil && info.IsDir() {
			return nil, true, nil
		}
	}
	if err != nil {
		return nil, true, fmt.Errorf("read git index: %w", err)
	}
	paths, err = ParseIndex(data)
	if err != nil {
		return nil, true, fmt.Errorf("parse git index: %w", err)
	}
	return paths, true, nil
}

// resolveGitDir locates the Git directory of the repository at root.
func resolveGitDir(ctx context.Context, root string) (dir string, found bool, err error) {
	dotGit := filepath.Join(root, ".git")
	info, err := os.Lstat(dotGit)
	if errors.Is(err, fs.ErrNotExist) {
		return "", false, nil
	}
	if err != nil {
		return "", false, fmt.Errorf("stat .git: %w", err)
	}
	if info.IsDir() {
		return dotGit, true, nil
	}
	if !info.Mode().IsRegular() {
		return "", false, errors.New(".git is neither a directory nor a regular file")
	}

	data, err := walker.ReadBounded(ctx, dotGit, gitFileLimit)
	if err != nil {
		return "", false, fmt.Errorf("read .git file: %w", err)
	}
	firstLine, _, _ := strings.Cut(string(data), "\n")
	target, ok := strings.CutPrefix(strings.TrimSpace(firstLine), "gitdir:")
	target = strings.TrimSpace(target)
	if !ok || target == "" {
		return "", false, errors.New(".git file: expected \"gitdir: <path>\"")
	}
	if !filepath.IsAbs(target) {
		target = filepath.Join(root, filepath.FromSlash(target))
	}
	return target, true, nil
}

// ParseIndex returns the paths of the regular files recorded in a Git index
// (format versions 2, 3 and 4), in index order without duplicates. Symbolic
// links and submodule entries are not regular files and are omitted.
func ParseIndex(data []byte) ([]string, error) {
	if len(data) < headerSize || string(data[:4]) != indexSignature {
		return nil, fmt.Errorf("%w: missing DIRC signature", ErrCorruptIndex)
	}
	version := binary.BigEndian.Uint32(data[4:8])
	if version < 2 || version > 4 {
		return nil, fmt.Errorf("%w: unsupported version %d", ErrCorruptIndex, version)
	}
	count := uint64(binary.BigEndian.Uint32(data[8:12]))
	if count*minEntrySize > uint64(len(data)-headerSize) {
		return nil, fmt.Errorf("%w: %d entries do not fit in %d bytes", ErrCorruptIndex, count, len(data))
	}

	var (
		paths []string
		seen  = make(map[string]struct{}, count)
		prev  string
		off   = headerSize
	)
	for i := uint64(0); i < count; i++ {
		if off+fixedEntrySize > len(data) {
			return nil, fmt.Errorf("%w: entry %d is truncated", ErrCorruptIndex, i)
		}
		mode := binary.BigEndian.Uint32(data[off+24 : off+28])
		flags := binary.BigEndian.Uint16(data[off+60 : off+62])
		pos := off + fixedEntrySize
		if version >= 3 && flags&flagExtended != 0 {
			pos += 2 // extended flags
		}

		var path string
		if version == 4 {
			strip, n := readOffsetVarint(data, pos)
			if n == 0 || strip > len(prev) {
				return nil, fmt.Errorf("%w: entry %d has an invalid path prefix length", ErrCorruptIndex, i)
			}
			pos += n
			end := bytes.IndexByte(data[min(pos, len(data)):], 0)
			if end < 0 {
				return nil, fmt.Errorf("%w: entry %d path is not terminated", ErrCorruptIndex, i)
			}
			path = prev[:len(prev)-strip] + string(data[pos:pos+end])
			off = pos + end + 1
		} else {
			end := bytes.IndexByte(data[min(pos, len(data)):], 0)
			if end < 0 {
				return nil, fmt.Errorf("%w: entry %d path is not terminated", ErrCorruptIndex, i)
			}
			path = string(data[pos : pos+end])
			off += ((pos - off + end + 1) + 7) &^ 7 // entries are padded to 8 bytes
			if off > len(data) {
				return nil, fmt.Errorf("%w: entry %d is truncated", ErrCorruptIndex, i)
			}
		}
		prev = path

		if mode>>12 != modeTypeReg {
			continue
		}
		if _, dup := seen[path]; !dup { // merge conflicts list a path once per stage
			seen[path] = struct{}{}
			paths = append(paths, path)
		}
	}
	return paths, nil
}

// readOffsetVarint decodes Git's offset-encoded varint at data[pos:]. It
// returns the value and the number of bytes consumed, or 0 bytes on error.
func readOffsetVarint(data []byte, pos int) (value, n int) {
	if pos >= len(data) {
		return 0, 0
	}
	c := data[pos]
	value = int(c & 0x7f)
	n = 1
	for c&0x80 != 0 {
		if pos+n >= len(data) || n >= 8 {
			return 0, 0
		}
		c = data[pos+n]
		n++
		value = ((value + 1) << 7) | int(c&0x7f)
	}
	return value, n
}
