// Package walker traverses a scan root and streams the files worth
// analyzing: it applies ignore rules, size and binary-extension filters and
// the symbolic-link policy, but never reads file contents beyond ignore files.
package walker

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/fjrmhri/secguard-cli/internal/config"
	"github.com/fjrmhri/secguard-cli/internal/ignore"
	"github.com/fjrmhri/secguard-cli/internal/rules"
)

// ErrNotDirectory is returned when the scan root exists but is not a directory.
var ErrNotDirectory = errors.New("scan root is not a directory")

// ignoreFileLimit bounds how much of a .gitignore or .secguardignore is read.
const ignoreFileLimit = 1 << 20

// Candidate is a file that passed every walker filter.
type Candidate struct {
	Path    string // OS path, usable with os.Open
	RelPath string // slash-separated, relative to the scan root
	Size    int64
}

// Summary reports what the walk skipped.
type Summary struct {
	// Skipped counts files dropped for size, binary extension, symbolic-link
	// policy or because they are not regular files. Files matched by ignore
	// rules are not counted.
	Skipped     int
	Diagnostics []rules.Diagnostic
}

type ancestor struct {
	rel  string
	info fs.FileInfo
}

type walker struct {
	opts     rules.ScanOptions
	root     string // scan root with symbolic links resolved
	maxSize  int64
	matcher  *ignore.Matcher
	out      chan Candidate
	skipped  int
	diags    []rules.Diagnostic
	finished chan struct{}

	// Seams for the link-following logic; tests replace them so the logic is
	// exercised on systems where symbolic links cannot be created.
	stat    func(string) (fs.FileInfo, error)
	resolve func(string) (string, error)
}

// Walk traverses opts.Root in a single producer goroutine and streams
// candidates on the returned channel, which is buffered to 2*Workers and
// closed when the walk ends, including after ctx is canceled.
//
// The returned function blocks until the walk has finished and then reports
// the skip count and diagnostics. An unreadable root, a root that is not a
// directory, or an invalid exclude pattern is returned as an error before any
// goroutine starts.
func Walk(ctx context.Context, opts rules.ScanOptions) (<-chan Candidate, func() Summary, error) {
	w, err := newWalker(opts)
	if err != nil {
		return nil, nil, err
	}
	go w.run(ctx)

	summary := func() Summary {
		<-w.finished
		return Summary{Skipped: w.skipped, Diagnostics: w.diags}
	}
	return w.out, summary, nil
}

func newWalker(opts rules.ScanOptions) (*walker, error) {
	root, err := filepath.EvalSymlinks(opts.Root)
	if err != nil {
		return nil, fmt.Errorf("resolve scan root %s: %w", opts.Root, err)
	}
	info, err := os.Stat(root)
	if err != nil {
		return nil, fmt.Errorf("stat scan root %s: %w", opts.Root, err)
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("%s: %w", opts.Root, ErrNotDirectory)
	}

	matcher := ignore.NewMatcher()
	if err := matcher.AddPatterns(ignore.LayerExclude, "", opts.Excludes); err != nil {
		return nil, fmt.Errorf("invalid exclude pattern: %w", err)
	}

	workers := max(opts.Workers, 1)
	maxSize := opts.MaxFileSize
	if maxSize <= 0 {
		maxSize = config.DefaultMaxFileSize
	}

	return &walker{
		opts:     opts,
		root:     root,
		maxSize:  maxSize,
		matcher:  matcher,
		out:      make(chan Candidate, 2*workers),
		finished: make(chan struct{}),
		stat:     os.Stat,
		resolve:  filepath.EvalSymlinks,
	}, nil
}

func (w *walker) run(ctx context.Context) {
	defer close(w.finished)
	defer close(w.out)
	// The only errors that escape walkTree are context cancellation, which
	// the caller observes through its own context.
	_ = w.walkTree(ctx, w.root, "", nil)
}

// walkTree walks the directory at phys. logical is the slash-separated path
// of that directory relative to the scan root; it differs from phys only when
// a followed symbolic link points here. ancestors is the chain of directories
// above, used to detect link cycles.
func (w *walker) walkTree(ctx context.Context, phys, logical string, ancestors []ancestor) error {
	return filepath.WalkDir(phys, func(path string, d fs.DirEntry, walkErr error) error {
		if err := ctx.Err(); err != nil {
			return err
		}

		sub, err := filepath.Rel(phys, path)
		if err != nil {
			w.warn(logical, fmt.Sprintf("cannot resolve path: %v", err))
			return nil
		}
		rel := joinRel(logical, filepath.ToSlash(sub))

		if walkErr != nil {
			w.warn(rel, fmt.Sprintf("cannot read: %v", walkErr))
			return nil
		}

		switch {
		case d.IsDir():
			return w.enterDir(ctx, path, rel, sub == ".", d, &ancestors)
		case d.Type()&fs.ModeSymlink != 0:
			return w.handleSymlink(ctx, path, rel, d, &ancestors)
		default:
			info, err := d.Info()
			if err != nil {
				w.skipped++
				w.warn(rel, fmt.Sprintf("cannot stat: %v", err))
				return nil
			}
			return w.handleFile(ctx, path, rel, d.Name(), info)
		}
	})
}

func (w *walker) enterDir(ctx context.Context, path, rel string, isWalkRoot bool, d fs.DirEntry, ancestors *[]ancestor) error {
	if !isWalkRoot && (ignore.IsBuiltinExcludedDir(d.Name()) || w.matcher.Match(rel, true)) {
		return fs.SkipDir
	}
	info, err := d.Info()
	if err != nil {
		w.warn(rel, fmt.Sprintf("cannot stat directory: %v", err))
		return fs.SkipDir
	}
	*ancestors = append(popTo(*ancestors, rel), ancestor{rel: rel, info: info})
	w.loadIgnoreFiles(ctx, path, rel)
	return nil
}

func (w *walker) handleSymlink(ctx context.Context, path, rel string, d fs.DirEntry, ancestors *[]ancestor) error {
	if w.matcher.Match(rel, false) {
		return nil
	}
	if !w.opts.FollowSymlinks {
		w.skipped++
		return nil
	}

	target, err := w.stat(path)
	if err != nil {
		w.skipped++
		w.warn(rel, fmt.Sprintf("skipping unreadable symbolic link: %v", err))
		return nil
	}
	resolved, err := w.resolve(path)
	if err != nil {
		w.skipped++
		w.warn(rel, fmt.Sprintf("skipping unresolvable symbolic link: %v", err))
		return nil
	}
	if !within(w.root, resolved) {
		w.skipped++
		w.warn(rel, "skipping symbolic link that resolves outside the scan root")
		return nil
	}

	if !target.IsDir() {
		return w.handleFile(ctx, path, rel, d.Name(), target)
	}

	if ignore.IsBuiltinExcludedDir(d.Name()) || w.matcher.Match(rel, true) {
		return nil
	}
	*ancestors = popTo(*ancestors, rel)
	for _, a := range *ancestors {
		if os.SameFile(a.info, target) {
			w.skipped++
			w.warn(rel, "skipping symbolic link that creates a directory cycle")
			return nil
		}
	}
	// Walk the resolved path: WalkDir does not follow a symlink given as its root.
	return w.walkTree(ctx, resolved, rel, append([]ancestor(nil), *ancestors...))
}

func (w *walker) handleFile(ctx context.Context, path, rel, name string, info fs.FileInfo) error {
	if w.matcher.Match(rel, false) {
		return nil
	}
	if !info.Mode().IsRegular() || info.Size() > w.maxSize || isBinaryExtension(name) {
		w.skipped++
		return nil
	}

	select {
	case w.out <- Candidate{Path: path, RelPath: rel, Size: info.Size()}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// loadIgnoreFiles reads the .gitignore of dir and, at the scan root, the
// .secguardignore. Missing files are normal; unreadable or malformed ones
// become diagnostics.
func (w *walker) loadIgnoreFiles(ctx context.Context, dirPath, rel string) {
	if w.opts.UseGitignore {
		w.loadIgnoreFile(ctx, filepath.Join(dirPath, ".gitignore"), joinRel(rel, ".gitignore"), ignore.LayerGitignore, rel)
	}
	if rel == "" {
		w.loadIgnoreFile(ctx, filepath.Join(dirPath, ".secguardignore"), ".secguardignore", ignore.LayerIgnoreFile, "")
	}
}

func (w *walker) loadIgnoreFile(ctx context.Context, path, rel string, layer ignore.Layer, base string) {
	data, err := ReadBounded(ctx, path, ignoreFileLimit)
	if errors.Is(err, fs.ErrNotExist) {
		return
	}
	if err != nil {
		w.warn(rel, fmt.Sprintf("cannot read ignore file: %v", err))
		return
	}
	if err := w.matcher.Add(layer, base, data); err != nil {
		w.warn(rel, fmt.Sprintf("invalid ignore pattern: %v", err))
	}
}

func (w *walker) warn(rel, message string) {
	w.diags = append(w.diags, rules.Diagnostic{Path: rel, Level: "warning", Message: message})
}

// popTo drops ancestors that are not on the path to rel, so the stack holds
// exactly the directories above the entry being visited.
func popTo(stack []ancestor, rel string) []ancestor {
	for len(stack) > 0 {
		top := stack[len(stack)-1].rel
		if top == "" || rel == top || strings.HasPrefix(rel, top+"/") {
			break
		}
		stack = stack[:len(stack)-1]
	}
	return stack
}

func joinRel(logical, sub string) string {
	switch {
	case sub == ".":
		return logical
	case logical == "":
		return sub
	default:
		return logical + "/" + sub
	}
}

// within reports whether target is root or lies below it.
func within(root, target string) bool {
	rel, err := filepath.Rel(root, target)
	if err != nil {
		return false
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}
