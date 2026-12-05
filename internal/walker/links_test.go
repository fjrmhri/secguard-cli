package walker

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

// fakeLink stands in for a directory entry that WalkDir reported as a symbolic
// link. These tests drive handleSymlink through the stat/resolve seams so the
// link policy is verified even where the OS refuses to create symlinks.
type fakeLink struct{ name string }

func (f fakeLink) Name() string             { return f.name }
func (fakeLink) IsDir() bool                { return false }
func (fakeLink) Type() fs.FileMode          { return fs.ModeSymlink }
func (fakeLink) Info() (fs.FileInfo, error) { return nil, errors.New("not needed") }

func TestHandleSymlinkPolicy(t *testing.T) {
	t.Parallel()

	type env struct {
		root, outside string
	}
	setup := func(t *testing.T) env {
		t.Helper()
		root, outside := t.TempDir(), t.TempDir()
		writeTree(t, root, map[string]string{
			"real.txt":          "x",
			"realdir/a.txt":     "x",
			"realdir/sub/b.txt": "x",
			"dir/inner/c.txt":   "x",
		})
		writeTree(t, outside, map[string]string{"secret.txt": "x", "d/e.txt": "x"})
		return env{root: root, outside: outside}
	}

	tests := []struct {
		name         string
		follow       bool
		gitignore    string
		linkName     string
		rel          string
		statTarget   func(e env) string // path whose FileInfo stat returns; "" = error
		resolveTo    func(e env) string // path resolve returns; "" = error
		ancestorsAt  []string           // directories (relative to root) on the ancestor stack
		wantRels     []string
		wantSkipped  int
		wantDiagPart string
	}{
		{
			name:        "not followed by default",
			follow:      false,
			linkName:    "link",
			rel:         "link",
			wantSkipped: 1,
		},
		{
			name:      "ignored link is dropped without counting",
			follow:    true,
			gitignore: "link\n",
			linkName:  "link",
			rel:       "link",
		},
		{
			name:         "stat failure is skipped with a diagnostic",
			follow:       true,
			linkName:     "link",
			rel:          "link",
			statTarget:   func(env) string { return "" },
			wantSkipped:  1,
			wantDiagPart: "unreadable symbolic link",
		},
		{
			name:         "resolve failure is skipped with a diagnostic",
			follow:       true,
			linkName:     "link",
			rel:          "link",
			statTarget:   func(e env) string { return filepath.Join(e.root, "real.txt") },
			resolveTo:    func(env) string { return "" },
			wantSkipped:  1,
			wantDiagPart: "unresolvable symbolic link",
		},
		{
			name:         "file outside the root is skipped",
			follow:       true,
			linkName:     "link",
			rel:          "link",
			statTarget:   func(e env) string { return filepath.Join(e.outside, "secret.txt") },
			resolveTo:    func(e env) string { return filepath.Join(e.outside, "secret.txt") },
			wantSkipped:  1,
			wantDiagPart: "outside the scan root",
		},
		{
			name:         "directory outside the root is skipped",
			follow:       true,
			linkName:     "link",
			rel:          "link",
			statTarget:   func(e env) string { return filepath.Join(e.outside, "d") },
			resolveTo:    func(e env) string { return filepath.Join(e.outside, "d") },
			wantSkipped:  1,
			wantDiagPart: "outside the scan root",
		},
		{
			name:       "file link inside the root is emitted under the link name",
			follow:     true,
			linkName:   "link.txt",
			rel:        "link.txt",
			statTarget: func(e env) string { return filepath.Join(e.root, "real.txt") },
			resolveTo:  func(e env) string { return filepath.Join(e.root, "real.txt") },
			wantRels:   []string{"link.txt"},
		},
		{
			name:       "binary file link is skipped by extension",
			follow:     true,
			linkName:   "pic.png",
			rel:        "pic.png",
			statTarget: func(e env) string { return filepath.Join(e.root, "real.txt") },
			resolveTo:  func(e env) string { return filepath.Join(e.root, "real.txt") },
			wantRels:   nil, wantSkipped: 1,
		},
		{
			name:        "directory link is walked under its logical path",
			follow:      true,
			linkName:    "linkdir",
			rel:         "linkdir",
			statTarget:  func(e env) string { return filepath.Join(e.root, "realdir") },
			resolveTo:   func(e env) string { return filepath.Join(e.root, "realdir") },
			ancestorsAt: []string{""},
			wantRels:    []string{"linkdir/a.txt", "linkdir/sub/b.txt"},
		},
		{
			name:         "directory link to an ancestor is a cycle",
			follow:       true,
			linkName:     "loop",
			rel:          "dir/inner/loop",
			statTarget:   func(e env) string { return filepath.Join(e.root, "dir") },
			resolveTo:    func(e env) string { return filepath.Join(e.root, "dir") },
			ancestorsAt:  []string{"", "dir", "dir/inner"},
			wantSkipped:  1,
			wantDiagPart: "directory cycle",
		},
		{
			name:         "link to the scan root is a cycle",
			follow:       true,
			linkName:     "up",
			rel:          "dir/up",
			statTarget:   func(e env) string { return e.root },
			resolveTo:    func(e env) string { return e.root },
			ancestorsAt:  []string{"", "dir"},
			wantSkipped:  1,
			wantDiagPart: "directory cycle",
		},
		{
			name:        "link named like a built-in excluded directory is skipped",
			follow:      true,
			linkName:    "node_modules",
			rel:         "node_modules",
			statTarget:  func(e env) string { return filepath.Join(e.root, "realdir") },
			resolveTo:   func(e env) string { return filepath.Join(e.root, "realdir") },
			ancestorsAt: []string{""},
		},
		{
			name:        "ancestors off the path to the link are popped before the cycle check",
			follow:      true,
			linkName:    "tosibling",
			rel:         "realdir/tosibling",
			statTarget:  func(e env) string { return filepath.Join(e.root, "dir") },
			resolveTo:   func(e env) string { return filepath.Join(e.root, "dir") },
			ancestorsAt: []string{"", "dir", "dir/inner"},
			wantRels:    []string{"realdir/tosibling/inner/c.txt"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			e := setup(t)
			if tt.gitignore != "" {
				writeTree(t, e.root, map[string]string{".gitignore": tt.gitignore})
			}
			opts := baseOpts(e.root)
			opts.FollowSymlinks = tt.follow
			w, err := newWalker(opts)
			if err != nil {
				t.Fatal(err)
			}
			if tt.gitignore != "" {
				w.loadIgnoreFiles(context.Background(), w.root, "")
			}

			w.stat = func(string) (fs.FileInfo, error) {
				if tt.statTarget == nil {
					return nil, errors.New("unexpected stat")
				}
				p := tt.statTarget(e)
				if p == "" {
					return nil, errors.New("stat failed")
				}
				return os.Stat(p)
			}
			w.resolve = func(string) (string, error) {
				if tt.resolveTo == nil {
					return "", errors.New("unexpected resolve")
				}
				p := tt.resolveTo(e)
				if p == "" {
					return "", errors.New("resolve failed")
				}
				return filepath.EvalSymlinks(p)
			}

			var anc []ancestor
			for _, rel := range tt.ancestorsAt {
				info, err := os.Stat(filepath.Join(w.root, filepath.FromSlash(rel)))
				if err != nil {
					t.Fatal(err)
				}
				anc = append(anc, ancestor{rel: rel, info: info})
			}

			got := collectWhile(w, func() {
				if err := w.handleSymlink(context.Background(), filepath.Join(w.root, tt.linkName), tt.rel, fakeLink{tt.linkName}, &anc); err != nil {
					t.Errorf("handleSymlink error: %v", err)
				}
			})
			slices.Sort(got)
			if !reflect.DeepEqual(got, tt.wantRels) {
				t.Errorf("candidates = %v, want %v", got, tt.wantRels)
			}
			if w.skipped != tt.wantSkipped {
				t.Errorf("skipped = %d, want %d", w.skipped, tt.wantSkipped)
			}
			switch {
			case tt.wantDiagPart == "" && len(w.diags) != 0:
				t.Errorf("unexpected diagnostics: %+v", w.diags)
			case tt.wantDiagPart != "":
				if len(w.diags) != 1 || !strings.Contains(w.diags[0].Message, tt.wantDiagPart) || w.diags[0].Path != tt.rel {
					t.Errorf("diagnostics = %+v, want one containing %q for %s", w.diags, tt.wantDiagPart, tt.rel)
				}
			}
		})
	}
}

// collectWhile drains the walker's output channel while fn runs, then closes it.
func collectWhile(w *walker, fn func()) []string {
	done := make(chan []string)
	go func() {
		var rels []string
		for c := range w.out {
			rels = append(rels, c.RelPath)
		}
		done <- rels
	}()
	fn()
	close(w.out)
	return <-done
}

func TestHandleSymlinkStopsOnCancellation(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	writeTree(t, root, map[string]string{"real.txt": "x"})
	ctx, cancel := context.WithCancel(context.Background())
	opts := baseOpts(root)
	opts.FollowSymlinks = true
	opts.Workers = 1
	w, err := newWalker(opts)
	if err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(w.root, "real.txt")
	w.stat = func(string) (fs.FileInfo, error) { return os.Stat(target) }
	w.resolve = func(string) (string, error) { return target, nil }

	// Fill the buffer so the next send blocks, then cancel.
	for range cap(w.out) {
		w.out <- Candidate{}
	}
	time.AfterFunc(50*time.Millisecond, cancel)

	var anc []ancestor
	err = w.handleSymlink(ctx, target, "link.txt", fakeLink{"link.txt"}, &anc)
	if !errors.Is(err, context.Canceled) {
		t.Errorf("handleSymlink error = %v, want context.Canceled", err)
	}
}
