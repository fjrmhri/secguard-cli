package walker

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/fjrmhri/secguard-cli/internal/rules"
)

func writeTree(t *testing.T, root string, files map[string]string) {
	t.Helper()
	for rel, content := range files {
		p := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func baseOpts(root string) rules.ScanOptions {
	return rules.ScanOptions{
		Root:         root,
		MinSeverity:  rules.SeverityLow,
		MaxFileSize:  1024,
		Workers:      2,
		UseGitignore: true,
	}
}

func run(t *testing.T, opts rules.ScanOptions) ([]string, Summary) {
	t.Helper()
	ch, summary, err := Walk(context.Background(), opts)
	if err != nil {
		t.Fatalf("Walk error: %v", err)
	}
	var rels []string
	for c := range ch {
		if c.Path == "" || c.Size < 0 {
			t.Errorf("malformed candidate: %+v", c)
		}
		rels = append(rels, c.RelPath)
	}
	slices.Sort(rels)
	return rels, summary()
}

func symlinkOrSkip(t *testing.T, target, link string) {
	t.Helper()
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symbolic links unavailable on this system: %v", err)
	}
}

func TestWalkFilters(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		files       map[string]string
		mutate      func(o *rules.ScanOptions)
		want        []string
		wantSkipped int
	}{
		{
			name:  "plain tree with nested directories uses slash separated relative paths",
			files: map[string]string{"a.txt": "x", "src/main.go": "x", "src/deep/er/f.yml": "x"},
			want:  []string{"a.txt", "src/deep/er/f.yml", "src/main.go"},
		},
		{
			name: "built-in directories are skipped at any depth",
			files: map[string]string{
				"keep.txt":                 "x",
				".git/config":              "x",
				"node_modules/p/index.js":  "x",
				"vendor/v.go":              "x",
				"dist/out.js":              "x",
				".idea/w.xml":              "x",
				".vscode/s.json":           "x",
				"src/__pycache__/m.pyc":    "x",
				"src/node_modules/deep.js": "x",
			},
			want: []string{"keep.txt"},
		},
		{
			name:        "file over the size limit is skipped and counted",
			files:       map[string]string{"small.txt": "x", "big.txt": strings.Repeat("x", 1025)},
			want:        []string{"small.txt"},
			wantSkipped: 1,
		},
		{
			name:        "file exactly at the size limit is kept",
			files:       map[string]string{"edge.txt": strings.Repeat("x", 1024)},
			want:        []string{"edge.txt"},
			wantSkipped: 0,
		},
		{
			name:        "zero max size falls back to the default limit",
			files:       map[string]string{"big.txt": strings.Repeat("x", 2000)},
			mutate:      func(o *rules.ScanOptions) { o.MaxFileSize = 0 },
			want:        []string{"big.txt"},
			wantSkipped: 0,
		},
		{
			name:        "binary extensions are skipped and counted regardless of case",
			files:       map[string]string{"a.txt": "x", "logo.png": "x", "tool.EXE": "x", "lib.so": "x", "doc.pdf": "x", "z.zip": "x"},
			want:        []string{"a.txt"},
			wantSkipped: 5,
		},
		{
			name: "gitignore at the root is honored",
			files: map[string]string{
				".gitignore": "*.log\nbuild/\n!keep.log\n",
				"a.log":      "x", "keep.log": "x", "build/out.txt": "x", "src/b.log": "x", "src/ok.go": "x",
			},
			want: []string{".gitignore", "keep.log", "src/ok.go"},
		},
		{
			name: "nested gitignore applies only below its directory",
			files: map[string]string{
				"sub/.gitignore": "local.txt\n",
				"sub/local.txt":  "x", "sub/deep/local.txt": "x", "local.txt": "x", "other/local.txt": "x",
			},
			want: []string{"local.txt", "other/local.txt", "sub/.gitignore"},
		},
		{
			name: "no-gitignore disables gitignore but not secguardignore",
			files: map[string]string{
				".gitignore": "*.log\n", ".secguardignore": "*.tmp\n",
				"a.log": "x", "a.tmp": "x", "a.txt": "x",
			},
			mutate: func(o *rules.ScanOptions) { o.UseGitignore = false },
			want:   []string{".gitignore", ".secguardignore", "a.log", "a.txt"},
		},
		{
			name: "secguardignore can re-include a gitignored file",
			files: map[string]string{
				".gitignore": "*.log\n", ".secguardignore": "!important.log\n",
				"important.log": "x", "noise.log": "x",
			},
			want: []string{".gitignore", ".secguardignore", "important.log"},
		},
		{
			name: "exclude patterns override ignore files",
			files: map[string]string{
				".secguardignore": "!important.log\n", "important.log": "x", "testdata/f.txt": "x", "src/a.go": "x",
			},
			mutate: func(o *rules.ScanOptions) { o.Excludes = []string{"important.log", "testdata/"} },
			want:   []string{".secguardignore", "src/a.go"},
		},
		{
			name:  "crlf ignore files behave like lf",
			files: map[string]string{".gitignore": "*.log\r\n!keep.log\r\n", "a.log": "x", "keep.log": "x"},
			want:  []string{".gitignore", "keep.log"},
		},
		{
			name:  "nested secguardignore is not loaded",
			files: map[string]string{"sub/.secguardignore": "*.txt\n", "sub/a.txt": "x"},
			want:  []string{"sub/.secguardignore", "sub/a.txt"},
		},
		{
			name:  "empty directory yields nothing",
			files: map[string]string{},
			want:  nil,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			root := t.TempDir()
			writeTree(t, root, tt.files)
			opts := baseOpts(root)
			if tt.mutate != nil {
				tt.mutate(&opts)
			}
			got, sum := run(t, opts)
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("candidates = %v, want %v", got, tt.want)
			}
			if sum.Skipped != tt.wantSkipped {
				t.Errorf("Skipped = %d, want %d", sum.Skipped, tt.wantSkipped)
			}
			if len(sum.Diagnostics) != 0 {
				t.Errorf("unexpected diagnostics: %v", sum.Diagnostics)
			}
		})
	}
}

func TestWalkBadIgnorePatternBecomesDiagnostic(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	writeTree(t, root, map[string]string{".gitignore": "[z-a]\n*.log\n", "a.log": "x", "a.txt": "x"})

	got, sum := run(t, baseOpts(root))
	if want := []string{".gitignore", "a.txt"}; !reflect.DeepEqual(got, want) {
		t.Errorf("candidates = %v, want %v", got, want)
	}
	if len(sum.Diagnostics) != 1 || sum.Diagnostics[0].Path != ".gitignore" || !strings.Contains(sum.Diagnostics[0].Message, "invalid ignore pattern") {
		t.Errorf("diagnostics = %+v", sum.Diagnostics)
	}
}

func TestWalkUnreadableIgnoreFileBecomesDiagnostic(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	// A directory named .gitignore cannot be read as a pattern file.
	if err := os.MkdirAll(filepath.Join(root, ".gitignore"), 0o755); err != nil {
		t.Fatal(err)
	}
	writeTree(t, root, map[string]string{"a.txt": "x"})

	got, sum := run(t, baseOpts(root))
	if want := []string{"a.txt"}; !reflect.DeepEqual(got, want) {
		t.Errorf("candidates = %v, want %v", got, want)
	}
	if len(sum.Diagnostics) != 1 || !strings.Contains(sum.Diagnostics[0].Message, "cannot read ignore file") {
		t.Errorf("diagnostics = %+v", sum.Diagnostics)
	}
}

func TestWalkRootErrors(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	writeTree(t, dir, map[string]string{"file.txt": "x"})

	tests := []struct {
		name    string
		mutate  func(o *rules.ScanOptions)
		wantIs  error
		wantMsg string
	}{
		{name: "missing root", mutate: func(o *rules.ScanOptions) { o.Root = filepath.Join(dir, "missing") }, wantIs: os.ErrNotExist},
		{name: "root is a file", mutate: func(o *rules.ScanOptions) { o.Root = filepath.Join(dir, "file.txt") }, wantIs: ErrNotDirectory},
		{name: "invalid exclude pattern", mutate: func(o *rules.ScanOptions) { o.Excludes = []string{"[z-a]"} }, wantMsg: "invalid exclude pattern"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			opts := baseOpts(dir)
			tt.mutate(&opts)
			_, _, err := Walk(context.Background(), opts)
			if err == nil {
				t.Fatal("Walk succeeded, want error")
			}
			if tt.wantIs != nil && !errors.Is(err, tt.wantIs) {
				t.Errorf("error = %v, want errors.Is %v", err, tt.wantIs)
			}
			if tt.wantMsg != "" && !strings.Contains(err.Error(), tt.wantMsg) {
				t.Errorf("error = %q, want it to contain %q", err, tt.wantMsg)
			}
		})
	}
}

func TestWalkChannelBuffer(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		workers int
		want    int
	}{
		{name: "four workers", workers: 4, want: 8},
		{name: "one worker", workers: 1, want: 2},
		{name: "zero workers falls back to one", workers: 0, want: 2},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			opts := baseOpts(t.TempDir())
			opts.Workers = tt.workers
			ch, summary, err := Walk(context.Background(), opts)
			if err != nil {
				t.Fatal(err)
			}
			if got := cap(ch); got != tt.want {
				t.Errorf("channel capacity = %d, want %d", got, tt.want)
			}
			for range ch {
			}
			summary()
		})
	}
}

func TestWalkContextCancellation(t *testing.T) {
	t.Parallel()

	files := map[string]string{}
	for i := range 200 {
		files[filepath.ToSlash(filepath.Join("d", string(rune('a'+i%26)), strings.Repeat("f", i%7+1)+string(rune('0'+i/26))+".txt"))] = "x"
	}

	t.Run("canceled before the walk starts yields nothing", func(t *testing.T) {
		t.Parallel()
		root := t.TempDir()
		writeTree(t, root, files)
		ctx, cancel := context.WithCancel(context.Background())
		cancel()

		ch, summary, err := Walk(ctx, baseOpts(root))
		if err != nil {
			t.Fatal(err)
		}
		n := 0
		for range ch {
			n++
		}
		summary()
		if n != 0 {
			t.Errorf("received %d candidates after cancellation, want 0", n)
		}
	})

	t.Run("canceled while the consumer is stalled still closes the channel", func(t *testing.T) {
		t.Parallel()
		root := t.TempDir()
		writeTree(t, root, files)
		ctx, cancel := context.WithCancel(context.Background())
		opts := baseOpts(root)
		opts.Workers = 1

		ch, summary, err := Walk(ctx, opts)
		if err != nil {
			t.Fatal(err)
		}
		<-ch // let the producer fill the buffer and block on send
		cancel()

		done := make(chan struct{})
		go func() {
			for range ch {
			}
			summary()
			close(done)
		}()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			t.Fatal("walker did not stop after cancellation")
		}
	})
}

func TestWalkSymlinks(t *testing.T) {
	t.Parallel()

	t.Run("not followed by default and counted as skipped", func(t *testing.T) {
		t.Parallel()
		root := t.TempDir()
		writeTree(t, root, map[string]string{"real.txt": "x", "realdir/a.txt": "x"})
		symlinkOrSkip(t, filepath.Join(root, "real.txt"), filepath.Join(root, "link.txt"))
		symlinkOrSkip(t, filepath.Join(root, "realdir"), filepath.Join(root, "linkdir"))

		got, sum := run(t, baseOpts(root))
		if want := []string{"real.txt", "realdir/a.txt"}; !reflect.DeepEqual(got, want) {
			t.Errorf("candidates = %v, want %v", got, want)
		}
		if sum.Skipped != 2 {
			t.Errorf("Skipped = %d, want 2", sum.Skipped)
		}
	})

	t.Run("ignored symlink is not counted", func(t *testing.T) {
		t.Parallel()
		root := t.TempDir()
		writeTree(t, root, map[string]string{"real.txt": "x", ".gitignore": "link.txt\n"})
		symlinkOrSkip(t, filepath.Join(root, "real.txt"), filepath.Join(root, "link.txt"))

		_, sum := run(t, baseOpts(root))
		if sum.Skipped != 0 {
			t.Errorf("Skipped = %d, want 0", sum.Skipped)
		}
	})

	t.Run("followed file and directory links appear under their logical path", func(t *testing.T) {
		t.Parallel()
		root := t.TempDir()
		writeTree(t, root, map[string]string{"real.txt": "x", "realdir/a.txt": "x", "realdir/sub/b.txt": "x"})
		symlinkOrSkip(t, filepath.Join(root, "real.txt"), filepath.Join(root, "link.txt"))
		symlinkOrSkip(t, filepath.Join(root, "realdir"), filepath.Join(root, "linkdir"))

		opts := baseOpts(root)
		opts.FollowSymlinks = true
		got, sum := run(t, opts)
		want := []string{"link.txt", "linkdir/a.txt", "linkdir/sub/b.txt", "real.txt", "realdir/a.txt", "realdir/sub/b.txt"}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("candidates = %v, want %v", got, want)
		}
		if len(sum.Diagnostics) != 0 {
			t.Errorf("unexpected diagnostics: %v", sum.Diagnostics)
		}
	})

	t.Run("link to an ancestor is a cycle and is skipped with a diagnostic", func(t *testing.T) {
		t.Parallel()
		root := t.TempDir()
		writeTree(t, root, map[string]string{"a/file.txt": "x"})
		symlinkOrSkip(t, root, filepath.Join(root, "a", "loop"))

		opts := baseOpts(root)
		opts.FollowSymlinks = true
		got, sum := run(t, opts)
		if want := []string{"a/file.txt"}; !reflect.DeepEqual(got, want) {
			t.Errorf("candidates = %v, want %v", got, want)
		}
		if len(sum.Diagnostics) != 1 || sum.Diagnostics[0].Path != "a/loop" || !strings.Contains(sum.Diagnostics[0].Message, "cycle") {
			t.Errorf("diagnostics = %+v", sum.Diagnostics)
		}
	})

	t.Run("mutual links between siblings terminate", func(t *testing.T) {
		t.Parallel()
		root := t.TempDir()
		writeTree(t, root, map[string]string{"x/f.txt": "x", "y/g.txt": "x"})
		symlinkOrSkip(t, filepath.Join(root, "y"), filepath.Join(root, "x", "toy"))
		symlinkOrSkip(t, filepath.Join(root, "x"), filepath.Join(root, "y", "tox"))

		opts := baseOpts(root)
		opts.FollowSymlinks = true
		got, sum := run(t, opts)
		want := []string{"x/f.txt", "x/toy/g.txt", "y/g.txt", "y/tox/f.txt"}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("candidates = %v, want %v", got, want)
		}
		if len(sum.Diagnostics) != 2 {
			t.Errorf("diagnostics = %+v, want two cycle reports", sum.Diagnostics)
		}
	})

	t.Run("target outside the scan root is skipped with a diagnostic", func(t *testing.T) {
		t.Parallel()
		root := t.TempDir()
		outside := t.TempDir()
		writeTree(t, root, map[string]string{"in.txt": "x"})
		writeTree(t, outside, map[string]string{"secret.txt": "x", "d/e.txt": "x"})
		symlinkOrSkip(t, filepath.Join(outside, "secret.txt"), filepath.Join(root, "out.txt"))
		symlinkOrSkip(t, filepath.Join(outside, "d"), filepath.Join(root, "outdir"))

		opts := baseOpts(root)
		opts.FollowSymlinks = true
		got, sum := run(t, opts)
		if want := []string{"in.txt"}; !reflect.DeepEqual(got, want) {
			t.Errorf("candidates = %v, want %v", got, want)
		}
		if len(sum.Diagnostics) != 2 {
			t.Fatalf("diagnostics = %+v, want 2", sum.Diagnostics)
		}
		for _, d := range sum.Diagnostics {
			if !strings.Contains(d.Message, "outside the scan root") {
				t.Errorf("unexpected diagnostic: %+v", d)
			}
		}
		if sum.Skipped != 2 {
			t.Errorf("Skipped = %d, want 2", sum.Skipped)
		}
	})

	t.Run("broken link is skipped with a diagnostic", func(t *testing.T) {
		t.Parallel()
		root := t.TempDir()
		writeTree(t, root, map[string]string{"a.txt": "x"})
		symlinkOrSkip(t, filepath.Join(root, "does-not-exist"), filepath.Join(root, "broken"))

		opts := baseOpts(root)
		opts.FollowSymlinks = true
		got, sum := run(t, opts)
		if want := []string{"a.txt"}; !reflect.DeepEqual(got, want) {
			t.Errorf("candidates = %v, want %v", got, want)
		}
		if len(sum.Diagnostics) != 1 || sum.Diagnostics[0].Path != "broken" {
			t.Errorf("diagnostics = %+v", sum.Diagnostics)
		}
	})

	t.Run("followed link to an excluded directory name is skipped", func(t *testing.T) {
		t.Parallel()
		root := t.TempDir()
		writeTree(t, root, map[string]string{"real/a.txt": "x"})
		symlinkOrSkip(t, filepath.Join(root, "real"), filepath.Join(root, "node_modules"))

		opts := baseOpts(root)
		opts.FollowSymlinks = true
		got, _ := run(t, opts)
		if want := []string{"real/a.txt"}; !reflect.DeepEqual(got, want) {
			t.Errorf("candidates = %v, want %v", got, want)
		}
	})

	t.Run("scan root given as a symbolic link is resolved", func(t *testing.T) {
		t.Parallel()
		realDir := t.TempDir()
		writeTree(t, realDir, map[string]string{"a.txt": "x"})
		link := filepath.Join(t.TempDir(), "rootlink")
		symlinkOrSkip(t, realDir, link)

		got, _ := run(t, baseOpts(link))
		if want := []string{"a.txt"}; !reflect.DeepEqual(got, want) {
			t.Errorf("candidates = %v, want %v", got, want)
		}
	})
}

func TestReadBounded(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	writeTree(t, dir, map[string]string{"ten.txt": "0123456789"})
	canceled, cancel := context.WithCancel(context.Background())
	cancel()

	tests := []struct {
		name    string
		ctx     context.Context
		path    string
		limit   int64
		want    string
		wantErr error
		wantMsg string
	}{
		{name: "within limit", ctx: context.Background(), path: filepath.Join(dir, "ten.txt"), limit: 10, want: "0123456789"},
		{name: "over limit", ctx: context.Background(), path: filepath.Join(dir, "ten.txt"), limit: 9, wantErr: ErrTooLarge},
		{name: "missing file", ctx: context.Background(), path: filepath.Join(dir, "nope"), limit: 10, wantErr: os.ErrNotExist},
		{name: "directory is not a regular file", ctx: context.Background(), path: dir, limit: 10, wantMsg: "not a regular file"},
		{name: "canceled context", ctx: canceled, path: filepath.Join(dir, "ten.txt"), limit: 10, wantErr: context.Canceled},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := ReadBounded(tt.ctx, tt.path, tt.limit)
			if tt.wantErr != nil || tt.wantMsg != "" {
				if err == nil {
					t.Fatal("ReadBounded succeeded, want error")
				}
				if tt.wantErr != nil && !errors.Is(err, tt.wantErr) {
					t.Errorf("error = %v, want errors.Is %v", err, tt.wantErr)
				}
				if tt.wantMsg != "" && !strings.Contains(err.Error(), tt.wantMsg) {
					t.Errorf("error = %v, want it to contain %q", err, tt.wantMsg)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if string(got) != tt.want {
				t.Errorf("content = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestIsBinaryContent(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		data []byte
		want bool
	}{
		{name: "empty", data: nil, want: false},
		{name: "plain text", data: []byte("hello\nworld\n"), want: false},
		{name: "nul at the first byte", data: []byte{0, 'a'}, want: true},
		{name: "nul at index 511 is detected", data: append(append([]byte(strings.Repeat("a", 511)), 0), 'b'), want: true},
		{name: "nul at index 512 is beyond the window", data: append(append([]byte(strings.Repeat("a", 512)), 0), 'b'), want: false},
		{name: "utf-8 text", data: []byte("héllo wörld"), want: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := IsBinaryContent(tt.data); got != tt.want {
				t.Errorf("IsBinaryContent = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestJoinRelAndPopTo(t *testing.T) {
	t.Parallel()

	joins := []struct {
		name, logical, sub, want string
	}{
		{name: "root entry", logical: "", sub: ".", want: ""},
		{name: "root child", logical: "", sub: "a/b", want: "a/b"},
		{name: "link entry", logical: "link", sub: ".", want: "link"},
		{name: "below a link", logical: "link", sub: "a", want: "link/a"},
	}
	for _, tt := range joins {
		t.Run("join "+tt.name, func(t *testing.T) {
			t.Parallel()
			if got := joinRel(tt.logical, tt.sub); got != tt.want {
				t.Errorf("joinRel = %q, want %q", got, tt.want)
			}
		})
	}

	stack := []ancestor{{rel: ""}, {rel: "a"}, {rel: "a/b"}}
	pops := []struct {
		name, rel string
		wantLen   int
	}{
		{name: "descendant keeps the stack", rel: "a/b/c", wantLen: 3},
		{name: "sibling of the deepest pops one", rel: "a/x", wantLen: 2},
		{name: "prefix lookalike pops past it", rel: "ab", wantLen: 1},
		{name: "unrelated top-level pops to the root", rel: "z", wantLen: 1},
	}
	for _, tt := range pops {
		t.Run("pop "+tt.name, func(t *testing.T) {
			t.Parallel()
			if got := len(popTo(stack, tt.rel)); got != tt.wantLen {
				t.Errorf("len(popTo) = %d, want %d", got, tt.wantLen)
			}
		})
	}
}

func TestWithin(t *testing.T) {
	t.Parallel()

	root := filepath.Join(t.TempDir(), "root")
	tests := []struct {
		name   string
		target string
		want   bool
	}{
		{name: "root itself", target: root, want: true},
		{name: "child", target: filepath.Join(root, "a", "b"), want: true},
		{name: "parent", target: filepath.Dir(root), want: false},
		{name: "sibling with common prefix", target: root + "2", want: false},
		{name: "dotdot-named child", target: filepath.Join(root, "..x"), want: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := within(root, tt.target); got != tt.want {
				t.Errorf("within(%q) = %v, want %v", tt.target, got, tt.want)
			}
		})
	}
}

func TestIsBinaryExtension(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		file string
		want bool
	}{
		{name: "png", file: "a.png", want: true},
		{name: "upper case exe", file: "A.EXE", want: true},
		{name: "archive", file: "x.tar", want: true},
		{name: "go source", file: "main.go", want: false},
		{name: "no extension", file: "Dockerfile", want: false},
		{name: "dotfile", file: ".env", want: false},
		{name: "double extension uses the last", file: "a.png.txt", want: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := isBinaryExtension(tt.file); got != tt.want {
				t.Errorf("isBinaryExtension(%q) = %v, want %v", tt.file, got, tt.want)
			}
		})
	}
}
