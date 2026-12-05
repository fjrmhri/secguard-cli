package filehygiene

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

const (
	modeFile    = 0o100644
	modeExec    = 0o100755
	modeSymlink = 0o120000
	modeGitlink = 0o160000
)

type entry struct {
	path     string
	mode     uint32
	stage    uint16
	extended bool // v3 only
}

func file(path string) entry { return entry{path: path, mode: modeFile} }

// buildIndex serializes entries as a Git index of the given version.
func buildIndex(version uint32, entries []entry) []byte {
	var buf bytes.Buffer
	buf.WriteString("DIRC")
	_ = binary.Write(&buf, binary.BigEndian, version)
	_ = binary.Write(&buf, binary.BigEndian, uint32(len(entries)))

	prev := ""
	for _, e := range entries {
		start := buf.Len()
		fixed := make([]byte, fixedEntrySize)
		binary.BigEndian.PutUint32(fixed[24:28], e.mode)
		flags := uint16(min(len(e.path), 0xfff)) | e.stage<<12
		if e.extended {
			flags |= flagExtended
		}
		binary.BigEndian.PutUint16(fixed[60:62], flags)
		buf.Write(fixed)
		if e.extended {
			buf.Write([]byte{0, 0})
		}

		if version == 4 {
			common := 0
			for common < len(prev) && common < len(e.path) && prev[common] == e.path[common] {
				common++
			}
			buf.Write(encodeOffsetVarint(len(prev) - common))
			buf.WriteString(e.path[common:])
			buf.WriteByte(0)
			prev = e.path
			continue
		}
		buf.WriteString(e.path)
		buf.WriteByte(0)
		for (buf.Len()-start)%8 != 0 {
			buf.WriteByte(0)
		}
	}
	buf.Write(make([]byte, 20)) // checksum placeholder
	return buf.Bytes()
}

// encodeOffsetVarint is Git's offset varint encoder.
func encodeOffsetVarint(v int) []byte {
	out := []byte{byte(v & 0x7f)}
	for v >>= 7; v != 0; v >>= 7 {
		v--
		out = append([]byte{0x80 | byte(v&0x7f)}, out...)
	}
	return out
}

func TestParseIndex(t *testing.T) {
	t.Parallel()

	long := strings.Repeat("d/", 2500) + "file.txt" // 5008 bytes, beyond the 12-bit length field

	tests := []struct {
		name    string
		version uint32
		entries []entry
		want    []string
	}{
		{name: "v2 simple", version: 2, entries: []entry{file("a.txt"), file("dir/b.txt"), {path: "run.sh", mode: modeExec}}, want: []string{"a.txt", "dir/b.txt", "run.sh"}},
		{name: "v2 empty index", version: 2, entries: nil, want: nil},
		{name: "v3 with extended flag entry", version: 3, entries: []entry{file("a"), {path: "b/c", mode: modeFile, extended: true}, file("d")}, want: []string{"a", "b/c", "d"}},
		{name: "v4 prefix compression", version: 4, entries: []entry{file("a/b/c.txt"), file("a/b/d.txt"), file("a/e.txt"), file("z.txt")}, want: []string{"a/b/c.txt", "a/b/d.txt", "a/e.txt", "z.txt"}},
		{name: "v4 long shared prefix needs a multi-byte varint", version: 4, entries: []entry{file(strings.Repeat("p", 300) + "/a"), file("q")}, want: []string{strings.Repeat("p", 300) + "/a", "q"}},
		{name: "symlinks and submodules are not regular files", version: 2, entries: []entry{file("real"), {path: "link", mode: modeSymlink}, {path: "sub", mode: modeGitlink}}, want: []string{"real"}},
		{name: "merge stages list a path once", version: 2, entries: []entry{{path: "c.txt", mode: modeFile, stage: 1}, {path: "c.txt", mode: modeFile, stage: 2}, {path: "c.txt", mode: modeFile, stage: 3}}, want: []string{"c.txt"}},
		{name: "path longer than the flags length field", version: 2, entries: []entry{file(long), file("after")}, want: []string{long, "after"}},
		{name: "non-ascii paths", version: 2, entries: []entry{file("доки/файл.txt")}, want: []string{"доки/файл.txt"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := ParseIndex(buildIndex(tt.version, tt.entries))
			if err != nil {
				t.Fatalf("ParseIndex error: %v", err)
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("paths = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestParseIndexEntryPaddingAtEveryLength(t *testing.T) {
	t.Parallel()

	for _, version := range []uint32{2, 3} {
		var entries []entry
		var want []string
		for n := 1; n <= 17; n++ {
			p := strings.Repeat("x", n)
			entries = append(entries, file(p))
			want = append(want, p)
		}
		got, err := ParseIndex(buildIndex(version, entries))
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Errorf("version %d: got %q, %v", version, got, err)
		}
	}
}

func TestParseIndexIgnoresTrailingExtensions(t *testing.T) {
	t.Parallel()

	data := buildIndex(2, []entry{file("a.txt")})
	data = append(data[:len(data)-20], append([]byte("TREE\x00\x00\x00\x04abcd"), data[len(data)-20:]...)...)
	got, err := ParseIndex(data)
	if err != nil || !reflect.DeepEqual(got, []string{"a.txt"}) {
		t.Errorf("got %q, %v", got, err)
	}
}

func TestParseIndexCorrupt(t *testing.T) {
	t.Parallel()

	valid := buildIndex(2, []entry{file("a.txt"), file("b.txt")})
	withVersion := func(v uint32) []byte {
		d := bytes.Clone(valid)
		binary.BigEndian.PutUint32(d[4:8], v)
		return d
	}
	withCount := func(c uint32) []byte {
		d := bytes.Clone(valid)
		binary.BigEndian.PutUint32(d[8:12], c)
		return d
	}
	v4 := buildIndex(4, []entry{file("abc"), file("abd")})
	v4BadStrip := bytes.Clone(v4)
	// The second entry's strip count byte sits right after its fixed fields.
	secondEntry := headerSize + fixedEntrySize + 1 + len("abc") + 1
	v4BadStrip[secondEntry+fixedEntrySize] = 0x7f

	tests := []struct {
		name string
		data []byte
	}{
		{name: "empty input", data: nil},
		{name: "shorter than the header", data: []byte("DIRC\x00\x00")},
		{name: "wrong signature", data: append([]byte("XXXX"), valid[4:]...)},
		{name: "version below range", data: withVersion(1)},
		{name: "version above range", data: withVersion(5)},
		{name: "entry count larger than the data", data: withCount(1 << 30)},
		{name: "truncated inside an entry", data: valid[:headerSize+30]},
		{name: "truncated before the padding", data: valid[:headerSize+fixedEntrySize+3]},
		{name: "path without a terminator", data: append(append([]byte(nil), valid[:headerSize+fixedEntrySize]...), bytes.Repeat([]byte("a"), 200)...)},
		{name: "v4 strip count larger than the previous path", data: v4BadStrip},
		{name: "v4 varint runs off the end", data: append(bytes.Clone(v4[:headerSize+fixedEntrySize]), 0xff)},
		{name: "v4 varint missing", data: v4[:headerSize+fixedEntrySize]},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if _, err := ParseIndex(tt.data); !errors.Is(err, ErrCorruptIndex) {
				t.Errorf("error = %v, want ErrCorruptIndex", err)
			}
		})
	}
}

func TestReadOffsetVarint(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		value   int
		wantLen int
	}{
		{name: "zero", value: 0, wantLen: 1},
		{name: "one byte maximum", value: 127, wantLen: 1},
		{name: "two bytes", value: 128, wantLen: 2},
		{name: "large", value: 300000, wantLen: 3},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			enc := encodeOffsetVarint(tt.value)
			got, n := readOffsetVarint(append([]byte{9}, enc...), 1)
			if got != tt.value || n != tt.wantLen {
				t.Errorf("decode(%v) = %d, %d bytes; want %d, %d bytes", enc, got, n, tt.value, tt.wantLen)
			}
		})
	}
	if _, n := readOffsetVarint(nil, 0); n != 0 {
		t.Error("empty input must fail")
	}
}

func TestTrackedFilesAndGitDirResolution(t *testing.T) {
	t.Parallel()

	index := buildIndex(2, []entry{file("a.txt"), file("b/c.txt")})
	writeIndex := func(t *testing.T, dir string) {
		t.Helper()
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "index"), index, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	writeGitFile := func(t *testing.T, root, content string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(root, ".git"), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	tests := []struct {
		name      string
		setup     func(t *testing.T, root string)
		wantFound bool
		want      []string
		wantErr   string
		wantIs    error
	}{
		{name: "no .git entry is not a repository", setup: func(*testing.T, string) {}},
		{name: ".git directory", setup: func(t *testing.T, root string) { writeIndex(t, filepath.Join(root, ".git")) }, wantFound: true, want: []string{"a.txt", "b/c.txt"}},
		{
			name: ".git file with a relative gitdir",
			setup: func(t *testing.T, root string) {
				writeIndex(t, filepath.Join(root, "meta", "gitdir"))
				writeGitFile(t, root, "gitdir: meta/gitdir\n")
			},
			wantFound: true, want: []string{"a.txt", "b/c.txt"},
		},
		{
			name: ".git file with an absolute gitdir",
			setup: func(t *testing.T, root string) {
				abs := filepath.Join(t.TempDir(), "elsewhere")
				writeIndex(t, abs)
				writeGitFile(t, root, "gitdir: "+abs+"\r\n")
			},
			wantFound: true, want: []string{"a.txt", "b/c.txt"},
		},
		{name: ".git file without the gitdir prefix", setup: func(t *testing.T, root string) { writeGitFile(t, root, "not a gitdir\n") }, wantErr: "gitdir"},
		{name: ".git file with an empty gitdir", setup: func(t *testing.T, root string) { writeGitFile(t, root, "gitdir:   \n") }, wantErr: "gitdir"},
		{name: ".git directory without an index is an empty index", setup: func(t *testing.T, root string) { _ = os.MkdirAll(filepath.Join(root, ".git"), 0o755) }, wantFound: true},
		{
			name: "corrupt index",
			setup: func(t *testing.T, root string) {
				_ = os.MkdirAll(filepath.Join(root, ".git"), 0o755)
				_ = os.WriteFile(filepath.Join(root, ".git", "index"), []byte("garbage-garbage-garbage"), 0o644)
			},
			wantFound: true, wantIs: ErrCorruptIndex,
		},
		{
			name: ".git file pointing at a missing directory",
			setup: func(t *testing.T, root string) {
				writeGitFile(t, root, "gitdir: does/not/exist\n")
			},
			wantFound: true, wantIs: fs.ErrNotExist,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			root := t.TempDir()
			tt.setup(t, root)

			got, found, err := TrackedFiles(context.Background(), root)
			if tt.wantErr != "" || tt.wantIs != nil {
				if err == nil {
					t.Fatal("TrackedFiles succeeded, want error")
				}
				if tt.wantErr != "" && !strings.Contains(err.Error(), tt.wantErr) {
					t.Errorf("error = %q, want it to contain %q", err, tt.wantErr)
				}
				if tt.wantIs != nil && !errors.Is(err, tt.wantIs) {
					t.Errorf("error = %v, want errors.Is %v", err, tt.wantIs)
				}
			} else if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if found != tt.wantFound {
				t.Errorf("found = %v, want %v", found, tt.wantFound)
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("paths = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestTrackedFilesRespectsCancellation(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, ".git", "index"), buildIndex(2, nil), 0o644); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, _, err := TrackedFiles(ctx, root); !errors.Is(err, context.Canceled) {
		t.Errorf("error = %v, want context.Canceled", err)
	}
}
