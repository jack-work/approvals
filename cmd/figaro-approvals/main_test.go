package main

import (
	"context"
	"encoding/json"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jack-work/approvals/internal/fakedaemon"
	"github.com/jack-work/figaro/api/transport"
)

func TestParsePeersUnmapsAndRequiresOne(t *testing.T) {
	got, err := parsePeers(" 127.0.0.1, ::ffff:10.0.0.1 ,")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].String() != "127.0.0.1" || got[1].String() != "10.0.0.1" {
		t.Fatalf("peers %v", got)
	}
	if _, err := parsePeers(" , "); err == nil {
		t.Fatal("no peer accepted")
	}
	if _, err := parsePeers("somehost"); err == nil {
		t.Fatal("a hostname accepted as a peer")
	}
}

func TestEdgeSecretIsTrimmedAndAtLeast32Bytes(t *testing.T) {
	dir := t.TempDir()
	short := filepath.Join(dir, "short")
	long := filepath.Join(dir, "edge")
	_ = os.WriteFile(short, []byte("0123456789abcdef0123456789abcde\n"), 0o600)
	_ = os.WriteFile(long, []byte("  0123456789abcdef0123456789abcdef\n"), 0o600)
	if _, err := readEdgeSecret(short); err == nil {
		t.Fatal("31-byte secret accepted")
	}
	b, err := readEdgeSecret(long)
	if err != nil || string(b) != "0123456789abcdef0123456789abcdef" {
		t.Fatalf("secret %q, %v", b, err)
	}
	t.Setenv("CREDENTIALS_DIRECTORY", dir)
	if b, err := readEdgeSecret(""); err != nil || len(b) != 32 {
		t.Fatalf("credential dir secret %q, %v", b, err)
	}
	t.Setenv("CREDENTIALS_DIRECTORY", "")
	if _, err := readEdgeSecret(""); err == nil {
		t.Fatal("no secret source accepted")
	}
}

func TestAuditFileIsPrivateAndAppendOnly(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state", "audit.log")
	for range 2 {
		f, err := openAudit(path)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = f.WriteString("x\n")
		f.Close()
	}
	b, _ := os.ReadFile(path)
	st, _ := os.Stat(path)
	dst, _ := os.Stat(filepath.Dir(path))
	if string(b) != "x\nx\n" || st.Mode().Perm() != 0o600 || dst.Mode().Perm() != 0o700 {
		t.Fatalf("audit %q mode %v dir %v", b, st.Mode().Perm(), dst.Mode().Perm())
	}
}

func TestLocalEndpointFollowsTheDaemonsRuntimeDir(t *testing.T) {
	t.Setenv("FIGARO_TROUPE", "")
	t.Setenv("FIGARO_RUNTIME_DIR", "")
	t.Setenv("XDG_RUNTIME_DIR", "/run/user/7")
	if ep, _ := localEndpoint(); ep != transport.UnixEndpoint("/run/user/7/figaro/angelus.sock") {
		t.Fatalf("endpoint %+v", ep)
	}
	t.Setenv("FIGARO_RUNTIME_DIR", "/tmp/rt")
	if ep, _ := localEndpoint(); ep != transport.UnixEndpoint("/tmp/rt/angelus.sock") {
		t.Fatalf("endpoint %+v", ep)
	}
	t.Setenv("FIGARO_TROUPE", "home")
	if _, err := localEndpoint(); err == nil {
		t.Fatal("a troupe was accepted: this binary acts on the local daemon only")
	}
}

const role = "@5ca1ab1e"

func TestDaemonFormsReadsAndWritesWithCompareAndSet(t *testing.T) {
	d, err := fakedaemon.Start(filepath.Join(shortTemp(t), "rt"))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	d.Seed(map[string]map[string]json.RawMessage{role: {"mantra": json.RawMessage(`"rule"`)}}, map[string]uint64{role: 4})
	f := daemonForms{endpoint: transport.UnixEndpoint(filepath.Join(d.RuntimeDir, "angelus.sock"))}
	ctx := context.Background()
	snap, v, err := f.Read(ctx, role)
	if err != nil || v != 4 {
		t.Fatalf("read v%d %v", v, err)
	}
	if raw, _ := snap.Get("mantra"); string(raw) != `"rule"` {
		t.Fatalf("mantra %s", raw)
	}
	if err := f.Set(ctx, role, map[string]json.RawMessage{"x": json.RawMessage(`1`)}, nil, 3); err == nil {
		t.Fatal("a stale version was written")
	}
	if err := f.Set(ctx, role, map[string]json.RawMessage{"x": json.RawMessage(`1`)}, []string{"mantra"}, 4); err != nil {
		t.Fatal(err)
	}
	got, v := d.Snapshot(role)
	if string(got) != `{"x":1}` || v != 5 {
		t.Fatalf("after set %s v%d", got, v)
	}
	w := d.Writes()
	if len(w) != 2 || !strings.Contains(string(w[1].Request), `"if_version":4`) || !strings.Contains(string(w[1].Request), `"assert":true`) {
		t.Fatalf("writes %s", w)
	}
	if _, _, err := f.Read(ctx, "@0000000000"); err == nil {
		t.Fatal("an unknown form was read")
	}
	d.Alias("@11111111", role)
	if _, _, err := f.Read(ctx, "@11111111"); err == nil || !strings.Contains(err.Error(), "refusing to act on another form") {
		t.Fatalf("a form that resolved elsewhere was read: %v", err)
	}
	if err := f.Set(ctx, "@11111111", map[string]json.RawMessage{"y": json.RawMessage(`2`)}, nil, 5); err == nil {
		t.Fatal("a form that resolved elsewhere was written")
	}
	if n := len(d.Writes()); n != 2 {
		t.Fatalf("%d writes reached the daemon", n)
	}
}

func TestFigaroIsReachedOnlyThroughItsPublicContract(t *testing.T) {
	allowed := map[string]bool{
		"github.com/jack-work/figaro/sdk":           true,
		"github.com/jack-work/figaro/api/rpc":       true,
		"github.com/jack-work/figaro/api/form":      true,
		"github.com/jack-work/figaro/api/transport": true,
	}
	err := filepath.WalkDir("../..", func(path string, e fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if e.IsDir() && path != "../.." && (e.Name() == "vendor" || strings.HasPrefix(e.Name(), ".")) {
			return filepath.SkipDir
		}
		if e.IsDir() || !strings.HasSuffix(path, ".go") {
			return nil
		}
		f, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.ImportsOnly)
		if err != nil {
			return err
		}
		for _, imp := range f.Imports {
			p := strings.Trim(imp.Path.Value, `"`)
			if strings.HasPrefix(p, "github.com/jack-work/figaro") && !allowed[p] {
				t.Errorf("%s imports %s", path, p)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func shortTemp(t *testing.T) string {
	dir, err := os.MkdirTemp("", "fa")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	return dir
}
