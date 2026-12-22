package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/jack-work/approvals/internal/approvals"
	"github.com/jack-work/figaro/api/form"
	"github.com/jack-work/figaro/api/rpc"
	"github.com/jack-work/figaro/api/transport"
	"github.com/jack-work/figaro/sdk"
)

const usage = `usage: figaro-approvals serve --listen <addr> --forms <@role,...> --admin <user> --origin <url> --peer <ip,...> [--edge-secret-file <file>] [--spa-dir <dir>] [--audit <file>]

A figaro asks for an owner-held change by writing elicit.<id> on its role
form. This page lists those requests and offers Approve and Deny. Approve
builds the patch from a fixed per-verb template and the live values, shows it
with its sha256, and applies it with compare-and-set on the versions read:
first the target's keys, then the removal of the request. Request text is
shown, never applied.

It acts as you, the owner: run it from your own systemd --user manager,
never from inside a figaro. Only the proxy in front of it is believed: a
request must come from a --peer address and carry the edge secret in the
X-Figaro-Approvals-Edge header (at least 32 bytes, read from
--edge-secret-file, default $CREDENTIALS_DIRECTORY/edge). Only then is its
Remote-User read.

It speaks to the local figaro daemon at $FIGARO_RUNTIME_DIR/angelus.sock,
else $XDG_RUNTIME_DIR/figaro/angelus.sock.

  verbs  figaro.model  system.provider + system.model on a figaro
         figaro.ttl    system.ttl on a figaro
         role.model    system.provider + system.model on a role form
                       (takes effect at the next succession)
`

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintf(os.Stderr, "figaro-approvals: %s\n", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		fmt.Print(usage)
		return nil
	}
	if args[0] != "serve" {
		return fmt.Errorf("want serve, not %q", args[0])
	}
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	fs.Usage = func() { fmt.Fprint(fs.Output(), usage) }
	listen := fs.String("listen", "", "address to serve on, e.g. 127.0.0.1:7482")
	formsFlag := fs.String("forms", "", "comma-separated role forms whose elicit.* requests are listed")
	admin := fs.String("admin", "", "the Remote-User the proxy must name")
	origin := fs.String("origin", "", "the Origin a POST must carry, e.g. https://approvals.example.com")
	peer := fs.String("peer", "", "comma-separated addresses the proxy connects from")
	secretFile := fs.String("edge-secret-file", "", "file holding the secret the proxy sends (default $CREDENTIALS_DIRECTORY/edge)")
	spaDir := fs.String("spa-dir", "", "serve this directory as the single-page front end at /; the HTML page moves to /classic")
	auditPath := fs.String("audit", "", "append-only audit file (default ~/.local/state/figaro-approvals/audit.log)")
	if err := fs.Parse(args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("serve takes no arguments, got %q", fs.Args())
	}
	var forms []string
	for _, f := range strings.Split(*formsFlag, ",") {
		if f = strings.TrimSpace(f); f != "" {
			forms = append(forms, f)
		}
	}
	if *listen == "" || *admin == "" || *origin == "" || len(forms) == 0 {
		return fmt.Errorf("serve needs --listen, --forms, --admin and --origin")
	}
	peers, err := parsePeers(*peer)
	if err != nil {
		return err
	}
	secret, err := readEdgeSecret(*secretFile)
	if err != nil {
		return err
	}
	endpoint, err := localEndpoint()
	if err != nil {
		return err
	}
	audit, err := openAudit(*auditPath)
	if err != nil {
		return err
	}
	defer audit.Close()
	d := &approvals.Decider{
		Forms: daemonForms{endpoint: endpoint},
		Audit: approvals.NewAudit(io.MultiWriter(audit, os.Stdout)),
		Now:   time.Now,
	}
	server := approvals.NewServer(d, forms, *admin, *origin, secret, peers)
	if *spaDir != "" {
		server.SPA = os.DirFS(*spaDir)
		if err := server.CheckSPA(); err != nil {
			return err
		}
	}
	srv := &http.Server{Addr: *listen, Handler: server.Handler(),
		ReadHeaderTimeout: 10 * time.Second}
	return srv.ListenAndServe()
}

func parsePeers(raw string) ([]netip.Addr, error) {
	var out []netip.Addr
	for _, p := range strings.Split(raw, ",") {
		if p = strings.TrimSpace(p); p == "" {
			continue
		}
		a, err := netip.ParseAddr(p)
		if err != nil {
			return nil, fmt.Errorf("--peer %q: %w", p, err)
		}
		out = append(out, a.Unmap())
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("serve needs --peer: the proxy's address")
	}
	return out, nil
}

func readEdgeSecret(path string) ([]byte, error) {
	if path == "" {
		dir := os.Getenv("CREDENTIALS_DIRECTORY")
		if dir == "" {
			return nil, fmt.Errorf("serve needs --edge-secret-file or a LoadCredential named edge")
		}
		path = filepath.Join(dir, "edge")
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("edge secret: %w", err)
	}
	b = []byte(strings.TrimSpace(string(b)))
	if len(b) < 32 {
		return nil, fmt.Errorf("edge secret in %s is shorter than 32 bytes", path)
	}
	return b, nil
}

func openAudit(path string) (*os.File, error) {
	if path == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return nil, err
		}
		path = filepath.Join(home, ".local", "state", "figaro-approvals", "audit.log")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	return os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
}

func localEndpoint() (transport.Endpoint, error) {
	if t := strings.TrimSpace(os.Getenv("FIGARO_TROUPE")); t != "" {
		return transport.Endpoint{}, fmt.Errorf("FIGARO_TROUPE=%s: figaro-approvals acts on the local daemon only", t)
	}
	dir := os.Getenv("FIGARO_RUNTIME_DIR")
	if dir == "" {
		if x := os.Getenv("XDG_RUNTIME_DIR"); x != "" {
			dir = filepath.Join(x, "figaro")
		} else {
			dir = filepath.Join(os.TempDir(), "figaro")
		}
	}
	return transport.UnixEndpoint(filepath.Join(dir, "angelus.sock")), nil
}

type daemonForms struct{ endpoint transport.Endpoint }

func (d daemonForms) aria(ctx context.Context, id string) (*sdk.Aria, error) {
	a, err := sdk.DialAngelus(d.endpoint)
	if err != nil {
		return nil, err
	}
	defer a.Close()
	resp, err := a.Attach(ctx, id)
	if err != nil {
		return nil, fmt.Errorf("attach %s: %w", id, err)
	}
	if resp.FigaroID != id {
		return nil, fmt.Errorf("%s resolved to %s: refusing to act on another form", id, resp.FigaroID)
	}
	return sdk.DialAria(sdk.Addr{Endpoint: d.endpoint, ID: resp.FigaroID}, nil)
}

func (d daemonForms) Read(ctx context.Context, id string) (form.Snapshot, uint64, error) {
	c, err := d.aria(ctx, id)
	if err != nil {
		return form.Snapshot{}, 0, err
	}
	defer c.Close()
	resp, err := c.Form(ctx)
	if err != nil {
		return form.Snapshot{}, 0, err
	}
	return resp.Snapshot, resp.Version, nil
}

func (d daemonForms) Set(ctx context.Context, id string, set map[string]json.RawMessage, remove []string, ifVersion uint64) error {
	c, err := d.aria(ctx, id)
	if err != nil {
		return err
	}
	defer c.Close()
	_, err = c.SetWith(ctx, rpc.SetRequest{Patch: form.Build(form.Snapshot{}, set, remove), IfVersion: ifVersion, Assert: true})
	return err
}
