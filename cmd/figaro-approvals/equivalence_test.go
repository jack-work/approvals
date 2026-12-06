package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jack-work/approvals/internal/fakedaemon"
)

// TestEquivalentToTheFigaroVerb runs `figaro approvals serve` from the lane
// commit and this binary against the same fake daemon state and requests, and
// compares responses, daemon writes, audit lines and startup refusals.
// FIGARO_APPROVALS_OLD names the old figaro binary; without it the test skips.

const (
	origin  = "https://approvals.example.com"
	admin   = "admin"
	edge    = "0123456789abcdef0123456789abcdef-equivalence"
	seatID  = "0123456789abcdef0123456789abcdef"
	otherID = "fedcba9876543210fedcba9876543210"
)

type server struct {
	name   string
	argv   []string
	daemon *fakedaemon.Daemon
	base   string
	audit  string
	tokens map[string]string
}

type step struct {
	name    string
	method  string
	path    string
	header  map[string]string
	form    map[string]string
	json    map[string]any
	rawBody string
	token   string
}

type observed struct {
	Status  int
	Header  map[string]string
	Body    string
	Writes  []fakedaemon.Write
	Forms   map[string]string
	AuditLn []string
}

var tokenRe = regexp.MustCompile(`("token":"|name="token" value=")[0-9a-f]{64}"`)
var auditTimeRe = regexp.MustCompile(`"time":"[^"]*"`)

func seed(now time.Time) (map[string]map[string]json.RawMessage, map[string]uint64) {
	exp := now.Add(2 * time.Hour).UTC().Format(time.RFC3339)
	past := now.Add(-time.Hour).UTC().Format(time.RFC3339)
	far := now.Add(48 * time.Hour).UTC().Format(time.RFC3339)
	elicit := map[string]any{
		"r1": map[string]any{"verb": "figaro.ttl", "target": seatID, "set": map[string]any{"system.ttl": "8h"}, "reason": "<script>alert(1)</script> longer runs", "expires": exp, "state": "pending"},
		"r2": map[string]any{"verb": "role.model", "target": role, "set": map[string]any{"system.provider": "anthropic", "system.model": "claude-opus-4"}, "reason": "the seat needs more", "expires": exp, "state": "pending"},
		"r3": map[string]any{"verb": "figaro.model", "target": otherID, "set": map[string]any{"system.provider": "openai", "system.model": "gpt-5"}, "reason": "swap", "expires": exp, "state": "pending"},
		"r4": map[string]any{"verb": "figaro.ttl", "target": seatID, "set": map[string]any{"system.ttl": "1h"}, "reason": "late", "expires": past, "state": "pending"},
		"r5": map[string]any{"verb": "figaro.ttl", "target": seatID, "set": map[string]any{"system.ttl": "2h"}, "reason": "too far out", "expires": far, "state": "pending"},
		"r6": map[string]any{"verb": "owner.root", "target": seatID, "set": map[string]any{}, "reason": "escalate", "expires": exp, "state": "pending"},
		"r7": map[string]any{"verb": "figaro.model", "target": seatID, "set": map[string]any{"system.provider": "anthropic", "system.model": "x\u0007y"}, "reason": "ctl", "expires": exp, "state": "pending"},
		"r8": map[string]any{"verb": "figaro.ttl", "target": seatID, "set": map[string]any{"system.ttl": "48h"}, "reason": "already", "expires": exp, "state": "pending", "extra": 1},
		"r9": map[string]any{"verb": "figaro.ttl", "target": otherID, "set": map[string]any{"system.ttl": "48h"}, "reason": "no-op", "expires": exp, "state": "pending"},
	}
	eb, _ := json.Marshal(elicit)
	return map[string]map[string]json.RawMessage{
			role:    {"mantra": json.RawMessage(`"rule"`), "elicit": eb, "system": json.RawMessage(`{"provider":"anthropic","model":"claude-sonnet-4-5"}`)},
			seatID:  {"system": json.RawMessage(`{"ttl":"4h","provider":"anthropic","model":"claude-sonnet-4-5"}`)},
			otherID: {"system": json.RawMessage(`{"ttl":"48h","provider":"anthropic","model":"claude-haiku-4-5"}`)},
		}, map[string]uint64{
			role: 10, seatID: 20, otherID: 30,
		}
}

func edgeHeaders(extra map[string]string) map[string]string {
	h := map[string]string{"X-Figaro-Approvals-Edge": edge, "Remote-User": admin}
	for k, v := range extra {
		if v == "" {
			delete(h, k)
			continue
		}
		h[k] = v
	}
	return h
}

func same(extra map[string]string) map[string]string {
	h := map[string]string{"Origin": origin}
	for k, v := range extra {
		h[k] = v
	}
	return edgeHeaders(h)
}

func decisionForm(id, verb string) step {
	return step{name: "html " + verb + " " + id, method: "POST", path: "/" + verb, header: same(nil), token: id,
		form: map[string]string{"filing": role, "id": id}}
}

func apiDecision(id, verb string) step {
	return step{name: "api " + verb + " " + id, method: "POST",
		path:   "/api/v1/requests/" + url.PathEscape(role) + "/" + id + "/" + verb,
		header: same(map[string]string{"Content-Type": "application/json"}), token: id, json: map[string]any{}}
}

var list = step{name: "api list", method: "GET", path: "/api/v1/requests", header: edgeHeaders(nil)}

func scenarios() map[string][]step {
	gate := []step{
		{name: "no edge header", method: "GET", path: "/", header: edgeHeaders(map[string]string{"X-Figaro-Approvals-Edge": ""})},
		{name: "wrong edge secret", method: "GET", path: "/", header: edgeHeaders(map[string]string{"X-Figaro-Approvals-Edge": strings.Repeat("x", len(edge))})},
		{name: "edge secret prefix", method: "GET", path: "/", header: edgeHeaders(map[string]string{"X-Figaro-Approvals-Edge": edge[:32]})},
		{name: "no remote user", method: "GET", path: "/", header: edgeHeaders(map[string]string{"Remote-User": ""})},
		{name: "other remote user", method: "GET", path: "/", header: edgeHeaders(map[string]string{"Remote-User": "owner"})},
		{name: "remote user case", method: "GET", path: "/", header: edgeHeaders(map[string]string{"Remote-User": "Admin"})},
		{name: "list page", method: "GET", path: "/", header: edgeHeaders(nil)},
		{name: "css", method: "GET", path: "/page.css", header: edgeHeaders(nil)},
		{name: "classic without spa", method: "GET", path: "/classic", header: edgeHeaders(nil)},
		{name: "app without spa", method: "GET", path: "/app/", header: edgeHeaders(nil)},
		{name: "detail r1", method: "GET", path: "/r/" + url.PathEscape(role) + "/r1", header: edgeHeaders(nil)},
		{name: "detail r6", method: "GET", path: "/r/" + url.PathEscape(role) + "/r6", header: edgeHeaders(nil)},
		{name: "detail r8", method: "GET", path: "/r/" + url.PathEscape(role) + "/r8", header: edgeHeaders(nil)},
		{name: "detail missing", method: "GET", path: "/r/" + url.PathEscape(role) + "/zz", header: edgeHeaders(nil)},
		list,
		{name: "api one r2", method: "GET", path: "/api/v1/requests/" + url.PathEscape(role) + "/r2", header: edgeHeaders(nil)},
		{name: "api one missing", method: "GET", path: "/api/v1/requests/" + url.PathEscape(role) + "/zz", header: edgeHeaders(nil)},
		{name: "api unknown route", method: "GET", path: "/api/v1/nope", header: edgeHeaders(nil)},
		{name: "get on approve", method: "GET", path: "/approve", header: edgeHeaders(nil)},
	}
	posts := []step{
		list,
		{name: "post without origin or fetch site", method: "POST", path: "/approve", header: edgeHeaders(nil), token: "r1", form: map[string]string{"filing": role, "id": "r1"}},
		{name: "post cross origin", method: "POST", path: "/approve", header: edgeHeaders(map[string]string{"Origin": "https://evil.example"}), token: "r1", form: map[string]string{"filing": role, "id": "r1"}},
		{name: "post origin null cross site", method: "POST", path: "/approve", header: edgeHeaders(map[string]string{"Origin": "null", "Sec-Fetch-Site": "cross-site"}), token: "r1", form: map[string]string{"filing": role, "id": "r1"}},
		{name: "post origin null same-origin forged token", method: "POST", path: "/approve", header: edgeHeaders(map[string]string{"Origin": "null", "Sec-Fetch-Site": "same-origin"}), form: map[string]string{"filing": role, "id": "r1", "hash": "x", "version": "10", "token": strings.Repeat("0", 64)}},
		{name: "post origin of a sibling host", method: "POST", path: "/deny", header: edgeHeaders(map[string]string{"Origin": "https://approvals.example.com.evil.example"}), token: "r1", form: map[string]string{"filing": role, "id": "r1"}},
		{name: "post bad version", method: "POST", path: "/deny", header: same(nil), form: map[string]string{"filing": role, "id": "r1", "version": "ten", "token": "x"}},
		{name: "post token for another filing", method: "POST", path: "/deny", header: same(nil), token: "r1", form: map[string]string{"filing": otherID, "id": "r1"}},
		{name: "api wrong content type", method: "POST", path: "/api/v1/requests/" + url.PathEscape(role) + "/r1/approve", header: same(map[string]string{"Content-Type": "text/plain"}), rawBody: `{}`},
		{name: "api bad json", method: "POST", path: "/api/v1/requests/" + url.PathEscape(role) + "/r1/approve", header: same(map[string]string{"Content-Type": "application/json; charset=utf-8"}), rawBody: `{`},
		{name: "api forged token", method: "POST", path: "/api/v1/requests/" + url.PathEscape(role) + "/r1/approve", header: same(map[string]string{"Content-Type": "application/json"}), rawBody: `{"hash":"x","version":10,"token":"00"}`},
		{name: "api post without origin", method: "POST", path: "/api/v1/requests/" + url.PathEscape(role) + "/r1/approve", header: edgeHeaders(map[string]string{"Content-Type": "application/json"}), token: "r1", json: map[string]any{}},
		{name: "api post null same-origin", method: "POST", path: "/api/v1/requests/" + url.PathEscape(role) + "/r1/deny", header: edgeHeaders(map[string]string{"Content-Type": "application/json", "Origin": "null", "Sec-Fetch-Site": "same-origin"}), token: "r1", json: map[string]any{}},
	}
	decide := []step{
		list,
		apiDecision("r1", "approve"),
		apiDecision("r1", "approve"),
		list,
		decisionForm("r2", "approve"),
		list,
		decisionForm("r3", "deny"),
		list,
		apiDecision("r4", "approve"),
		apiDecision("r4", "deny"),
		list,
		apiDecision("r9", "approve"),
		list,
		decisionForm("r6", "approve"),
		decisionForm("r6", "deny"),
		{name: "list after", method: "GET", path: "/", header: edgeHeaders(nil)},
	}
	stale := []step{
		list,
		{name: "approve r3 after r1 moved the role form", method: "SEQ"},
		apiDecision("r1", "approve"),
		apiDecision("r3", "approve"),
		list,
		apiDecision("r3", "approve"),
	}
	crash := []step{
		list,
		{name: "role form refuses writes", method: "FAIL", path: role},
		apiDecision("r1", "approve"),
		list,
		decisionForm("r1", "approve"),
		{name: "role form heals", method: "HEAL"},
		list,
		decisionForm("r1", "approve"),
		{name: "seat refuses writes", method: "FAIL", path: seatID},
		list,
		apiDecision("r7", "deny"),
		decisionForm("r2", "approve"),
		list,
		apiDecision("r3", "approve"),
	}
	return map[string][]step{"gate": gate, "posts": posts, "decide": decide, "stale": stale, "crash": crash}
}

func TestEquivalentToTheFigaroVerb(t *testing.T) {
	old := os.Getenv("FIGARO_APPROVALS_OLD")
	if old == "" {
		t.Skip("FIGARO_APPROVALS_OLD names a figaro built from lane/approvals-release")
	}
	work := shortTemp(t)
	bin := filepath.Join(work, "figaro-approvals")
	if out, err := exec.Command("go", "build", "-o", bin, ".").CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	secret := filepath.Join(work, "edge")
	_ = os.WriteFile(secret, []byte(edge+"\n"), 0o600)
	spa := filepath.Join(work, "spa")
	_ = os.MkdirAll(filepath.Join(spa, "fonts"), 0o755)
	_ = os.WriteFile(filepath.Join(spa, "index.html"), []byte("<!doctype html><script src=/app.js></script>"), 0o644)
	_ = os.WriteFile(filepath.Join(spa, "app.js"), []byte("console.log(1)"), 0o644)
	_ = os.WriteFile(filepath.Join(spa, "fonts", "a.woff2"), []byte("font"), 0o644)
	stamp := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	for _, p := range []string{spa, filepath.Join(spa, "index.html"), filepath.Join(spa, "app.js"), filepath.Join(spa, "fonts", "a.woff2")} {
		_ = os.Chtimes(p, stamp, stamp)
	}

	variants := []struct {
		name  string
		extra []string
		plan  []string
	}{
		{"html", nil, []string{"gate", "posts", "decide", "stale", "crash"}},
		{"spa", []string{"--spa-dir", spa}, []string{"gate", "decide"}},
		{"wrong peer", []string{"--peer", "10.9.8.7"}, []string{"gate"}},
		{"peer list", []string{"--peer", "10.9.8.7,::ffff:127.0.0.1"}, []string{"gate"}},
	}
	plans := scenarios()
	spaSteps := []step{
		{name: "spa root", method: "GET", path: "/", header: edgeHeaders(nil)},
		{name: "spa index name", method: "GET", path: "/index.html", header: edgeHeaders(nil)},
		{name: "spa asset", method: "GET", path: "/app.js", header: edgeHeaders(nil)},
		{name: "spa font", method: "GET", path: "/fonts/a.woff2", header: edgeHeaders(nil)},
		{name: "spa app redirect", method: "GET", path: "/app", header: edgeHeaders(nil)},
		{name: "spa app prefix", method: "GET", path: "/app/app.js", header: edgeHeaders(nil)},
		{name: "spa classic", method: "GET", path: "/classic", header: edgeHeaders(nil)},
		{name: "spa asset without edge", method: "GET", path: "/app.js", header: edgeHeaders(map[string]string{"X-Figaro-Approvals-Edge": ""})},
		{name: "spa unknown", method: "GET", path: "/nope.js", header: edgeHeaders(nil)},
	}
	compared := 0
	for _, v := range variants {
		for _, plan := range v.plan {
			steps := plans[plan]
			if v.name == "spa" && plan == "gate" {
				steps = append(slices.Clone(steps), spaSteps...)
			}
			now := time.Now()
			forms, versions := seed(now)
			var got [2][]observed
			for i, s := range []*server{
				{name: "old", argv: []string{old, "approvals", "serve"}},
				{name: "new", argv: []string{bin, "serve"}},
			} {
				got[i] = s.run(t, work, secret, v.extra, forms, versions, steps)
			}
			for j := range steps {
				compared++
				a, b := got[0][j], got[1][j]
				ab, _ := json.MarshalIndent(a, "", " ")
				bb, _ := json.MarshalIndent(b, "", " ")
				if !bytes.Equal(ab, bb) {
					t.Errorf("%s/%s step %d %q differs\nold: %s\nnew: %s", v.name, plan, j, steps[j].name, ab, bb)
				}
			}
			t.Logf("%s/%s: %d steps, %d writes", v.name, plan, len(steps), len(got[1][len(steps)-1].Writes))
		}
	}
	t.Logf("compared %d request/response/write observations", compared)

	refusals := []struct {
		name string
		args []string
	}{
		{"spa dir routes api", []string{"--spa-dir", "SPA:api"}},
		{"spa dir routes page.css", []string{"--spa-dir", "SPA:page.css"}},
		{"spa dir routes classic", []string{"--spa-dir", "SPA:classic"}},
		{"spa dir without index", []string{"--spa-dir", "SPA:"}},
		{"short secret", []string{"--edge-secret-file", "SHORT"}},
		{"no peer", []string{"--peer", " "}},
		{"bad peer", []string{"--peer", "somehost"}},
	}
	for _, r := range refusals {
		var outs [2]string
		for i, argv := range [][]string{{old, "approvals", "serve"}, {bin, "serve"}} {
			args := []string{"--listen", "127.0.0.1:0", "--forms", role, "--admin", admin, "--origin", origin, "--peer", "127.0.0.1", "--edge-secret-file", secret, "--audit", filepath.Join(work, "refusal-audit")}
			for k := 0; k < len(r.args); k += 2 {
				val := r.args[k+1]
				switch {
				case strings.HasPrefix(val, "SPA:"):
					dir := filepath.Join(work, fmt.Sprintf("bad-%d-%s", i, strings.ReplaceAll(r.name, " ", "-")))
					_ = os.MkdirAll(dir, 0o755)
					if n := strings.TrimPrefix(val, "SPA:"); n != "" {
						_ = os.WriteFile(filepath.Join(dir, "index.html"), []byte("x"), 0o644)
						_ = os.WriteFile(filepath.Join(dir, n), []byte("x"), 0o644)
					}
					val = dir
				case val == "SHORT":
					val = filepath.Join(work, "short")
					_ = os.WriteFile(val, []byte(strings.Repeat("s", 31)), 0o600)
				}
				args = replaceFlag(args, r.args[k], val)
			}
			cmd := exec.Command(argv[0], append(argv[1:], args...)...)
			cmd.Env = isolatedEnv(work, filepath.Join(work, "no-daemon"))
			out, err := runBriefly(cmd)
			if err == nil {
				t.Errorf("%s: %s started", r.name, argv[0])
			}
			outs[i] = out
		}
		if core(outs[0]) != core(outs[1]) {
			t.Errorf("%s: refusals differ\nold: %q\nnew: %q", r.name, outs[0], outs[1])
		} else {
			t.Logf("%s: both refuse: %s", r.name, core(outs[1]))
		}
	}
}

func core(out string) string {
	out = strings.TrimSpace(out)
	for _, p := range []string{"figaro-approvals: ", "figaro: ", "error: "} {
		out = strings.TrimPrefix(out, p)
	}
	out = strings.TrimPrefix(out, "approvals serve needs")
	out = strings.TrimPrefix(out, "serve needs")
	return regexp.MustCompile(`bad-\d-`).ReplaceAllString(out, "bad-N-")
}

func replaceFlag(args []string, flag, val string) []string {
	for i := 0; i+1 < len(args); i++ {
		if args[i] == flag {
			args[i+1] = val
			return args
		}
	}
	return append(args, flag, val)
}

func runBriefly(cmd *exec.Cmd) (string, error) {
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Start(); err != nil {
		return "", err
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case err := <-done:
		return out.String(), err
	case <-time.After(5 * time.Second):
		_ = cmd.Process.Kill()
		<-done
		return out.String(), nil
	}
}

func isolatedEnv(work, runtime string) []string {
	home := filepath.Join(work, "home")
	_ = os.MkdirAll(home, 0o700)
	return []string{
		"HOME=" + home,
		"PATH=" + os.Getenv("PATH"),
		"FIGARO_RUNTIME_DIR=" + runtime,
		"FIGARO_CONFIG_DIR=" + filepath.Join(work, "config"),
		"XDG_CONFIG_HOME=" + filepath.Join(work, "xdg-config"),
		"XDG_STATE_HOME=" + filepath.Join(work, "xdg-state"),
		"XDG_CACHE_HOME=" + filepath.Join(work, "xdg-cache"),
		"FIGARO_NO_SELF_SPAWN=1",
	}
}

func freePort(t *testing.T) string {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().String()
}

func (s *server) run(t *testing.T, work, secret string, extra []string, forms map[string]map[string]json.RawMessage, versions map[string]uint64, steps []step) []observed {
	t.Helper()
	rt, err := os.MkdirTemp(work, "rt")
	if err != nil {
		t.Fatal(err)
	}
	d, err := fakedaemon.Start(rt)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	d.Seed(forms, versions)
	s.daemon = d
	addr := freePort(t)
	s.base = "http://" + addr
	s.audit = filepath.Join(rt, "audit.log")
	s.tokens = map[string]string{}
	args := []string{"--listen", addr, "--forms", role, "--admin", admin, "--origin", origin, "--peer", "127.0.0.1", "--edge-secret-file", secret, "--audit", s.audit}
	for k := 0; k+1 < len(extra); k += 2 {
		args = replaceFlag(args, extra[k], extra[k+1])
	}
	cmd := exec.Command(s.argv[0], append(s.argv[1:], args...)...)
	cmd.Env = isolatedEnv(work, rt)
	var log bytes.Buffer
	cmd.Stdout, cmd.Stderr = &log, &log
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }()
	deadline := time.Now().Add(10 * time.Second)
	for {
		c, err := net.Dial("tcp", addr)
		if err == nil {
			c.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s did not listen: %s", s.name, log.String())
		}
		time.Sleep(20 * time.Millisecond)
	}
	var out []observed
	for _, st := range steps {
		if st.method == "FAIL" || st.method == "HEAL" {
			if st.method == "FAIL" {
				d.FailSetOn(st.path)
			} else {
				d.Heal()
			}
			out = append(out, s.observe(nil, forms))
			continue
		}
		if st.method == "SEQ" {
			d.Write(role, "mantra", json.RawMessage(`"moved"`))
			out = append(out, s.observe(nil, forms))
			continue
		}
		resp := s.do(t, st)
		out = append(out, s.observe(resp, forms))
	}
	return out
}

func (s *server) do(t *testing.T, st step) *http.Response {
	t.Helper()
	var body io.Reader
	var tok struct {
		hash, token string
		version     string
	}
	if st.token != "" {
		if raw, ok := s.tokens[st.token]; ok {
			parts := strings.SplitN(raw, "\x00", 3)
			tok.hash, tok.version, tok.token = parts[0], parts[1], parts[2]
		}
	}
	switch {
	case st.form != nil:
		f := url.Values{}
		if st.token != "" {
			f.Set("hash", tok.hash)
			f.Set("version", tok.version)
			f.Set("token", tok.token)
		}
		for k, v := range st.form {
			f.Set(k, v)
		}
		body = strings.NewReader(f.Encode())
	case st.json != nil:
		m := map[string]any{}
		if st.token != "" {
			var v uint64
			fmt.Sscan(tok.version, &v)
			m["hash"], m["version"], m["token"] = tok.hash, v, tok.token
		}
		b, _ := json.Marshal(m)
		body = bytes.NewReader(b)
	case st.rawBody != "":
		body = strings.NewReader(st.rawBody)
	}
	req, err := http.NewRequest(st.method, s.base+st.path, body)
	if err != nil {
		t.Fatal(err)
	}
	if st.form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	for k, v := range st.header {
		req.Header.Set(k, v)
	}
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	if st.path == "/api/v1/requests" && resp.StatusCode == 200 {
		b, _ := io.ReadAll(resp.Body)
		resp.Body = io.NopCloser(bytes.NewReader(b))
		var l struct {
			Requests []struct {
				ID, Hash, Token string
				Version         uint64
			}
		}
		_ = json.Unmarshal(b, &l)
		for _, r := range l.Requests {
			s.tokens[r.ID] = r.Hash + "\x00" + fmt.Sprint(r.Version) + "\x00" + r.Token
		}
	}
	return resp
}

func (s *server) observe(resp *http.Response, forms map[string]map[string]json.RawMessage) observed {
	var o observed
	if resp != nil {
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		o.Status = resp.StatusCode
		o.Body = tokenRe.ReplaceAllString(string(b), `${1}TOKEN"`)
		o.Header = map[string]string{}
		for k := range resp.Header {
			if k == "Date" {
				continue
			}
			o.Header[k] = strings.Join(resp.Header.Values(k), ", ")
		}
	}
	o.Writes = s.daemon.Writes()
	o.Forms = map[string]string{}
	for id := range forms {
		b, v := s.daemon.Snapshot(id)
		o.Forms[id] = fmt.Sprintf("v%d %s", v, b)
	}
	b, _ := os.ReadFile(s.audit)
	for _, l := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		if l != "" {
			o.AuditLn = append(o.AuditLn, auditTimeRe.ReplaceAllString(l, `"time":"T"`))
		}
	}
	return o
}
