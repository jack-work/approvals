package fakedaemon

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sync"

	"github.com/jack-work/figaro/api/form"
	"github.com/jack-work/figaro/api/rpc"
	"github.com/jack-work/jkrpc"
)

type Write struct {
	Form    string          `json:"form"`
	Request json.RawMessage `json:"request"`
	Outcome string          `json:"outcome"`
}

type entry struct {
	snap    form.Snapshot
	version uint64
}

type Daemon struct {
	RuntimeDir string
	ln         net.Listener
	mu         sync.Mutex
	forms      map[string]*entry
	writes     []Write
	failSet    map[string]bool
	alias      map[string]string
}

func Start(dir string) (*Daemon, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	ln, err := net.Listen("unix", filepath.Join(dir, "angelus.sock"))
	if err != nil {
		return nil, err
	}
	d := &Daemon{RuntimeDir: dir, ln: ln, forms: map[string]*entry{}}
	go d.accept()
	return d, nil
}

func (d *Daemon) Close() error { return d.ln.Close() }

func (d *Daemon) Seed(forms map[string]map[string]json.RawMessage, versions map[string]uint64) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.forms = map[string]*entry{}
	d.writes = nil
	d.failSet = nil
	for id, m := range forms {
		d.forms[id] = &entry{snap: form.FromMap(m), version: versions[id]}
	}
}

func (d *Daemon) FailSetOn(id string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.failSet == nil {
		d.failSet = map[string]bool{}
	}
	d.failSet[id] = true
}

func (d *Daemon) Alias(id, to string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.alias == nil {
		d.alias = map[string]string{}
	}
	d.alias[id] = to
}

func (d *Daemon) Write(id, key string, raw json.RawMessage) {
	d.mu.Lock()
	defer d.mu.Unlock()
	e := d.forms[id]
	e.snap = e.snap.Apply(form.Build(form.Snapshot{}, map[string]json.RawMessage{key: raw}, nil))
	e.version++
}

func (d *Daemon) Heal() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.failSet = nil
}

func (d *Daemon) Writes() []Write {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]Write(nil), d.writes...)
}

func (d *Daemon) Snapshot(id string) (json.RawMessage, uint64) {
	d.mu.Lock()
	defer d.mu.Unlock()
	e, ok := d.forms[id]
	if !ok {
		return nil, 0
	}
	all := map[string]json.RawMessage{}
	for k, v := range e.snap.All() {
		all[k] = v
	}
	b, _ := json.Marshal(all)
	return b, e.version
}

func (d *Daemon) accept() {
	for {
		c, err := d.ln.Accept()
		if err != nil {
			return
		}
		srv := jkrpc.NewServer(jkrpc.NewConn(c), map[string]jkrpc.HandlerFunc{
			rpc.MethodAttach: d.attach,
			rpc.MethodForm:   d.form,
			rpc.MethodSet:    d.set,
		})
		go func() { _ = srv.Serve(context.Background()) }()
	}
}

func (d *Daemon) attach(_ context.Context, params json.RawMessage) (any, error) {
	var req rpc.AttachRequest
	if err := json.Unmarshal(params, &req); err != nil {
		return nil, err
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if to, ok := d.alias[req.FigaroID]; ok {
		return rpc.AttachResponse{FigaroID: to}, nil
	}
	if _, ok := d.forms[req.FigaroID]; !ok {
		return nil, fmt.Errorf("no such figaro %s", req.FigaroID)
	}
	return rpc.AttachResponse{FigaroID: req.FigaroID}, nil
}

func (d *Daemon) form(_ context.Context, params json.RawMessage) (any, error) {
	id := rpc.AriaOf(params)
	d.mu.Lock()
	defer d.mu.Unlock()
	e, ok := d.forms[id]
	if !ok {
		return nil, fmt.Errorf("no such figaro %s", id)
	}
	return rpc.FormResponse{Snapshot: e.snap, Version: e.version}, nil
}

func (d *Daemon) set(_ context.Context, params json.RawMessage) (any, error) {
	id := rpc.AriaOf(params)
	var req rpc.SetRequest
	if err := json.Unmarshal(params, &req); err != nil {
		return nil, err
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	w := Write{Form: id, Request: canonical(params)}
	refuse := func(format string, a ...any) (any, error) {
		w.Outcome = fmt.Sprintf(format, a...)
		d.writes = append(d.writes, w)
		return nil, fmt.Errorf("%s", w.Outcome)
	}
	e, ok := d.forms[id]
	switch {
	case !ok:
		return refuse("no such figaro %s", id)
	case d.failSet[id]:
		return refuse("injected failure on %s", id)
	case req.IfVersion != 0 && req.IfVersion != e.version:
		return refuse("form %s is at version %d, not %d", id, e.version, req.IfVersion)
	}
	e.snap = e.snap.Apply(req.Patch)
	e.version++
	w.Outcome = "applied"
	d.writes = append(d.writes, w)
	return rpc.SetResponse{OK: true, Version: e.version}, nil
}

func canonical(raw json.RawMessage) json.RawMessage {
	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		return raw
	}
	b, _ := json.Marshal(v)
	return b
}
