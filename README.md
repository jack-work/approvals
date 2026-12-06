# figaro-approvals

The owner approvals page for figaro role forms, formerly `figaro approvals
serve` on keel jack/figaro lane/approvals-release (83e490b29). A figaro files
`elicit.<id>` on its role form; this page lists those requests and lets the
owner approve a fixed per-verb template patch or deny it.

    figaro-approvals serve --listen 127.0.0.1:7482 --peer 127.0.0.1 \
      --forms @5ca1ab1e --admin admin --origin https://approvals.example.com \
      [--edge-secret-file F] [--spa-dir D] [--audit F]

`figaro-approvals --help` has the rest. It talks to the local figaro daemon
over `$FIGARO_RUNTIME_DIR/angelus.sock` (else `$XDG_RUNTIME_DIR/figaro/`)
through figaro's public `sdk` and `api` packages only.

## Tests

    go test ./...
    nix flake check

The equivalence test runs the old figaro verb and this binary side by side
against one fake daemon and compares every response, daemon write and audit
line. It needs a figaro built from the lane commit:

    git -C <figaro checkout> worktree add /tmp/fa-old 83e490b29
    (cd /tmp/fa-old && go build -o /tmp/figaro-old ./cmd/figaro)
    FIGARO_APPROVALS_OLD=/tmp/figaro-old go test -count=1 -run Equivalent -v ./cmd/figaro-approvals
