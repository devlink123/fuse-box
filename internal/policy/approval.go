package policy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// DefaultApprovalTimeout is the per-prompt deadline applied by every interactive approver.
// Expiry always denies (fail-closed).
const DefaultApprovalTimeout = 60 * time.Second

const (
	approvalModeDeny    = "deny"
	approvalModeTTY     = "tty"
	approvalModeWebhook = "webhook"
	approvalModeDesktop = "desktop"
	approvalModeCommand = "command"
	approvalModeAuto    = "auto"

	maxDisplayRunes     = 2048
	maxWebhookRespBytes = 64 * 1024
)

var (
	// ErrApprovalTimeout is returned (together with approved=false) when an operator does not answer in time.
	ErrApprovalTimeout = errors.New("approval timed out")
	// ErrApprovalUnavailable is returned when no approval channel is configured or usable.
	ErrApprovalUnavailable = errors.New("no approval channel available")
	// ErrApprovalEOF is returned when the interactive input stream ends before an answer.
	ErrApprovalEOF = errors.New("approval input closed (EOF)")
)

// ---------------------------------------------------------------------------
// Context-carried request details (host-path normalized by Engine before delivery).
// ---------------------------------------------------------------------------

// ApprovalInfo carries structured details of the operation under approval. Engine fills it with
// already-normalized (host-path free) values; approvers still scrub secrets before display/transmit.
type ApprovalInfo struct {
	Command string
	Argv    []string
	Cwd     string
}

type approvalInfoKey struct{}

// WithApprovalInfo attaches structured approval details to ctx.
func WithApprovalInfo(ctx context.Context, info ApprovalInfo) context.Context {
	return context.WithValue(ctx, approvalInfoKey{}, info)
}

// ApprovalInfoFromContext extracts structured approval details, if present.
func ApprovalInfoFromContext(ctx context.Context) (ApprovalInfo, bool) {
	info, ok := ctx.Value(approvalInfoKey{}).(ApprovalInfo)
	return info, ok
}

// ApprovalRequest is the scrubbed, display/transport-ready form of an approval question.
type ApprovalRequest struct {
	SessionID string
	Kind      string // raw engine kind: "hardware_flash_or_reset", "template:<name>", "delete"
	Rule      string // human label, e.g. "hardware_flash: openocd", "delete_approval"
	Command   string // command line, or the virtual path for deletes
	Argv      []string
	Cwd       string
	Time      time.Time
}

// IsDelete reports whether this request is for a delete operation.
func (r ApprovalRequest) IsDelete() bool { return r.Kind == "delete" }

// ---------------------------------------------------------------------------
// Secret scrubbing (policy cannot import internal/audit: audit -> agent -> policy cycle risk).
// ---------------------------------------------------------------------------

var (
	reBearerToken  = regexp.MustCompile(`(?i)(authorization\s*[:=]\s*bearer\s+)[A-Za-z0-9._\-+/=]{8,}`)
	reBearerBare   = regexp.MustCompile(`(?i)(\bbearer\s+)[A-Za-z0-9._\-+/=]{8,}`)
	reKnownTokens  = regexp.MustCompile(`(gh[pousr]_[A-Za-z0-9_]{16,}|github_pat_[A-Za-z0-9_]{16,}|sk-ant-[A-Za-z0-9_\-]{12,}|sk-[A-Za-z0-9_\-]{20,}|AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9\-]{10,})`)
	reURLUserInfo  = regexp.MustCompile(`(https?://[^/\s:@]+:)([^@\s/]+)(@)`)
	reQuerySecret  = regexp.MustCompile(`(?i)([?&](?:access_token|auth_token|id_token|refresh_token|token|api_key|apikey|secret|password|passwd|client_secret|sig|signature)=)([^&\s"'#]+)`)
	reEnvSecretB64 = regexp.MustCompile(`(?i)\b([A-Z0-9_]*(?:TOKEN|SECRET|PASSWORD|PASSWD|API_KEY|APIKEY|PRIVATE_KEY|CREDENTIAL|ACCESS_KEY)[A-Z0-9_]*\s*=\s*)[A-Za-z0-9+/=]{16,}([\s"'&?#;]|$)`)
	reEnvSecret    = regexp.MustCompile(`(?i)\b([A-Z0-9_]*(?:TOKEN|SECRET|PASSWORD|PASSWD|API_KEY|APIKEY|PRIVATE_KEY|CREDENTIAL|ACCESS_KEY)[A-Z0-9_]*\s*=\s*)([^\s"'&/?#;]+|"[^"]*"|'[^']*')`)
)

// ScrubSecrets is the built-in secret redactor applied by every approver (Bearer tokens, AWS keys,
// GitHub PATs, URL userinfo/query tokens, and PASSWORD=/TOKEN=/SECRET=/API_KEY= assignments).
func ScrubSecrets(s string) string {
	if s == "" {
		return s
	}
	s = reBearerToken.ReplaceAllString(s, "${1}[REDACTED]")
	s = reBearerBare.ReplaceAllString(s, "${1}[REDACTED]")
	s = reKnownTokens.ReplaceAllString(s, "[REDACTED]")
	s = reURLUserInfo.ReplaceAllString(s, "${1}[REDACTED]${3}")
	s = reQuerySecret.ReplaceAllString(s, "${1}[REDACTED]")
	s = reEnvSecretB64.ReplaceAllString(s, "${1}[REDACTED]${2}")
	s = reEnvSecret.ReplaceAllString(s, "${1}[REDACTED]")
	return s
}

// composeScrubber always applies the built-in scrubber first, then the caller supplied one
// (e.g. audit.ScrubSecrets + Mapper.SanitizeHostPaths from cmd/fusebox-agent).
func composeScrubber(extra func(string) string) func(string) string {
	return func(s string) string {
		s = ScrubSecrets(s)
		if extra != nil {
			s = extra(s)
			s = ScrubSecrets(s)
		}
		return s
	}
}

func buildApprovalRequest(ctx context.Context, scrub func(string) string, sessionID, kind, detail string) ApprovalRequest {
	info, _ := ApprovalInfoFromContext(ctx)
	command := info.Command
	if command == "" {
		command = detail
	}
	argv := scrubArgv(info.Argv, scrub)
	req := ApprovalRequest{
		SessionID: scrub(sessionID),
		Kind:      kind,
		Command:   scrub(command),
		Argv:      argv,
		Cwd:       scrub(info.Cwd),
		Time:      time.Now(),
	}
	req.Rule = scrub(ruleLabel(kind, command, info.Argv))
	return req
}

var reSecretFlag = regexp.MustCompile(`(?i)^(bearer|-{1,2}(token|password|passwd|secret|api[-_]?key|access[-_]?token|auth[-_]?token|client[-_]?secret|private[-_]?key))$`)

// scrubArgv scrubs each argv element and additionally redacts the value that follows a standalone
// secret-bearing token such as "Bearer" or "--password" (context a per-token regex cannot see).
func scrubArgv(in []string, scrub func(string) string) []string {
	if len(in) == 0 {
		return nil
	}
	out := make([]string, len(in))
	redactNext := false
	for i, a := range in {
		if redactNext {
			out[i] = "[REDACTED]"
			redactNext = false
			continue
		}
		out[i] = scrub(a)
		redactNext = reSecretFlag.MatchString(a)
	}
	return out
}

func ruleLabel(kind, command string, argv []string) string {
	exe := approvalExecutable(command, argv)
	switch {
	case kind == "hardware_flash_or_reset":
		if exe == "" {
			return "hardware_flash"
		}
		return "hardware_flash: " + exe
	case kind == "delete":
		return "delete_approval"
	case strings.HasPrefix(kind, "template:"):
		label := "template_approval: " + strings.TrimPrefix(kind, "template:")
		if exe != "" {
			label += " (" + exe + ")"
		}
		return label
	default:
		return kind
	}
}

func approvalExecutable(command string, argv []string) string {
	tokens := argv
	if len(tokens) == 0 {
		var err error
		tokens, err = splitShellWords(strings.TrimSpace(command))
		if err != nil {
			tokens = strings.Fields(command)
		}
	}
	stripped, _ := stripLeadingEnvAndWrappers(tokens)
	if len(stripped) == 0 {
		stripped = tokens
	}
	if len(stripped) == 0 {
		return ""
	}
	return executableBaseName(stripped[0])
}

// sanitizeDisplay neutralizes terminal escape sequences, control characters, and bidi/format
// characters so an attacker-controlled command line cannot forge or hide prompt content.
func sanitizeDisplay(s string) string {
	var b strings.Builder
	count := 0
	for _, r := range s {
		if count >= maxDisplayRunes {
			b.WriteString("...[truncated]")
			break
		}
		count++
		switch {
		case r == '\n':
			b.WriteString(`\n`)
		case r == '\r':
			b.WriteString(`\r`)
		case r == '\t':
			b.WriteByte(' ')
		case r == utf8.RuneError, unicode.IsControl(r), unicode.Is(unicode.Cf, r):
			b.WriteByte('?')
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// ---------------------------------------------------------------------------
// Shared helpers
// ---------------------------------------------------------------------------

func effectiveTimeout(d time.Duration) time.Duration {
	if d <= 0 {
		return DefaultApprovalTimeout
	}
	return d
}

// gate is a context-aware mutual exclusion lock (serializes prompts without blocking forever on cancel).
type gate chan struct{}

func newGate() gate { return make(gate, 1) }

func (g gate) acquire(ctx context.Context) error {
	select {
	case g <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (g gate) release() { <-g }

func ctxErr(ctx context.Context) error {
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return ErrApprovalTimeout
	}
	return ctx.Err()
}

// ---------------------------------------------------------------------------
// TerminalApprover
// ---------------------------------------------------------------------------

type readResult struct {
	line string
	err  error
	at   time.Time
}

// TerminalApprover prompts on a terminal ([y/N]) and serializes concurrent prompts so they never interleave.
type TerminalApprover struct {
	Timeout  time.Duration
	Scrubber func(string) string

	out     io.Writer
	br      *bufio.Reader
	gate    gate
	pending chan readResult // at most one outstanding read; guarded by gate
	scrub   func(string) string
	closer  io.Closer
}

// NewTerminalApprover builds a TerminalApprover over arbitrary reader/writer (deterministic for tests).
func NewTerminalApprover(in io.Reader, out io.Writer, timeout time.Duration, scrubber func(string) string) *TerminalApprover {
	return &TerminalApprover{
		Timeout:  timeout,
		Scrubber: scrubber,
		out:      out,
		br:       bufio.NewReader(in),
		gate:     newGate(),
		scrub:    composeScrubber(scrubber),
	}
}

// Close releases any OS terminal handles opened by OpenInteractiveTerminal.
func (t *TerminalApprover) Close() error {
	if t.closer != nil {
		return t.closer.Close()
	}
	return nil
}

func (t *TerminalApprover) startRead() chan readResult {
	ch := make(chan readResult, 1)
	br := t.br
	go func() {
		line, err := br.ReadString('\n')
		ch <- readResult{line: line, err: err, at: time.Now()}
	}()
	return ch
}

// Approve implements ApprovalFunc.
func (t *TerminalApprover) Approve(ctx context.Context, sessionID, kind, detail string) (bool, error) {
	if err := t.gate.acquire(ctx); err != nil {
		return false, ctxErr(ctx)
	}
	defer t.gate.release()

	timeout := effectiveTimeout(t.Timeout)
	pctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	req := buildApprovalRequest(ctx, t.scrub, sessionID, kind, detail)
	if _, err := io.WriteString(t.out, formatTerminalPrompt(req, timeout)); err != nil {
		return false, fmt.Errorf("write approval prompt: %w", err)
	}
	shownAt := time.Now()

	for {
		if t.pending == nil {
			t.pending = t.startRead()
		}
		select {
		case res := <-t.pending:
			t.pending = nil
			if res.err != nil && res.line == "" {
				_, _ = io.WriteString(t.out, "\n[fusebox] approval input closed; denied.\n")
				return false, ErrApprovalEOF
			}
			// Input typed before this prompt was displayed (e.g. answer to a timed-out earlier prompt)
			// must never approve a different operation.
			if res.at.Before(shownAt) {
				continue
			}
			ans := strings.ToLower(strings.TrimSpace(res.line))
			ok := ans == "y" || ans == "yes"
			if ok {
				_, _ = io.WriteString(t.out, "[fusebox] approved.\n")
			} else {
				_, _ = io.WriteString(t.out, "[fusebox] denied.\n")
			}
			return ok, nil
		case <-pctx.Done():
			// The blocked read stays pending (bounded to one goroutine); its eventual line is
			// discarded by the staleness check above.
			_, _ = io.WriteString(t.out, "\n[fusebox] approval timed out; denied.\n")
			return false, ctxErr(pctx)
		}
	}
}

func formatTerminalPrompt(req ApprovalRequest, timeout time.Duration) string {
	var b strings.Builder
	b.WriteString("\n========== FuseBox approval required ==========\n")
	fmt.Fprintf(&b, "  Session : %s\n", sanitizeDisplay(req.SessionID))
	fmt.Fprintf(&b, "  Rule    : %s\n", sanitizeDisplay(req.Rule))
	if req.Cwd != "" {
		fmt.Fprintf(&b, "  Cwd     : %s\n", sanitizeDisplay(req.Cwd))
	}
	label := "Command"
	if req.IsDelete() {
		label = "Target "
	}
	fmt.Fprintf(&b, "  %s : %s\n", label, sanitizeDisplay(req.Command))
	fmt.Fprintf(&b, "Approve? [y/N] (auto-deny in %s): ", timeout.Round(time.Second))
	return b.String()
}

// Terminal is an opened interactive console.
type Terminal struct {
	In  io.Reader
	Out io.Writer
	// Dedicated is true when the OS console device (/dev/tty or CONIN$/CONOUT$) was opened.
	Dedicated bool
	closers   []io.Closer
}

// Close closes any handles opened by OpenInteractiveTerminal.
func (t *Terminal) Close() error {
	var first error
	for _, c := range t.closers {
		if err := c.Close(); err != nil && first == nil {
			first = err
		}
	}
	return first
}

// StdinIsTerminal reports whether os.Stdin is a character device that is not the null device.
func StdinIsTerminal() bool {
	st, err := os.Stdin.Stat()
	if err != nil {
		return false
	}
	if st.Mode()&os.ModeCharDevice == 0 {
		return false
	}
	if nul, nerr := os.Stat(os.DevNull); nerr == nil && os.SameFile(st, nul) {
		return false
	}
	return true
}

// OpenInteractiveTerminal opens the controlling console (CONIN$/CONOUT$ on Windows, /dev/tty on Unix),
// falling back to os.Stdin/os.Stderr only when stdin is itself an interactive terminal.
func OpenInteractiveTerminal() (*Terminal, error) {
	inName, outName := "/dev/tty", "/dev/tty"
	if runtime.GOOS == "windows" {
		inName, outName = "CONIN$", "CONOUT$"
	}
	if in, err := os.OpenFile(inName, os.O_RDWR, 0); err == nil {
		if out, oerr := os.OpenFile(outName, os.O_RDWR, 0); oerr == nil {
			return &Terminal{In: in, Out: out, Dedicated: true, closers: []io.Closer{in, out}}, nil
		}
		_ = in.Close()
	}
	if StdinIsTerminal() {
		return &Terminal{In: os.Stdin, Out: os.Stderr}, nil
	}
	return nil, fmt.Errorf("%w: no interactive terminal attached", ErrApprovalUnavailable)
}

// ---------------------------------------------------------------------------
// WebhookApprover
// ---------------------------------------------------------------------------

// WebhookPayload is the JSON body POSTed to the approval endpoint.
type WebhookPayload struct {
	SessionID       string   `json:"session_id"`
	Reason          string   `json:"reason"`
	Command         string   `json:"command"`
	Argv            []string `json:"argv"`
	Cwd             string   `json:"cwd"`
	TimestampUnixMs int64    `json:"timestamp_unix_ms"`
}

// WebhookApprover POSTs a scrubbed JSON request to an HTTP endpoint and expects {"approved":bool,"reason":"..."}.
type WebhookApprover struct {
	URL      string
	Token    string // optional: Authorization: Bearer <token>
	Secret   string // optional: X-Fusebox-Signature: sha256=<hex HMAC of body>
	Timeout  time.Duration
	Scrubber func(string) string
	Client   *http.Client // optional; redirects are never followed

	scrub func(string) string
}

// SignatureHeader is the HMAC-SHA256 header name used by WebhookApprover.
const SignatureHeader = "X-Fusebox-Signature"

// SignWebhookBody returns the "sha256=<hex>" signature for body under secret.
func SignWebhookBody(secret string, body []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(body)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

func isLoopbackHost(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(strings.Trim(host, "[]"))
	return ip != nil && ip.IsLoopback()
}

// NewWebhookApprover validates configuration (http/https only; credentials never sent over plain
// http to non-loopback hosts).
func NewWebhookApprover(rawURL, token, secret string, timeout time.Duration, scrubber func(string) string) (*WebhookApprover, error) {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return nil, errors.New("approval webhook URL must be an absolute http(s) URL")
	}
	if u.Scheme == "http" && (token != "" || secret != "") && !isLoopbackHost(u.Hostname()) {
		return nil, errors.New("refusing to send approval credentials over plain http to a non-loopback host; use https")
	}
	return &WebhookApprover{
		URL:      u.String(),
		Token:    token,
		Secret:   secret,
		Timeout:  timeout,
		Scrubber: scrubber,
		scrub:    composeScrubber(scrubber),
	}, nil
}

// Approve implements ApprovalFunc. Any transport/parse/status failure denies.
func (w *WebhookApprover) Approve(ctx context.Context, sessionID, kind, detail string) (bool, error) {
	scrub := w.scrub
	if scrub == nil {
		scrub = composeScrubber(w.Scrubber)
	}
	pctx, cancel := context.WithTimeout(ctx, effectiveTimeout(w.Timeout))
	defer cancel()

	req := buildApprovalRequest(ctx, scrub, sessionID, kind, detail)
	payload := WebhookPayload{
		SessionID:       req.SessionID,
		Reason:          req.Rule,
		Command:         req.Command,
		Argv:            req.Argv,
		Cwd:             req.Cwd,
		TimestampUnixMs: req.Time.UnixMilli(),
	}
	if payload.Argv == nil {
		payload.Argv = []string{}
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return false, fmt.Errorf("marshal approval payload: %w", err)
	}

	httpReq, err := http.NewRequestWithContext(pctx, http.MethodPost, w.URL, bytes.NewReader(body))
	if err != nil {
		return false, errors.New("build approval webhook request failed")
	}
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("Accept", "application/json")
	httpReq.Header.Set("User-Agent", "fusebox-agent-approval/1")
	if w.Token != "" {
		httpReq.Header.Set("Authorization", "Bearer "+w.Token)
	}
	if w.Secret != "" {
		httpReq.Header.Set(SignatureHeader, SignWebhookBody(w.Secret, body))
	}

	client := w.Client
	if client == nil {
		client = &http.Client{}
	}
	// Never follow redirects (would forward Authorization/signature to an unexpected host).
	c := *client
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	if c.Timeout == 0 || c.Timeout > effectiveTimeout(w.Timeout) {
		c.Timeout = effectiveTimeout(w.Timeout)
	}

	resp, err := c.Do(httpReq)
	if err != nil {
		if pctx.Err() != nil {
			return false, ctxErr(pctx)
		}
		// Do not echo the URL (may embed credentials in the query string).
		var uerr *url.Error
		if errors.As(err, &uerr) {
			err = uerr.Err
		}
		if os.IsTimeout(err) {
			return false, ErrApprovalTimeout
		}
		return false, fmt.Errorf("approval webhook request failed: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxWebhookRespBytes))
		return false, fmt.Errorf("approval webhook returned HTTP %d", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxWebhookRespBytes+1))
	if err != nil {
		if pctx.Err() != nil {
			return false, ctxErr(pctx)
		}
		return false, errors.New("read approval webhook response failed")
	}
	if len(raw) > maxWebhookRespBytes {
		return false, errors.New("approval webhook response too large")
	}
	var out struct {
		Approved *bool  `json:"approved"`
		Reason   string `json:"reason"`
	}
	if err := json.Unmarshal(raw, &out); err != nil || out.Approved == nil {
		return false, errors.New("approval webhook returned malformed JSON")
	}
	return *out.Approved, nil
}

// ---------------------------------------------------------------------------
// CommandApprover (custom helper executable) and DesktopApprover (native dialogs)
// ---------------------------------------------------------------------------

// CommandApprover runs a helper executable (never through a shell). It receives the scrubbed request as
// JSON on stdin and via FUSEBOX_APPROVAL_* environment variables; exit code 0 = approve, anything else = deny.
type CommandApprover struct {
	Command  string // executable plus optional space-separated arguments; quotes group words
	Timeout  time.Duration
	Scrubber func(string) string

	gate  gate
	scrub func(string) string
}

// NewCommandApprover validates the helper command line.
func NewCommandApprover(command string, timeout time.Duration, scrubber func(string) string) (*CommandApprover, error) {
	if _, err := splitCommandLine(command, runtime.GOOS == "windows"); err != nil {
		return nil, err
	}
	return &CommandApprover{Command: command, Timeout: timeout, Scrubber: scrubber, gate: newGate(), scrub: composeScrubber(scrubber)}, nil
}

// splitCommandLine splits a helper command line into argv without invoking any shell. Quotes group
// words; on POSIX a backslash escapes the next byte, on Windows backslashes are literal path separators.
// If the entire string is an existing file (e.g. a path with spaces) it is used as the sole executable.
func splitCommandLine(s string, windows bool) ([]string, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, errors.New("approval command is empty")
	}
	if st, err := os.Stat(s); err == nil && !st.IsDir() {
		return []string{s}, nil
	}
	var words []string
	var cur strings.Builder
	inToken, inSingle, inDouble, escaped := false, false, false, false
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case escaped:
			cur.WriteByte(c)
			escaped = false
		case c == '\\' && !windows && !inSingle:
			escaped, inToken = true, true
		case c == '\'' && !inDouble && !windows:
			inSingle, inToken = !inSingle, true
		case c == '"' && !inSingle:
			inDouble, inToken = !inDouble, true
		case !inSingle && !inDouble && (c == ' ' || c == '\t'):
			if inToken {
				words = append(words, cur.String())
				cur.Reset()
				inToken = false
			}
		default:
			cur.WriteByte(c)
			inToken = true
		}
	}
	if inSingle || inDouble || escaped {
		return nil, errors.New("approval command has unterminated quote or escape")
	}
	if inToken {
		words = append(words, cur.String())
	}
	if len(words) == 0 {
		return nil, errors.New("approval command is empty")
	}
	return words, nil
}

func stripNUL(s string) string { return strings.ReplaceAll(s, "\x00", "") }

// approvalEnv returns FUSEBOX_APPROVAL_* variables describing req (values are data, never code).
func approvalEnv(req ApprovalRequest, timeout time.Duration) []string {
	argvJSON, _ := json.Marshal(req.Argv)
	return []string{
		"FUSEBOX_APPROVAL_SESSION_ID=" + stripNUL(req.SessionID),
		"FUSEBOX_APPROVAL_REASON=" + stripNUL(req.Rule),
		"FUSEBOX_APPROVAL_KIND=" + stripNUL(req.Kind),
		"FUSEBOX_APPROVAL_COMMAND=" + stripNUL(req.Command),
		"FUSEBOX_APPROVAL_ARGV_JSON=" + stripNUL(string(argvJSON)),
		"FUSEBOX_APPROVAL_CWD=" + stripNUL(req.Cwd),
		"FUSEBOX_APPROVAL_TIMEOUT_SECONDS=" + strconv.Itoa(int(timeout.Seconds())),
	}
}

func runDecisionCommand(ctx context.Context, name string, args []string, extraEnv []string, stdin []byte, wantStdout string) (bool, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = append(os.Environ(), extraEnv...)
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	var stdout bytes.Buffer
	cmd.Stdout = &stdout
	cmd.WaitDelay = 2 * time.Second
	err := cmd.Run()
	if ctx.Err() != nil {
		return false, ctxErr(ctx)
	}
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			return false, nil // explicit non-zero exit = deny
		}
		return false, fmt.Errorf("approval helper failed to run: %v", err)
	}
	if wantStdout != "" && !strings.Contains(stdout.String(), wantStdout) {
		return false, nil
	}
	return true, nil
}

// Approve implements ApprovalFunc.
func (c *CommandApprover) Approve(ctx context.Context, sessionID, kind, detail string) (bool, error) {
	if c.gate == nil {
		return false, errors.New("approval command approver not initialized")
	}
	if err := c.gate.acquire(ctx); err != nil {
		return false, ctxErr(ctx)
	}
	defer c.gate.release()

	timeout := effectiveTimeout(c.Timeout)
	pctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	argv, err := splitCommandLine(c.Command, runtime.GOOS == "windows")
	if err != nil {
		return false, err
	}
	req := buildApprovalRequest(ctx, c.scrub, sessionID, kind, detail)
	payload, _ := json.Marshal(WebhookPayload{
		SessionID:       req.SessionID,
		Reason:          req.Rule,
		Command:         req.Command,
		Argv:            nonNil(req.Argv),
		Cwd:             req.Cwd,
		TimestampUnixMs: req.Time.UnixMilli(),
	})
	return runDecisionCommand(pctx, argv[0], argv[1:], approvalEnv(req, timeout), payload, "")
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

// DesktopApprover shows a native yes/no dialog (PowerShell MessageBox, osascript, zenity/kdialog), or
// delegates to a custom helper command when Command is set. Untrusted text is only ever passed as
// environment values or distinct argv elements, never spliced into script or shell source.
type DesktopApprover struct {
	Command  string // optional custom helper (see CommandApprover)
	Timeout  time.Duration
	Scrubber func(string) string

	// Overridable for tests.
	GOOS     string
	LookPath func(string) (string, error)

	gate   gate
	scrub  func(string) string
	custom *CommandApprover
}

// NewDesktopApprover constructs a DesktopApprover.
func NewDesktopApprover(command string, timeout time.Duration, scrubber func(string) string) (*DesktopApprover, error) {
	d := &DesktopApprover{Command: command, Timeout: timeout, Scrubber: scrubber, gate: newGate(), scrub: composeScrubber(scrubber)}
	if strings.TrimSpace(command) != "" {
		c, err := NewCommandApprover(command, timeout, scrubber)
		if err != nil {
			return nil, err
		}
		d.custom = c
	}
	return d, nil
}

// desktopPowerShellScript is a constant: request text arrives via environment variables only.
const desktopPowerShellScript = `Add-Type -AssemblyName System.Windows.Forms; ` +
	`$r = [System.Windows.Forms.MessageBox]::Show($env:FUSEBOX_APPROVAL_TEXT, $env:FUSEBOX_APPROVAL_TITLE, ` +
	`[System.Windows.Forms.MessageBoxButtons]::YesNo, [System.Windows.Forms.MessageBoxIcon]::Warning, ` +
	`[System.Windows.Forms.MessageBoxDefaultButton]::Button2); ` +
	`if ($r -eq [System.Windows.Forms.DialogResult]::Yes) { exit 0 } else { exit 1 }`

// desktopAppleScript lines are constants; text and title are read from `argv` at runtime.
var desktopAppleScript = []string{
	"on run argv",
	"set theText to item 1 of argv",
	"set theTitle to item 2 of argv",
	"set theTimeout to (item 3 of argv) as integer",
	`set r to display dialog theText with title theTitle buttons {"Deny", "Approve"} default button "Deny" cancel button "Deny" with icon caution giving up after theTimeout`,
	`if (button returned of r) is "Approve" then return "approved"`,
	`return "denied"`,
	"end run",
}

type desktopDialog struct {
	Name  string
	Args  []string
	Env   []string
	Stdin []byte
	Want  string // required stdout substring ("" = exit code only)
}

func escapeMarkup(s string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;").Replace(s)
}

// desktopDialogText renders the (already scrubbed) request as dialog body text. It always starts with a
// fixed label so it can never be mistaken for a command-line option by a helper.
func desktopDialogText(req ApprovalRequest) string {
	var b strings.Builder
	b.WriteString("FuseBox approval required\n\n")
	fmt.Fprintf(&b, "Session: %s\n", sanitizeDisplay(req.SessionID))
	fmt.Fprintf(&b, "Rule: %s\n", sanitizeDisplay(req.Rule))
	if req.Cwd != "" {
		fmt.Fprintf(&b, "Cwd: %s\n", sanitizeDisplay(req.Cwd))
	}
	label := "Command"
	if req.IsDelete() {
		label = "Target"
	}
	fmt.Fprintf(&b, "%s: %s\n\nApprove?", label, sanitizeDisplay(req.Command))
	return b.String()
}

const desktopTitle = "FuseBox approval"

// buildDesktopDialog selects the platform dialog and returns the exact process invocation.
func buildDesktopDialog(goos string, lookPath func(string) (string, error), req ApprovalRequest, timeout time.Duration) (desktopDialog, error) {
	if lookPath == nil {
		lookPath = exec.LookPath
	}
	text := desktopDialogText(req)
	secs := int(timeout.Seconds())
	if secs < 1 {
		secs = 1
	}
	switch goos {
	case "windows":
		exe := "powershell.exe"
		if p, err := lookPath("powershell.exe"); err == nil {
			exe = p
		} else if p, err := lookPath("pwsh.exe"); err == nil {
			exe = p
		}
		return desktopDialog{
			Name: exe,
			Args: []string{"-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", desktopPowerShellScript},
			Env:  []string{"FUSEBOX_APPROVAL_TEXT=" + stripNUL(text), "FUSEBOX_APPROVAL_TITLE=" + desktopTitle},
		}, nil
	case "darwin":
		osa, err := lookPath("osascript")
		if err != nil {
			return desktopDialog{}, fmt.Errorf("%w: osascript not found", ErrApprovalUnavailable)
		}
		args := make([]string, 0, 2*len(desktopAppleScript)+3)
		for _, line := range desktopAppleScript {
			args = append(args, "-e", line)
		}
		args = append(args, stripNUL(text), desktopTitle, strconv.Itoa(secs))
		return desktopDialog{Name: osa, Args: args, Want: "approved"}, nil
	default:
		if z, err := lookPath("zenity"); err == nil {
			return desktopDialog{
				Name: z,
				Args: []string{
					"--question", "--title=" + desktopTitle, "--icon-name=dialog-warning",
					"--ok-label=Approve", "--cancel-label=Deny", "--default-cancel",
					"--timeout=" + strconv.Itoa(secs), "--width=480",
					"--text=" + escapeMarkup(stripNUL(text)),
				},
			}, nil
		}
		if k, err := lookPath("kdialog"); err == nil {
			return desktopDialog{
				Name: k,
				Args: []string{"--title", desktopTitle, "--warningyesno", escapeMarkup(stripNUL(text))},
			}, nil
		}
		return desktopDialog{}, fmt.Errorf("%w: neither zenity nor kdialog found", ErrApprovalUnavailable)
	}
}

// Approve implements ApprovalFunc.
func (d *DesktopApprover) Approve(ctx context.Context, sessionID, kind, detail string) (bool, error) {
	if d.custom != nil {
		return d.custom.Approve(ctx, sessionID, kind, detail)
	}
	if d.gate == nil {
		return false, errors.New("desktop approver not initialized")
	}
	if err := d.gate.acquire(ctx); err != nil {
		return false, ctxErr(ctx)
	}
	defer d.gate.release()

	timeout := effectiveTimeout(d.Timeout)
	pctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	scrub := d.scrub
	if scrub == nil {
		scrub = composeScrubber(d.Scrubber)
	}
	goos := d.GOOS
	if goos == "" {
		goos = runtime.GOOS
	}
	req := buildApprovalRequest(ctx, scrub, sessionID, kind, detail)
	dlg, err := buildDesktopDialog(goos, d.LookPath, req, timeout)
	if err != nil {
		return false, err
	}
	return runDecisionCommand(pctx, dlg.Name, dlg.Args, dlg.Env, dlg.Stdin, dlg.Want)
}

// ---------------------------------------------------------------------------
// Chain / factory
// ---------------------------------------------------------------------------

// DenyApprover always denies (headless fail-closed default).
func DenyApprover(_ context.Context, _, _, _ string) (bool, error) {
	return false, ErrApprovalUnavailable
}

// ChainApprover consults approvers in order. An explicit decision (approve or deny) from any approver is
// final; an approver that errors (unreachable webhook, missing dialog helper, ...) falls through to the
// next one. If every approver errors the result is a denial.
func ChainApprover(approvers ...ApprovalFunc) ApprovalFunc {
	return func(ctx context.Context, sessionID, kind, detail string) (bool, error) {
		var errs []error
		for _, a := range approvers {
			if a == nil {
				continue
			}
			ok, err := a(ctx, sessionID, kind, detail)
			if err == nil {
				return ok, nil
			}
			errs = append(errs, err)
			if ctx.Err() != nil {
				break
			}
		}
		if len(errs) == 0 {
			return false, ErrApprovalUnavailable
		}
		return false, errors.Join(errs...)
	}
}

// ApprovalOptions configures NewApprover.
type ApprovalOptions struct {
	// Mode: deny | tty | webhook | desktop | command | auto ("" = deny).
	Mode          string
	Timeout       time.Duration
	WebhookURL    string
	WebhookToken  string
	WebhookSecret string
	Command       string
	// Scrubber is applied (after the built-in secret scrubber) to every field shown or transmitted,
	// e.g. host-path sanitization + audit.ScrubSecrets.
	Scrubber func(string) string

	// Terminal overrides OS terminal discovery (tests). When nil, OpenInteractiveTerminal is used.
	Terminal *Terminal
	// Interactive overrides the "is a terminal attached" probe used by auto mode (tests).
	Interactive func() bool
	HTTPClient  *http.Client
}

// Approver is a configured ApprovalFunc plus resource cleanup.
type Approver struct {
	mode   string
	fn     ApprovalFunc
	closer io.Closer
}

// Mode returns the effective resolved mode description (e.g. "deny", "tty", "auto(webhook+tty)").
func (a *Approver) Mode() string { return a.mode }

// Func returns the ApprovalFunc to pass to NewEngine.
func (a *Approver) Func() ApprovalFunc { return a.fn }

// Approve implements ApprovalFunc.
func (a *Approver) Approve(ctx context.Context, sessionID, kind, detail string) (bool, error) {
	return a.fn(ctx, sessionID, kind, detail)
}

// Close releases terminal handles.
func (a *Approver) Close() error {
	if a.closer != nil {
		return a.closer.Close()
	}
	return nil
}

// NewApprover builds the approval channel for the requested mode.
//
// auto: webhook (if URL) -> custom command (if set) -> interactive TTY (only if stdin is a terminal);
// otherwise deny. It never blocks in a non-interactive process and never opens a GUI dialog.
func NewApprover(opts ApprovalOptions) (*Approver, error) {
	mode := strings.ToLower(strings.TrimSpace(opts.Mode))
	if mode == "" {
		mode = approvalModeDeny
	}
	newTTY := func() (*TerminalApprover, error) {
		term := opts.Terminal
		if term == nil {
			var err error
			term, err = OpenInteractiveTerminal()
			if err != nil {
				return nil, err
			}
		}
		t := NewTerminalApprover(term.In, term.Out, opts.Timeout, opts.Scrubber)
		t.closer = term
		return t, nil
	}
	newWebhook := func() (*WebhookApprover, error) {
		if strings.TrimSpace(opts.WebhookURL) == "" {
			return nil, errors.New("approval mode webhook requires a webhook URL")
		}
		w, err := NewWebhookApprover(opts.WebhookURL, opts.WebhookToken, opts.WebhookSecret, opts.Timeout, opts.Scrubber)
		if err != nil {
			return nil, err
		}
		w.Client = opts.HTTPClient
		return w, nil
	}

	switch mode {
	case approvalModeDeny:
		return &Approver{mode: mode, fn: DenyApprover}, nil
	case approvalModeTTY:
		t, err := newTTY()
		if err != nil {
			return nil, err
		}
		return &Approver{mode: mode, fn: t.Approve, closer: t}, nil
	case approvalModeWebhook:
		w, err := newWebhook()
		if err != nil {
			return nil, err
		}
		return &Approver{mode: mode, fn: w.Approve}, nil
	case approvalModeDesktop:
		d, err := NewDesktopApprover(opts.Command, opts.Timeout, opts.Scrubber)
		if err != nil {
			return nil, err
		}
		return &Approver{mode: mode, fn: d.Approve}, nil
	case approvalModeCommand:
		c, err := NewCommandApprover(opts.Command, opts.Timeout, opts.Scrubber)
		if err != nil {
			return nil, err
		}
		return &Approver{mode: mode, fn: c.Approve}, nil
	case approvalModeAuto:
		var chain []ApprovalFunc
		var parts []string
		var closer io.Closer
		if strings.TrimSpace(opts.WebhookURL) != "" {
			w, err := newWebhook()
			if err != nil {
				return nil, err
			}
			chain, parts = append(chain, w.Approve), append(parts, "webhook")
		}
		if strings.TrimSpace(opts.Command) != "" {
			c, err := NewCommandApprover(opts.Command, opts.Timeout, opts.Scrubber)
			if err != nil {
				return nil, err
			}
			chain, parts = append(chain, c.Approve), append(parts, "command")
		}
		interactive := opts.Interactive
		if interactive == nil {
			interactive = func() bool { return opts.Terminal != nil || StdinIsTerminal() }
		}
		if interactive() {
			if t, err := newTTY(); err == nil {
				chain, parts = append(chain, t.Approve), append(parts, "tty")
				closer = t
			}
		}
		if len(chain) == 0 {
			return &Approver{mode: "auto(deny)", fn: DenyApprover}, nil
		}
		return &Approver{mode: "auto(" + strings.Join(parts, "+") + ")", fn: ChainApprover(chain...), closer: closer}, nil
	default:
		return nil, fmt.Errorf("unknown approval mode %q (want deny|tty|webhook|desktop|command|auto)", opts.Mode)
	}
}
