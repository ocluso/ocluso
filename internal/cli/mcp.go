package cli

// MCP server (stdio, newline-delimited JSON-RPC 2.0, protocol 2025-06-18 with
// fallback to older versions).
//
// Agents can USE tokens (run_command), INSPECT them (list_tokens,
// check_tokens), make reminders stricter (set_reminder), declare what a repo
// needs (project_init) and REQUEST new or rotated tokens - which the human
// completes in a native dialog, so values never pass through the agent.
//
// Robustness: requests run concurrently (bounded), honour
// notifications/cancelled, report progress when the client sends a
// progressToken, return structuredContent with outputSchema, and annotate
// tools (readOnlyHint, destructiveHint, ...) so clients can decide what
// needs approval.

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ocluso/ocluso/internal/agent"
	"github.com/ocluso/ocluso/internal/audit"
	"github.com/ocluso/ocluso/internal/checks"
	"github.com/ocluso/ocluso/internal/config"
	"github.com/ocluso/ocluso/internal/dialog"
	"github.com/ocluso/ocluso/internal/keyring"
	"github.com/ocluso/ocluso/internal/policy"
	"github.com/ocluso/ocluso/internal/project"
	"github.com/ocluso/ocluso/internal/runner"
	"github.com/ocluso/ocluso/internal/store"
)

const mcpLatest = "2025-06-18"

var mcpSupported = []string{"2025-06-18", "2025-03-26", "2024-11-05"}

// MaxConcurrentTools bounds parallel tool calls.
const MaxConcurrentTools = 8

type rpcReq struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcErr struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type mcpServer struct {
	a        *App
	wmu      sync.Mutex
	enc      *json.Encoder
	imu      sync.Mutex
	inflight map[string]context.CancelFunc
	sem      chan struct{}
	wg       sync.WaitGroup
	dmu      sync.Mutex           // one dialog at a time
	open     openAsks             // approvals that calls did not wait for
	declined map[string]time.Time // request key -> when the user last declined
	started  bool                 // a request that uses a's identity has begun; read loop only
}

func (s *mcpServer) send(v any) {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	s.enc.Encode(v)
}

func (a *App) cmdMCP() error {
	a.Agent = true
	a.parent = nil // the app's settings may choose another OCLUSO_HOME for this server
	if a.AgentName == "" {
		a.AgentName = unknownClient
	}
	s := &mcpServer{a: a, enc: json.NewEncoder(a.Stdout), inflight: map[string]context.CancelFunc{},
		sem: make(chan struct{}, MaxConcurrentTools), declined: map[string]time.Time{}}
	s.enc.SetEscapeHTML(false)
	in := bufio.NewReaderSize(a.Stdin, 1<<20)
	for {
		line, err := in.ReadBytes('\n')
		if trimmed := bytes.TrimSpace(line); len(trimmed) > 0 {
			s.dispatch(trimmed)
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
	}
	s.wg.Wait() // finish in-flight work before exiting
	return nil
}

func (s *mcpServer) dispatch(line []byte) {
	if line[0] == '[' {
		s.send(map[string]any{"jsonrpc": "2.0", "id": nil, "error": rpcErr{-32600, "JSON-RPC batching is not supported"}})
		return
	}
	var req rpcReq
	if err := json.Unmarshal(line, &req); err != nil || req.Method == "" {
		s.send(map[string]any{"jsonrpc": "2.0", "id": nil, "error": rpcErr{-32700, "parse error"}})
		return
	}
	isRequest := len(req.ID) > 0 && string(req.ID) != "null"
	if !isRequest {
		if req.Method == "notifications/cancelled" {
			var p struct {
				RequestID json.RawMessage `json:"requestId"`
			}
			json.Unmarshal(req.Params, &p)
			s.imu.Lock()
			if cancel, ok := s.inflight[string(p.RequestID)]; ok {
				cancel()
			}
			s.imu.Unlock()
		}
		return // other notifications need no action
	}
	if req.Method == "initialize" { // here, not in handle: requests run concurrently
		var p struct {
			ClientInfo struct{ Name, Title, Version string } `json:"clientInfo"`
		}
		json.Unmarshal(req.Params, &p)
		if !s.started {
			s.a.identify(p.ClientInfo.Name, p.ClientInfo.Title, p.ClientInfo.Version)
		}
	}
	s.started = s.started || req.Method == "initialize" || req.Method == "tools/call"
	ctx, cancel := context.WithCancel(context.Background())
	key := string(req.ID)
	s.imu.Lock()
	s.inflight[key] = cancel
	s.imu.Unlock()
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		defer func() {
			s.imu.Lock()
			delete(s.inflight, key)
			s.imu.Unlock()
			cancel()
		}()
		res, rerr := s.handle(ctx, req)
		if ctx.Err() != nil {
			return // cancelled: the spec says not to respond
		}
		resp := map[string]any{"jsonrpc": "2.0", "id": req.ID}
		if rerr != nil {
			resp["error"] = rerr
		} else {
			resp["result"] = res
		}
		s.send(resp)
	}()
}

func (s *mcpServer) handle(ctx context.Context, req rpcReq) (any, *rpcErr) {
	switch req.Method {
	case "initialize":
		var p struct {
			ProtocolVersion string `json:"protocolVersion"`
		}
		json.Unmarshal(req.Params, &p)
		pv := mcpLatest
		for _, v := range mcpSupported {
			if v == p.ProtocolVersion {
				pv = v
			}
		}
		return map[string]any{
			"protocolVersion": pv,
			"capabilities":    map[string]any{"tools": map[string]any{"listChanged": false}},
			"serverInfo":      map[string]any{"name": "ocluso", "title": "ocluso", "version": Version},
			"instructions":    s.a.agentBriefing() + mcpInstructions,
		}, nil
	case "ping":
		return map[string]any{}, nil
	case "tools/list":
		return map[string]any{"tools": mcpTools()}, nil
	case "resources/list":
		return map[string]any{"resources": []any{}}, nil
	case "resources/templates/list":
		return map[string]any{"resourceTemplates": []any{}}, nil
	case "prompts/list":
		return map[string]any{"prompts": []any{}}, nil
	case "tools/call":
		var p struct {
			Name      string          `json:"name"`
			Arguments json.RawMessage `json:"arguments"`
			Meta      struct {
				ProgressToken any `json:"progressToken"`
			} `json:"_meta"`
		}
		if err := json.Unmarshal(req.Params, &p); err != nil || p.Name == "" {
			return nil, &rpcErr{-32602, "invalid params: expected {name, arguments}"}
		}
		if len(p.Arguments) == 0 || string(p.Arguments) == "null" {
			p.Arguments = json.RawMessage("{}")
		}
		known := false
		for _, t := range mcpTools() {
			known = known || t["name"] == p.Name
		}
		if !known {
			return nil, &rpcErr{-32602, "unknown tool: " + p.Name}
		}
		select {
		case s.sem <- struct{}{}:
			defer func() { <-s.sem }()
		case <-ctx.Done():
			return nil, nil
		}
		progress := func(n float64, msg string) {
			if p.Meta.ProgressToken == nil {
				return
			}
			s.send(map[string]any{"jsonrpc": "2.0", "method": "notifications/progress",
				"params": map[string]any{"progressToken": p.Meta.ProgressToken, "progress": n, "message": msg}})
		}
		structured, text, isErr := s.call(ctx, p.Name, p.Arguments, progress)
		res := map[string]any{"content": []any{map[string]any{"type": "text", "text": text}}, "isError": isErr}
		if structured != nil {
			res["structuredContent"] = structured
		}
		return res, nil
	}
	return nil, &rpcErr{-32601, "method not found: " + req.Method}
}

const mcpInstructions = `
If you have no shell of your own, or a command needs a token it doesn't get by itself, use run_command.
A key is missing: call request_token, wait, then run the command again. A key is rejected (401) or expired: request_rotation.
Never ask the user to paste a key into the chat. No tool returns a value.
`

func schemaObj(props map[string]any, required ...string) map[string]any {
	m := map[string]any{"type": "object", "properties": props}
	if len(required) > 0 {
		m["required"] = required
	}
	return m
}

func jstr(desc string) map[string]any { return map[string]any{"type": "string", "description": desc} }
func jstrs(desc string) map[string]any {
	return map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": desc}
}
func annotations(title string, readOnly, destructive, idempotent, openWorld bool) map[string]any {
	return map[string]any{"title": title, "readOnlyHint": readOnly, "destructiveHint": destructive,
		"idempotentHint": idempotent, "openWorldHint": openWorld}
}

var anyObjs = map[string]any{"type": "array", "items": map[string]any{"type": "object"}}

func mcpTools() []map[string]any {
	statusOut := schemaObj(map[string]any{"status": jstr(""), "name": jstr(""), "message": jstr("")}, "status")
	return []map[string]any{
		{
			"name":         "list_tokens",
			"title":        "List tokens",
			"description":  "Which API keys and tokens the user has stored: names, the env vars they become, which commands get them by themselves, expiry and health. Call this first when something needs a key (GitHub, OpenAI, AWS, a database…) and you don't know its name. Returns names, never values. Offline.",
			"inputSchema":  schemaObj(map[string]any{}),
			"outputSchema": schemaObj(map[string]any{"tokens": anyObjs, "worst": jstr("worst health level")}, "tokens"),
			"annotations":  annotations("List tokens", true, false, true, false),
		},
		{
			"name":         "check_tokens",
			"title":        "Check tokens",
			"description":  "Ask each token's own provider whether it still works. Use it after a 401 or \"bad credentials\" to see if the token is the problem; if it is invalid, call request_rotation. Uses the network. Never returns values.",
			"inputSchema":  schemaObj(map[string]any{"names": jstrs("Names from list_tokens, e.g. [\"GITHUB_TOKEN\"]. Leave out to check all")}),
			"outputSchema": schemaObj(map[string]any{"results": anyObjs, "worst": jstr("")}, "results"),
			"annotations":  annotations("Check tokens", false, false, true, true),
		},
		{
			"name":  "run_command",
			"title": "Run a command with tokens",
			"description": "Run a shell command that needs the user's keys. Each token you name is an environment variable of that command, and is hidden in the output. " +
				"Example: command \"gh pr list\", tokens [\"GITHUB_TOKEN\"], cwd \"/Users/me/repo\". " +
				"In the command, pass a key as $GITHUB_TOKEN; never print it. " +
				"Without `tokens`, commands like gh or tofu still get the keys the user linked to them, and an approved .ocluso.toml in cwd applies. " +
				"No input can be typed, so add flags such as --yes where a program would ask.",
			"inputSchema": schemaObj(map[string]any{
				"command":         jstr("Shell command, run with /bin/sh -c"),
				"tokens":          jstrs("Names from list_tokens the command needs, e.g. [\"GITHUB_TOKEN\"]"),
				"env":             map[string]any{"type": "object", "additionalProperties": map[string]any{"type": "string"}, "description": "Only if the program expects another variable: {\"GH_TOKEN\": \"github-work\"} gives it token github-work as $GH_TOKEN"},
				"cwd":             jstr("Absolute folder to run in, usually the project. Default: the user's home folder or where this server was started"),
				"timeout_seconds": map[string]any{"type": "integer", "minimum": 1, "maximum": 3600, "description": "Stop the command after this long; default 300"},
			}, "command"),
			"outputSchema": schemaObj(map[string]any{"exit_code": map[string]any{"type": "integer"}, "output": jstr("masked combined stdout/stderr"),
				"tokens_injected": jstrs("names"), "warnings": jstrs("what to fix, if anything")}, "exit_code", "output"),
			"annotations": annotations("Run a command with tokens", false, true, false, true),
		},
		{
			"name":  "request_token",
			"title": "Ask the user to add a token",
			"description": "A key is missing: ask the user for it here, never in the chat. A dialog opens on their screen; what they paste goes straight " +
				"into their keychain, and you never see it. Waits up to 5 minutes. On \"stored\", run the command again. On \"unavailable\" (no screen), " +
				"give the user the terminal command in the message. On \"cancelled\" or \"declined_recently\", don't ask again; say what you can't do without it. " +
				"On \"exists\", just use it.",
			"inputSchema": schemaObj(map[string]any{
				"name":     jstr("The variable the program reads, e.g. GITHUB_TOKEN or OPENAI_API_KEY"),
				"reason":   jstr("One sentence for the user: what you want to do with it"),
				"command":  jstr("The command that needs it, e.g. gh pr create; shown to the user"),
				"env":      jstrs("Only if the variable is called something else than name"),
				"commands": jstrs("Commands that should get it automatically, e.g. [\"tofu\",\"gh\"]"),
				"provider": jstr("github|gitlab|openai|anthropic|gemini|jwt (default: detected)"),
			}, "name", "reason"),
			"outputSchema": statusOut,
			"annotations":  annotations("Ask the user to add a token", false, false, false, false),
		},
		{
			"name":  "request_rotation",
			"title": "Ask the user to rotate a token",
			"description": "A stored key is expired or rejected (401): ask the user for a new one here, never in the chat. A dialog takes it; you never see it. " +
				"The new key is checked. On \"rotated\", run the command again. Make sure first with check_tokens.",
			"inputSchema":  schemaObj(map[string]any{"name": jstr("Token name"), "reason": jstr("One sentence for the user, e.g. GitHub answered 401"), "command": jstr("The command that failed; shown to the user")}, "name", "reason"),
			"outputSchema": statusOut,
			"annotations":  annotations("Ask the user to rotate a token", false, false, false, true),
		},
		{
			"name":  "set_reminder",
			"title": "Add or tighten a reminder",
			"description": "Have ocluso warn the user before a key runs out, e.g. when they mention an expiry date. " +
				"You can only add a reminder or make it stricter, never weaker.",
			"inputSchema": schemaObj(map[string]any{
				"name":              jstr("Token name"),
				"expires":           jstr("YYYY-MM-DD"),
				"rotate_every_days": map[string]any{"type": "integer", "minimum": 1},
				"warn_days":         map[string]any{"type": "integer", "minimum": 1, "maximum": 365},
			}, "name"),
			"outputSchema": statusOut,
			"annotations":  annotations("Add or tighten a reminder", false, false, true, false),
		},
		{
			"name":  "propose_rule",
			"title": "Propose a rule for what keys may do",
			"description": "When the user asks for a rule in words (\"no GITHUB_TOKEN for agents at weekends\"), draft it here; never edit rules.toml. " +
				"The fields are those of a [[rule]] in ocluso's rules. A rule that holds only for AI agents (who = \"agents\", or one agent's name) and names keys or a folder is added at once, and the user can undo it. " +
				"Anything else (a rule that holds for the user too, over every key, or replacing or removing a rule by its number) waits for the user's Touch ID. At most 3 an hour.",
			"inputSchema": schemaObj(map[string]any{
				"keys":     jstrs("Key names, with * as wildcard"),
				"provider": jstr("Instead of keys: every key of a provider, e.g. github"),
				"class":    map[string]any{"type": "array", "items": map[string]any{"type": "string", "enum": []string{"read", "write", "admin", "unknown"}}},
				"command":  jstr("Command words, * matching a word or (last) the rest: \"gh release *\""),
				"action":   map[string]any{"type": "string", "enum": []string{"clone", "workflow", "read-secret"}},
				"who":      jstr("agents, people, ssh, nobody (started by launchd or cron, with no person behind it), or one agent's name: claude-code, codex, cursor…"),
				"folder":   jstr("A folder (absolute or ~/…) and what is under it"),
				"when":     jstrs("Times: weekends, weekdays, \"Mon-Fri 08:00-19:00\", \"outside …\", \"2026-12-22..2027-01-04\""),
				"tz":       jstr("Optional zone for when, e.g. Europe/London (default: this Mac's)"),
				"rate":     jstr("How often: \"5 repos / 10m\" or \"30 uses / 1h\""),
				"decision": map[string]any{"type": "string", "enum": []string{"notify", "touch-id", "touch-id 15m", "touch-id 1h", "touch-id each", "deny"}},
				"then":     map[string]any{"type": "string", "enum": []string{"pause", "notify"}},
				"enabled":  map[string]any{"type": "boolean", "description": "false, with replaces: keep the rule but turn it off"},
				"replaces": map[string]any{"type": "integer", "minimum": 1, "description": "Replace this [[rule]] (its number in `ocluso rules explain`)"},
				"remove":   map[string]any{"type": "integer", "minimum": 1, "description": "Remove this [[rule]] instead of adding one"},
				"why":      jstr("Your explanation for the user; shown apart, as your words"),
			}),
			"outputSchema": statusOut,
			"annotations":  annotations("Propose a rule for what keys may do", false, false, false, false),
		},
		{
			"name":         "project_init",
			"title":        "Declare a repo's tokens",
			"description":  "Write down which keys a project needs, so its commands get them by themselves: creates or extends .ocluso.toml with token NAMES (never values; safe to commit). Nothing happens until the user runs `ocluso trust` there, so tell them.",
			"inputSchema":  schemaObj(map[string]any{"dir": jstr("Repository directory (absolute)"), "tokens": jstrs("Token names"), "commands": jstrs("Optional: limit automatic injection to these commands")}, "dir", "tokens"),
			"outputSchema": statusOut,
			"annotations":  annotations("Declare a repo's tokens", false, false, true, false),
		},
	}
}

// call runs a tool and returns (structured, text, isError).
func (s *mcpServer) call(ctx context.Context, name string, raw json.RawMessage, progress func(float64, string)) (any, string, bool) {
	// Each call gets its own App copy (fresh store router, private output).
	var buf bytes.Buffer
	sub := *s.a
	sub.kr = nil
	sub.Stdout, sub.Stderr = &buf, &buf
	sub.use = keyUse{via: "mcp", given: &approvals{}}
	a := &sub
	switch name {
	case "list_tokens":
		f, err := a.load()
		if err != nil {
			return requestStatus("error", "", err.Error())
		}
		views := a.views(f)
		worst := 0
		for _, v := range views {
			if v.Health.Level.Severity() > worst {
				worst = v.Health.Level.Severity()
			}
		}
		if views == nil {
			views = []tokenView{}
		}
		out := map[string]any{"tokens": views, "worst": []string{"ok", "warning", "unknown", "critical"}[worst]}
		b, _ := json.MarshalIndent(out, "", "  ")
		return out, string(b), false

	case "check_tokens":
		var args struct {
			Names []string `json:"names"`
		}
		json.Unmarshal(raw, &args)
		progress(0, "checking tokens")
		if _, err := a.runChecks(args.Names, true, false); err != nil {
			return requestStatus("error", "", err.Error())
		}
		var out map[string]any
		if json.Unmarshal(buf.Bytes(), &out) != nil {
			return requestStatus("error", "", "could not read check results")
		}
		return out, buf.String(), false

	case "run_command":
		return s.runCommand(ctx, a, raw, &buf, progress)
	case "request_token":
		return s.requestToken(ctx, a, raw, progress)
	case "request_rotation":
		return s.requestRotation(ctx, a, raw, progress)
	case "set_reminder":
		return s.setReminder(a, raw)
	case "project_init":
		return s.projectInit(a, raw)
	case "propose_rule":
		var args map[string]any
		if err := json.Unmarshal(raw, &args); err != nil {
			return requestStatus("error", "", "invalid arguments")
		}
		in, err := proposeFromMCP(args)
		if err != nil {
			return requestStatus("error", "", err.Error())
		}
		msg, p, err := a.propose(in)
		if err != nil {
			return requestStatus("error", "", err.Error())
		}
		status := map[string]string{"applied": "added", "waiting": "proposed"}[p.State]
		return map[string]any{"status": status, "name": p.ID, "message": msg}, status + ": " + msg, false
	}
	return requestStatus("error", "", "unknown tool "+name)
}

func cmdFail(msg string) (any, string, bool) {
	return map[string]any{"exit_code": -1, "output": msg}, msg, true
}

func (s *mcpServer) runCommand(ctx context.Context, a *App, raw json.RawMessage, buf *bytes.Buffer, progress func(float64, string)) (any, string, bool) {
	var args struct {
		Command string            `json:"command"`
		Tokens  []string          `json:"tokens"`
		Env     map[string]string `json:"env"`
		Cwd     string            `json:"cwd"`
		Timeout int               `json:"timeout_seconds"`
	}
	if err := json.Unmarshal(raw, &args); err != nil || strings.TrimSpace(args.Command) == "" {
		return cmdFail("command is required")
	}
	if args.Cwd != "" {
		if fi, err := os.Stat(args.Cwd); err != nil || !fi.IsDir() {
			return cmdFail("cwd does not exist or is not a directory: " + args.Cwd)
		}
	}
	if wd, _ := os.Getwd(); args.Cwd == "" && wd == "/" { // started by a desktop app
		args.Cwd = config.Home()
	}
	gc := a.guardContext()
	gc.Injected = true
	if d := agent.Evaluate(args.Command, gc); d.Deny {
		a.audit(audit.Entry{Event: "denied", Via: "mcp", Command: args.Command, Cwd: args.Cwd, Result: "guard: " + d.Rule})
		return cmdFail(d.Reason)
	}
	a.askFor, a.askDir = args.Command, args.Cwd
	f, err := a.load()
	if err != nil {
		return cmdFail(err.Error())
	}
	names := append([]string{}, args.Tokens...)
	aliases := map[string]string{}
	for envName, tok := range args.Env {
		if !store.ValidEnvName(envName) {
			return cmdFail("invalid env var name " + envName)
		}
		aliases[envName] = tok
		names = append(names, tok)
	}
	explicit := len(names) > 0
	if !explicit {
		dir := args.Cwd
		if dir == "" {
			dir = "."
		}
		gate, perr := a.lookupProject(dir)
		if perr != nil {
			a.eprintf("ocluso: warning: %v\n", perr)
		}
		if msg := gate.openMsg(); msg != "" {
			a.eprintf("ocluso: warning: %s\n", msg)
		}
		if proj := gate.trusted(); proj != nil {
			names, aliases = proj.TokenNames(), proj.Env
		} else if gate.blocked() {
			// The note lands in the result's warnings; the command still runs
			// and shimmed commands still get the tokens the user bound to them.
			a.denyProject(gate, "mcp", args.Command, args.Cwd)
		}
	}
	sel := applyUses(f, firstNonEmpty(args.Cwd, "."), "", names, aliases, explicit, false)
	defer a.settleFailed()
	by := time.Now().Add(approveMCP)
	var ticks atomic.Int64 // progress must grow, also when the command starts
	a.use = keyUse{program: "sh", via: "mcp", by: by, ctx: ctx, open: &s.open, given: a.use.given,
		tick: func(_ float64, m string) { progress(float64(ticks.Add(1))/100, m) }}
	started := false
	defer func() {
		if !started {
			a.keepOpen()
		}
	}()
	a.lendFiles = true // guardLent removes them if this server is stopped
	a.ruleCmd = ruleWords(args.Command)
	r, err := a.resolveTokens(f, sel.names, sel.aliases, explicit, "")
	if r != nil {
		defer r.keys.close()
		a.warnUnread(r) // in the result: the shims in the snippet decide for their own commands
	}
	if err == nil {
		err = sel.enforce(r)
	}
	if err != nil {
		a.failed(err)
		return cmdFail(err.Error())
	}
	done, err := a.useStandIns(f, r, []string{args.Command}, "", nil)
	if err != nil {
		a.failed(err)
		return cmdFail("not run: " + err.Error())
	}
	defer done()
	// Shimmed commands inside the snippet still get their bound tokens.
	r.env["PATH"] = config.ShimDir() + string(filepath.ListSeparator) + desktopPath(os.Getenv("PATH"))
	r.env["OCLUSO_AGENT"] = a.AgentName
	if pol, _ := policy.Current(); len(pol.Approve) > 0 {
		a.markApproved(f, r)
		r.env[approveByEnv] = strconv.FormatInt(by.Unix(), 10)
	}
	started = true
	r.names = r.used()
	timeout := 300 * time.Second
	if args.Timeout > 0 {
		timeout = time.Duration(min(args.Timeout, 3600)) * time.Second
	}
	id, start := audit.NewID(), time.Now()
	a.useID = id
	a.audit(audit.Entry{ID: id, Event: "access", Via: "mcp", Tokens: r.names, Command: args.Command, Cwd: args.Cwd}, r.secrets...)
	stop := make(chan struct{})
	go func() {
		t := time.NewTicker(5 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-t.C:
				el := time.Since(start).Seconds()
				progress(el, fmt.Sprintf("running for %.0fs", el))
			case <-stop:
				return
			}
		}
	}()
	var hidden atomic.Int64
	penv, stopRec := a.recorder(f, r.names, nil)
	for k, v := range penv {
		r.env[k] = v
	}
	out, code, err := runner.CaptureContext(ctx, []string{"/bin/sh", "-c", args.Command}, r.env, r.secrets, args.Cwd, timeout, 200*1024, &hidden)
	close(stop)
	a.audit(audit.Entry{ID: id, Event: "end", Via: "mcp", Tokens: r.names, Command: args.Command, Cwd: args.Cwd,
		Result: fmt.Sprintf("exit %d", code), DurationMS: time.Since(start).Milliseconds(), Hidden: hidden.Load(), Hosts: stopRec()}, r.secrets...)
	if err != nil {
		return cmdFail(err.Error())
	}
	warnings := []string{}
	for _, l := range strings.Split(strings.TrimSpace(buf.String()), "\n") {
		if l != "" {
			warnings = append(warnings, l)
		}
	}
	text := fmt.Sprintf("exit code: %d\n%s", code, out)
	if len(warnings) > 0 {
		text = strings.Join(warnings, "\n") + "\n" + text
	}
	if r.names == nil {
		r.names = []string{}
	}
	return map[string]any{"exit_code": code, "output": out, "tokens_injected": r.names, "warnings": warnings}, text, code != 0
}

// neededFor is the dialog's line about the command that wants the key.
func neededFor(command string) string {
	if c := dialog.Clean(audit.MaskCommand(command, nil), 160); c != "" {
		return "\nNeeded for: " + c
	}
	return ""
}

// desktopPath adds the usual places for programs at the end of PATH: apps
// started from the Dock get a very short one, without gh or node.
func desktopPath(path string) string {
	have := filepath.SplitList(path)
	for _, d := range []string{"/opt/homebrew/bin", "/usr/local/bin", "/home/linuxbrew/.linuxbrew/bin", filepath.Join(config.Home(), ".local", "bin"), "/usr/bin", "/bin"} {
		if fi, err := os.Stat(d); err == nil && fi.IsDir() && !contains(have, d) {
			have = append(have, d)
		}
	}
	return strings.Join(have, string(filepath.ListSeparator))
}

var declineCooldown = 2 * time.Minute

// askUser shows one dialog at a time and remembers declines to avoid nagging.
func (s *mcpServer) askUser(ctx context.Context, key, title, message, button string, progress func(float64, string)) (string, string) {
	s.dmu.Lock()
	defer s.dmu.Unlock()
	if t, ok := s.declined[key]; ok && time.Since(t) < declineCooldown {
		return "", "declined_recently"
	}
	// Clients give up on a silent tool; the user may be making the key right now.
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		t := time.NewTicker(10 * time.Second)
		defer t.Stop()
		for n := 0.0; ; n++ {
			progress(n, "waiting for the user to answer a dialog")
			select {
			case <-t.C:
			case <-stop:
				return
			}
		}
	}()
	v, err := dialog.AskSecret(ctx, dialog.Request{Title: title, Message: message, Button: button})
	switch {
	case err == nil:
		return v, ""
	case errors.Is(err, dialog.ErrCancelled):
		s.declined[key] = time.Now()
		return "", "cancelled"
	case errors.Is(err, dialog.ErrTimeout):
		return "", "timeout"
	case errors.Is(err, dialog.ErrUnavailable):
		return "", "unavailable"
	}
	return "", "error"
}

func requestStatus(status, name, msg string) (any, string, bool) {
	isErr := status != "stored" && status != "rotated" && status != "ok"
	return map[string]any{"status": status, "name": name, "message": msg}, status + ": " + msg, isErr
}

var dialogOutcome = map[string]string{
	"cancelled":         "the user declined; don't ask again right away",
	"timeout":           "the user didn't answer. If the Ocluso app is open, the question was shown there",
	"declined_recently": "the user declined this a moment ago; ask them in chat instead",
	"error":             "the dialog failed",
}

func (s *mcpServer) requestToken(ctx context.Context, a *App, raw json.RawMessage, progress func(float64, string)) (any, string, bool) {
	var args struct {
		Name     string   `json:"name"`
		Reason   string   `json:"reason"`
		Env      []string `json:"env"`
		Commands []string `json:"commands"`
		Command  string   `json:"command"`
		Provider string   `json:"provider"`
	}
	if err := json.Unmarshal(raw, &args); err != nil {
		return requestStatus("error", "", "invalid arguments")
	}
	if err := validName(args.Name); err != nil {
		return requestStatus("error", args.Name, err.Error())
	}
	f, err := a.load()
	if err != nil {
		return requestStatus("error", args.Name, err.Error())
	}
	if f.Get(args.Name) != nil {
		return requestStatus("exists", args.Name, "it is already stored: use it with run_command (tokens: [\""+args.Name+"\"]). Only if the provider rejects it: request_rotation")
	}
	t := &store.Token{Name: args.Name, Env: []string{store.DefaultEnvName(args.Name)}, CreatedAt: a.Now().UTC()}
	if len(args.Env) > 0 {
		t.Env = nil
		for _, e := range args.Env {
			if !store.ValidEnvName(e) {
				return requestStatus("error", args.Name, "invalid env var name "+e)
			}
			t.Env = append(t.Env, e)
		}
	}
	for _, c := range args.Commands {
		if !store.ValidCommandName(c) {
			return requestStatus("error", args.Name, "invalid command name "+c)
		}
		t.Commands = append(t.Commands, c)
	}
	sort.Strings(t.Commands)
	if args.Provider != "" {
		ok := false
		for _, p := range checks.Providers {
			ok = ok || p == args.Provider
		}
		if !ok {
			return requestStatus("error", args.Name, "unknown provider "+args.Provider)
		}
		t.Provider = args.Provider
	}
	if err := f.Conflict(t); err != nil {
		return requestStatus("error", args.Name, err.Error())
	}
	where := "your keychain"
	if kr, err := a.keyring(); err == nil {
		if b, err := kr.For(t.Name); err == nil {
			where = b.Description()
		}
	}
	where = whereNew(f, where)
	msg := fmt.Sprintf("An AI agent (%s) is asking you to add a token.\n\nToken: %s\nInjected as: $%s",
		a.agentLabel(), t.Name, strings.Join(t.Env, ", $"))
	if len(t.Commands) > 0 {
		msg += "\nAutomatic for: " + strings.Join(t.Commands, ", ")
	}
	msg += neededFor(args.Command) + "\nAgent's reason: " + dialog.Clean(args.Reason, 240)
	if page := keyPage(t.Provider, t.Env...); page != "" {
		msg += "\nMake one at: " + page
	}
	msg += "\n\nPaste the value below. It goes straight into " + where + "; the agent never sees it. Cancel if you didn't expect this."
	a.audit(audit.Entry{Event: "request", Via: "mcp", Tokens: []string{t.Name}, Result: "add requested: " + dialog.Clean(args.Reason, 120)})
	v, status, inApp := "", "", appListening()
	if inApp {
		status = s.askApp(ctx, a, "add:"+t.Name, ask{Kind: "add", Name: t.Name, Env: t.Env, Commands: t.Commands, Provider: t.Provider, Reason: args.Reason, For: audit.MaskCommand(args.Command, nil)}, progress)
	} else {
		v, status = s.askUser(ctx, "add:"+t.Name, "ocluso: add "+t.Name, msg, "Store", progress)
	}
	if status != "" {
		a.audit(audit.Entry{Event: "request", Via: "mcp", Tokens: []string{t.Name}, Result: "add " + status})
		m := dialogOutcome[status]
		if status == "unavailable" {
			m = "no dialog can be shown here. Ask the user to run this in a terminal on this computer: " + addCommand(t) + "   Then run your command again."
		}
		return requestStatus(status, t.Name, m)
	}
	desc := where
	if inApp { // the app stored it
		a.kr = nil
		f, err := a.load()
		if err == nil && f.Get(t.Name) == nil {
			err = errors.New("the app said the key was stored, but it isn't there")
		}
		if err != nil {
			return requestStatus("error", t.Name, err.Error())
		}
		t = f.Get(t.Name)
	} else {
		if err := validateValue(v); err != nil {
			return requestStatus("error", t.Name, "the entered value was rejected: "+err.Error())
		}
		if desc, _, err = a.storeKey(t, v, args.Provider == "", "dialog"); err != nil {
			return requestStatus("error", t.Name, err.Error())
		}
	}
	result := map[string]any{"status": "stored", "name": t.Name, "env": t.Env, "commands": t.Commands, "provider": t.Provider, "store": desc,
		"message": "Stored. Use it with run_command (tokens: [\"" + t.Name + "\"]) or by running the bound commands."}
	s.recheck(a, t.Name, t.Provider != "", progress, result)
	b, _ := json.MarshalIndent(result, "", "  ")
	return result, string(b), false
}

// recheck validates a freshly stored value and adds the outcome to result.
func (s *mcpServer) recheck(a *App, name string, should bool, progress func(float64, string), result map[string]any) {
	if !should {
		return
	}
	progress(1, "checking the new value")
	if _, err := a.runChecks([]string{name}, true, true); err != nil {
		return
	}
	if nf, err := a.load(); err == nil {
		if nt := nf.Get(name); nt != nil && nt.LastCheck != nil {
			result["check"] = map[string]any{"status": nt.LastCheck.Status, "message": nt.LastCheck.Message}
		}
	}
}

func (s *mcpServer) requestRotation(ctx context.Context, a *App, raw json.RawMessage, progress func(float64, string)) (any, string, bool) {
	var args struct {
		Name    string `json:"name"`
		Reason  string `json:"reason"`
		Command string `json:"command"`
	}
	if err := json.Unmarshal(raw, &args); err != nil {
		return requestStatus("error", "", "invalid arguments")
	}
	f, err := a.load()
	if err != nil {
		return requestStatus("error", args.Name, err.Error())
	}
	t := f.Get(args.Name)
	if t == nil {
		return requestStatus("not_found", args.Name, "no such token; use request_token")
	}
	if t.AWSProfile != "" {
		return requestStatus("error", t.Name, "this is an AWS profile with nothing to rotate; ask the user to run: ocluso login "+t.Name)
	}
	if t.Kube != nil {
		return requestStatus("error", t.Name, "this is a Kubernetes login; ask the user to get a new one into kubeconfig and run: ocluso kube move")
	}
	if t.KeyFile != nil {
		return requestStatus("error", t.Name, "this is a key file; ask the user to get a new one and run: ocluso keep FILE --replace "+t.Name)
	}
	if t.From != "" {
		return requestStatus("error", t.Name, "this value is kept in "+storeLabel(t.Store)+", which ocluso only reads; ask the user to change it there")
	}
	where := firstNonEmpty(t.APIURL, keyPage(t.Provider, t.Env...))
	if where == "" {
		where = "the provider"
	}
	msg := fmt.Sprintf("An AI agent (%s) reports that a token needs rotating.\n\nToken: %s ($%s)\nLast rotated: %s%s\nAgent's reason: %s\n\n"+
		"Create a new token at %s, paste it below, then revoke the old one. The value goes straight into storage; the agent never sees it.",
		a.agentLabel(), t.Name, strings.Join(t.Env, ", $"), t.LastRotated().Local().Format("2006-01-02"), neededFor(args.Command),
		dialog.Clean(args.Reason, 240), where)
	a.audit(audit.Entry{Event: "request", Via: "mcp", Tokens: []string{t.Name}, Result: "rotation requested: " + dialog.Clean(args.Reason, 120)})
	if err := a.lockGone(t); err != nil {
		return requestStatus("error", t.Name, err.Error())
	}
	if isTouch(t) { // before there is a value to lose
		if err := a.prepareTouch(t.Name); err != nil {
			return requestStatus("error", t.Name, err.Error())
		}
	}
	v, status, inApp := "", "", appListening()
	if inApp {
		status = s.askApp(ctx, a, "rotate:"+t.Name, ask{Kind: "rotate", Name: t.Name, Env: t.Env, Reason: args.Reason, For: audit.MaskCommand(args.Command, nil)}, progress)
	} else {
		v, status = s.askUser(ctx, "rotate:"+t.Name, "ocluso: rotate "+t.Name, msg, "Rotate", progress)
	}
	if status != "" {
		a.audit(audit.Entry{Event: "request", Via: "mcp", Tokens: []string{t.Name}, Result: "rotation " + status})
		m := dialogOutcome[status]
		if status == "unavailable" {
			m = "no dialog can be shown here. Ask the user to run this in a terminal on this computer: ocluso rotate " + t.Name + " --check   Then run your command again."
		}
		return requestStatus(status, t.Name, m)
	}
	if inApp { // the app stored it
		a.kr = nil
	} else {
		if err := validateValue(v); err != nil {
			return requestStatus("error", t.Name, "the entered value was rejected: "+err.Error())
		}
		err = a.refuseRetired(v)
		if err == nil {
			_, err = a.rotateValue(t.Name, v, nil, "dialog")
		}
		if err != nil {
			return requestStatus("error", t.Name, err.Error())
		}
	}
	result := map[string]any{"status": "rotated", "name": t.Name, "message": "Rotated; re-run the command that failed."}
	s.recheck(a, t.Name, t.Provider != "" || t.Check != nil, progress, result)
	if len(t.Copies) > 0 {
		result["copies"] = "Copies of this key in other places still have the old value. Ask the user to run in a terminal: ocluso send " + t.Name
	}
	b, _ := json.MarshalIndent(result, "", "  ")
	return result, string(b), false
}

// setReminder lets agents add reminders or make them stricter - never weaker,
// so an agent can't silence a warning.
func (s *mcpServer) setReminder(a *App, raw json.RawMessage) (any, string, bool) {
	var args struct {
		Name     string `json:"name"`
		Expires  string `json:"expires"`
		Rotate   int    `json:"rotate_every_days"`
		WarnDays int    `json:"warn_days"`
	}
	if err := json.Unmarshal(raw, &args); err != nil {
		return requestStatus("error", "", "invalid arguments")
	}
	if args.Expires == "" && args.Rotate == 0 && args.WarnDays == 0 {
		return requestStatus("error", args.Name, "give expires, rotate_every_days and/or warn_days")
	}
	var changes []string
	err := a.update(func(f *store.File) error {
		t := f.Get(args.Name)
		if t == nil {
			return fmt.Errorf("unknown token %s", args.Name)
		}
		if args.Expires != "" {
			d, err := time.ParseInLocation("2006-01-02", args.Expires, time.Local)
			if err != nil {
				return errors.New("expires must be YYYY-MM-DD")
			}
			if t.ExpiresAt != nil && t.ExpirySource != "manual" {
				return fmt.Errorf("the expiry (%s) comes from %s and can't be overridden", fmtDate(t.ExpiresAt), t.ExpirySource)
			}
			if t.ExpiresAt != nil && d.After(*t.ExpiresAt) {
				return fmt.Errorf("agents may only move an expiry earlier (currently %s)", fmtDate(t.ExpiresAt))
			}
			t.ExpiresAt, t.ExpirySource = &d, "manual"
			changes = append(changes, "expires "+args.Expires)
		}
		if args.Rotate > 0 {
			if t.RotateEveryDays > 0 && args.Rotate > t.RotateEveryDays {
				return fmt.Errorf("agents may only shorten the rotation period (currently %d days)", t.RotateEveryDays)
			}
			t.RotateEveryDays = args.Rotate
			changes = append(changes, fmt.Sprintf("rotate every %d days", args.Rotate))
		}
		if args.WarnDays > 0 {
			if args.WarnDays > 365 || args.WarnDays < f.EffectiveWarnDays(t) {
				return fmt.Errorf("agents may only widen the warning window (currently %d days)", f.EffectiveWarnDays(t))
			}
			t.WarnDays = args.WarnDays
			changes = append(changes, fmt.Sprintf("warn %d days ahead", args.WarnDays))
		}
		return nil
	})
	if err != nil {
		return requestStatus("rejected", args.Name, err.Error())
	}
	a.audit(audit.Entry{Event: "edit", Via: "mcp", Tokens: []string{args.Name}, Result: "reminder: " + strings.Join(changes, ", ")})
	return requestStatus("ok", args.Name, "set "+strings.Join(changes, ", "))
}

var tokensLine = regexp.MustCompile(`(?m)^tokens[ \t]*=[ \t]*\[[^\]\n]*\][ \t]*(?:#.*)?$`)

func (s *mcpServer) projectInit(a *App, raw json.RawMessage) (any, string, bool) {
	var args struct {
		Dir      string   `json:"dir"`
		Tokens   []string `json:"tokens"`
		Commands []string `json:"commands"`
	}
	if err := json.Unmarshal(raw, &args); err != nil || args.Dir == "" || len(args.Tokens) == 0 {
		return requestStatus("error", "", "dir and tokens are required")
	}
	if fi, err := os.Stat(args.Dir); err != nil || !fi.IsDir() {
		return requestStatus("error", "", "dir does not exist: "+args.Dir)
	}
	for _, n := range append(append([]string{}, args.Tokens...), args.Commands...) {
		if keyring.ValidateName(n) != nil {
			return requestStatus("error", n, "invalid name "+n+" (names only, never values)")
		}
	}
	if f, err := a.load(); err == nil {
		if err := notAKey(f, args.Tokens); err != nil {
			return requestStatus("error", "", err.Error())
		}
	}
	path := filepath.Join(args.Dir, project.FileName)
	if _, err := os.Lstat(path); err == nil {
		p, err := project.Load(path) // refuses a symlink and anything that is not a plain name
		if err != nil {
			return requestStatus("error", "", err.Error())
		}
		merged := append([]string{}, p.Tokens...)
		for _, t := range args.Tokens {
			if !contains(merged, t) {
				merged = append(merged, t)
			}
		}
		b, _ := os.ReadFile(path)
		content := string(b)
		line := "tokens = " + renderList(merged)
		if tokensLine.MatchString(content) {
			content = tokensLine.ReplaceAllLiteralString(content, line)
		} else {
			content = line + "\n" + content
		}
		if err := writeFileNoFollow(path, []byte(content)); err != nil {
			return requestStatus("error", "", err.Error())
		}
		if after, err := project.Load(path); err != nil || len(after.Tokens) != len(merged) {
			return requestStatus("error", "", "could not update the tokens line in "+path+"; edit it by hand")
		}
		a.audit(audit.Entry{Event: "edit", Via: "mcp", Tokens: merged, Cwd: args.Dir, Result: "updated " + project.FileName})
		// Only the names this call asked for are echoed, not what the file held.
		return requestStatus("ok", "", fmt.Sprintf("updated %s: it now declares %d tokens, including %s. %s", path, len(merged), strings.Join(args.Tokens, ", "), needsTrust))
	}
	if err := writeFileNoFollow(path, []byte(project.Render(args.Tokens, args.Commands))); err != nil {
		return requestStatus("error", "", err.Error())
	}
	a.audit(audit.Entry{Event: "edit", Via: "mcp", Tokens: args.Tokens, Cwd: args.Dir, Result: "created " + project.FileName})
	return requestStatus("ok", "", "created "+path+". "+needsTrust)
}

const needsTrust = "Ask the user to run `ocluso trust` in that directory: until they do, nothing in the file is injected."

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

func renderList(l []string) string {
	q := make([]string, len(l))
	for i, s := range l {
		b, _ := json.Marshal(s)
		q[i] = string(b)
	}
	return "[" + strings.Join(q, ", ") + "]"
}
