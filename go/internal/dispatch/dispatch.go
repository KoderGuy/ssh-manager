package dispatch

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
)

// Request is the canonical structured invocation routed identically from both
// CLI arguments and NDJSON stdio streams (for the Electron GUI).
type Request struct {
	ID      string         `json:"id,omitempty"`
	Command []string       `json:"command"`
	Flags   map[string]any `json:"flags,omitempty"`
	Args    []string       `json:"args,omitempty"`
}

// ErrorDetail provides machine-readable error metadata for CLI and GUI callers.
type ErrorDetail struct {
	Code    string `json:"code"`
	Message string `json:"message"`
	Details any    `json:"details,omitempty"`
}

// Response is the canonical structured result returned by every command handler.
type Response struct {
	ID       string       `json:"id,omitempty"`
	OK       bool         `json:"ok"`
	Data     any          `json:"data,omitempty"`
	Text     string       `json:"text,omitempty"`
	Error    *ErrorDetail `json:"error,omitempty"`
	ExitCode int          `json:"exit_code,omitempty"`
}

// OK constructs a successful Response.
func OK(data any, text string) *Response {
	return &Response{
		OK:   true,
		Data: data,
		Text: text,
	}
}

// Fail constructs an error Response with a non-zero exit code.
func Fail(code, message string, details any) *Response {
	return &Response{
		OK: false,
		Error: &ErrorDetail{
			Code:    code,
			Message: message,
			Details: details,
		},
		ExitCode: 1,
	}
}

// Handler executes a single registered command.
type Handler func(ctx context.Context, req *Request) *Response

// CommandDef describes a command registered on a Router.
type CommandDef struct {
	Path        string // e.g. "list", "doctor", "key replace"
	Summary     string
	Usage       string
	Hidden      bool
	BoolFlags   map[string]bool // flags that take no argument when passed as --flag
	Handler     Handler
}

// Router dispatches both CLI invocations and NDJSON stdio requests to the same handlers.
type Router struct {
	commands map[string]*CommandDef
}

// NewRouter creates an empty command Router.
func NewRouter() *Router {
	return &Router{
		commands: make(map[string]*CommandDef),
	}
}

// Register registers a command definition.
func (r *Router) Register(def *CommandDef) {
	key := normalizePath(strings.Fields(def.Path))
	if def.BoolFlags == nil {
		def.BoolFlags = map[string]bool{}
	}
	// Global boolean flags accepted everywhere.
	def.BoolFlags["json"] = true
	def.BoolFlags["help"] = true
	def.BoolFlags["h"] = true
	r.commands[key] = def
}

// Commands returns all registered non-hidden commands sorted by path.
func (r *Router) Commands() []*CommandDef {
	out := make([]*CommandDef, 0, len(r.commands))
	for _, def := range r.commands {
		if !def.Hidden {
			out = append(out, def)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Path < out[j].Path
	})
	return out
}

// Lookup finds the longest matching command path prefix in tokens and returns
// the CommandDef and the remaining unconsumed tokens.
func (r *Router) Lookup(tokens []string) (*CommandDef, []string) {
	// Collect leading non-flag tokens to match multi-word commands (e.g. "key replace").
	maxWords := 0
	for maxWords < len(tokens) && !strings.HasPrefix(tokens[maxWords], "-") {
		maxWords++
	}
	for n := maxWords; n >= 1; n-- {
		key := normalizePath(tokens[:n])
		if def, ok := r.commands[key]; ok {
			return def, tokens[n:]
		}
	}
	return nil, tokens
}

// ParseCLI converts os.Args[1:] into a canonical Request using registered command metadata.
func (r *Router) ParseCLI(argv []string) (*Request, error) {
	if len(argv) == 0 {
		return &Request{Command: []string{"help"}, Flags: map[string]any{}}, nil
	}
	if argv[0] == "-h" || argv[0] == "--help" {
		return &Request{Command: []string{"help"}, Flags: map[string]any{}}, nil
	}

	def, rest := r.Lookup(argv)
	var cmdPath []string
	var boolFlags map[string]bool
	if def != nil {
		cmdPath = strings.Fields(def.Path)
		boolFlags = def.BoolFlags
	} else {
		cmdPath = []string{argv[0]}
		rest = argv[1:]
		boolFlags = map[string]bool{"json": true, "help": true, "h": true}
	}

	flags := make(map[string]any)
	var posArgs []string
	afterDoubleDash := false

	for i := 0; i < len(rest); i++ {
		tok := rest[i]
		if afterDoubleDash {
			posArgs = append(posArgs, tok)
			continue
		}
		if tok == "--" {
			afterDoubleDash = true
			continue
		}
		if strings.HasPrefix(tok, "--") && len(tok) > 2 {
			body := tok[2:]
			if eq := strings.IndexByte(body, '='); eq >= 0 {
				name := body[:eq]
				val := body[eq+1:]
				if boolFlags[name] {
					b, err := strconv.ParseBool(val)
					if err != nil {
						return nil, fmt.Errorf("invalid boolean value %q for --%s", val, name)
					}
					flags[name] = b
				} else {
					flags[name] = val
				}
				continue
			}
			name := body
			if boolFlags[name] {
				flags[name] = true
				continue
			}
			if i+1 >= len(rest) {
				return nil, fmt.Errorf("flag --%s requires a value", name)
			}
			flags[name] = rest[i+1]
			i++
			continue
		}
		if strings.HasPrefix(tok, "-") && len(tok) > 1 {
			name := tok[1:]
			if boolFlags[name] {
				flags[name] = true
				continue
			}
			if i+1 >= len(rest) {
				return nil, fmt.Errorf("flag -%s requires a value", name)
			}
			flags[name] = rest[i+1]
			i++
			continue
		}
		posArgs = append(posArgs, tok)
	}

	return &Request{
		Command: cmdPath,
		Flags:   flags,
		Args:    posArgs,
	}, nil
}

// Dispatch executes a canonical Request and stamps the request ID on the response.
func (r *Router) Dispatch(ctx context.Context, req *Request) *Response {
	if req == nil || len(req.Command) == 0 {
		return Fail("INVALID_REQUEST", "missing command", nil)
	}
	key := normalizePath(req.Command)
	def, ok := r.commands[key]
	if !ok {
		resp := Fail("UNKNOWN_COMMAND", fmt.Sprintf("unknown command %q", strings.Join(req.Command, " ")), nil)
		resp.ID = req.ID
		return resp
	}
	if req.Flags == nil {
		req.Flags = map[string]any{}
	}
	if req.BoolFlag("help") || req.BoolFlag("h") {
		resp := OK(map[string]any{
			"command": def.Path,
			"summary": def.Summary,
			"usage":   def.Usage,
		}, fmt.Sprintf("%s — %s\n\nUsage:\n  %s\n", def.Path, def.Summary, def.Usage))
		resp.ID = req.ID
		return resp
	}
	resp := def.Handler(ctx, req)
	if resp == nil {
		resp = Fail("INTERNAL_ERROR", "command returned nil response", nil)
	}
	resp.ID = req.ID
	if !resp.OK && resp.ExitCode == 0 {
		resp.ExitCode = 1
	}
	return resp
}

// ServeStdio reads newline-delimited JSON Requests from in and writes JSON Responses to out.
func (r *Router) ServeStdio(ctx context.Context, in io.Reader, out io.Writer) error {
	scanner := bufio.NewScanner(in)
	// Allow up to 16 MiB per NDJSON request (e.g., large config payloads).
	scanner.Buffer(make([]byte, 0, 64*1024), 16*1024*1024)
	enc := json.NewEncoder(out)

	for scanner.Scan() {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var req Request
		if err := json.Unmarshal([]byte(line), &req); err != nil {
			resp := Fail("INVALID_JSON", fmt.Sprintf("invalid JSON request: %v", err), nil)
			if werr := enc.Encode(resp); werr != nil {
				return werr
			}
			continue
		}
		resp := r.Dispatch(ctx, &req)
		if err := enc.Encode(resp); err != nil {
			return err
		}
	}
	if err := scanner.Err(); err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	return nil
}

// StringFlag retrieves a string flag value or defaultVal.
func (req *Request) StringFlag(name, defaultVal string) string {
	if req == nil || req.Flags == nil {
		return defaultVal
	}
	v, ok := req.Flags[name]
	if !ok || v == nil {
		return defaultVal
	}
	switch s := v.(type) {
	case string:
		return s
	default:
		return fmt.Sprintf("%v", s)
	}
}

// BoolFlag retrieves a boolean flag value (defaults to false).
func (req *Request) BoolFlag(name string) bool {
	if req == nil || req.Flags == nil {
		return false
	}
	v, ok := req.Flags[name]
	if !ok || v == nil {
		return false
	}
	switch b := v.(type) {
	case bool:
		return b
	case string:
		parsed, err := strconv.ParseBool(b)
		return err == nil && parsed
	default:
		return false
	}
}

// IntFlag retrieves an integer flag value or defaultVal.
func (req *Request) IntFlag(name string, defaultVal int) int {
	if req == nil || req.Flags == nil {
		return defaultVal
	}
	v, ok := req.Flags[name]
	if !ok || v == nil {
		return defaultVal
	}
	switch n := v.(type) {
	case int:
		return n
	case int64:
		return int(n)
	case float64:
		return int(n)
	case string:
		parsed, err := strconv.Atoi(n)
		if err == nil {
			return parsed
		}
	}
	return defaultVal
}

func normalizePath(parts []string) string {
	cleaned := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(strings.ToLower(p))
		if p != "" {
			cleaned = append(cleaned, p)
		}
	}
	return strings.Join(cleaned, " ")
}
