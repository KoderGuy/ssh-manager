package dispatch

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"
)

func TestCLIVsStdioParity(t *testing.T) {
	r := NewRouter()
	r.Register(&CommandDef{
		Path:      "host list",
		Summary:   "List hosts",
		Usage:     "ssh-manager host list [--all] [--filter <pat>]",
		BoolFlags: map[string]bool{"all": true},
		Handler: func(ctx context.Context, req *Request) *Response {
			return OK(map[string]any{
				"all":    req.BoolFlag("all"),
				"filter": req.StringFlag("filter", ""),
				"args":   req.Args,
			}, "ok")
		},
	})

	cliReq, err := r.ParseCLI([]string{"host", "list", "--all", "--filter", "prod-*", "extra"})
	if err != nil {
		t.Fatalf("ParseCLI failed: %v", err)
	}
	cliResp := r.Dispatch(context.Background(), cliReq)
	if !cliResp.OK {
		t.Fatalf("CLI dispatch failed: %+v", cliResp.Error)
	}

	stdioInput := `{"id":"req-42","command":["host","list"],"flags":{"all":true,"filter":"prod-*"},"args":["extra"]}` + "\n"
	var out bytes.Buffer
	if err := r.ServeStdio(context.Background(), strings.NewReader(stdioInput), &out); err != nil {
		t.Fatalf("ServeStdio failed: %v", err)
	}

	var stdioResp Response
	if err := json.Unmarshal(out.Bytes(), &stdioResp); err != nil {
		t.Fatalf("unmarshal stdio response: %v", err)
	}
	if !stdioResp.OK || stdioResp.ID != "req-42" {
		t.Fatalf("unexpected stdio response: %+v", stdioResp)
	}

	cliJSON, _ := json.Marshal(cliResp.Data)
	stdioJSON, _ := json.Marshal(stdioResp.Data)
	if string(cliJSON) != string(stdioJSON) {
		t.Fatalf("CLI and stdio outputs diverged:\ncli:   %s\nstdio: %s", cliJSON, stdioJSON)
	}
}

func TestStdioInvalidJSONAndUnknownCommand(t *testing.T) {
	r := NewRouter()
	in := "{bad json}\n" + `{"id":"2","command":["nonexistent"]}` + "\n"
	var out bytes.Buffer
	if err := r.ServeStdio(context.Background(), strings.NewReader(in), &out); err != nil {
		t.Fatalf("ServeStdio returned err: %v", err)
	}

	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("expected 2 responses, got %d: %q", len(lines), out.String())
	}

	var r1, r2 Response
	_ = json.Unmarshal([]byte(lines[0]), &r1)
	_ = json.Unmarshal([]byte(lines[1]), &r2)

	if r1.OK || r1.Error == nil || r1.Error.Code != "INVALID_JSON" {
		t.Fatalf("expected INVALID_JSON, got %+v", r1)
	}
	if r2.OK || r2.ID != "2" || r2.Error == nil || r2.Error.Code != "UNKNOWN_COMMAND" {
		t.Fatalf("expected UNKNOWN_COMMAND with id=2, got %+v", r2)
	}
}
