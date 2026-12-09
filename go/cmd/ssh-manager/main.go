package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/ssh-manager/ssh-manager/internal/cli"
	"github.com/ssh-manager/ssh-manager/internal/codec"
	"github.com/ssh-manager/ssh-manager/internal/ipckey"
	"github.com/ssh-manager/ssh-manager/internal/paths"
	"github.com/ssh-manager/ssh-manager/internal/store"
	"github.com/ssh-manager/ssh-manager/internal/ui"
	"github.com/ssh-manager/ssh-manager/internal/version"
	"github.com/ssh-manager/ssh-manager/internal/writer"
)

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(argv []string) int {
	// Hidden internal entrypoint for the detached 5-second ephemeral writer owner.
	if len(argv) > 0 && argv[0] == "__writer" {
		return runEphemeralWriter(argv[1:])
	}
	if len(argv) > 0 && (argv[0] == "--version" || argv[0] == "-v") {
		fmt.Fprintf(os.Stdout, "ssh-manager %s\n", version.Full())
		return 0
	}

	layout, err := paths.Resolve()
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}

	app := cli.NewApp(layout, os.Stdin, os.Stdout, os.Stderr)

	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	// Structured NDJSON stdio mode (for Electron GUI and automation).
	if len(argv) > 0 && argv[0] == "stdio" {
		if err := app.Router.ServeStdio(ctx, os.Stdin, os.Stdout); err != nil {
			fmt.Fprintf(os.Stderr, "stdio error: %v\n", err)
			return 1
		}
		return 0
	}

	req, err := app.Router.ParseCLI(argv)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 2
	}

	resp := app.Router.Dispatch(ctx, req)

	if req.BoolFlag("json") {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(resp)
		return resp.ExitCode
	}

	cfgColorMode := "auto"
	if st, serr := store.Open(layout.LMDBDir, store.Options{ReadOnly: true, Codec: codec.PassthroughCodec{}}); serr == nil {
		if cfg, cerr := st.LoadAppConfig(); cerr == nil && cfg != nil {
			cfgColorMode = cfg.UI.ColorMode
		}
		_ = st.Close()
	}
	colorFlag := req.StringFlag("color", "")
	colorEnabled := ui.ResolveColorEnabled(colorFlag, cfgColorMode, os.Stdout, false)

	if !resp.OK {
		if resp.Error != nil {
			errLine := fmt.Sprintf("error [%s]: %s\n", resp.Error.Code, resp.Error.Message)
			if ui.ResolveColorEnabled(colorFlag, cfgColorMode, os.Stderr, false) {
				errLine = ui.StyleOutput("[error] "+errLine, true)
			}
			fmt.Fprint(os.Stderr, errLine)
		} else {
			fmt.Fprintln(os.Stderr, "error: command failed")
		}
		if resp.ExitCode == 0 {
			return 1
		}
		return resp.ExitCode
	}

	if resp.Text != "" {
		fmt.Fprint(os.Stdout, ui.StyleOutput(resp.Text, colorEnabled))
	}
	return 0
}

func runEphemeralWriter(argv []string) int {
	fs := flag.NewFlagSet("__writer", flag.ContinueOnError)
	lockFD := fs.Int("lock-fd", -1, "inherited flock file descriptor")
	readyFD := fs.Int("ready-fd", -1, "inherited ready pipe file descriptor")
	idleStr := fs.String("idle-timeout", writer.DefaultIdleTimeout.String(), "idle auto-exit duration")
	if err := fs.Parse(argv); err != nil {
		fmt.Fprintf(os.Stderr, "__writer flags: %v\n", err)
		return 2
	}

	idleTimeout, err := time.ParseDuration(*idleStr)
	if err != nil || idleTimeout <= 0 {
		idleTimeout = writer.DefaultIdleTimeout
	}

	layout, err := paths.Resolve()
	if err != nil {
		fmt.Fprintf(os.Stderr, "__writer layout: %v\n", err)
		return 1
	}

	ks, err := ipckey.DefaultStore(layout)
	if err != nil {
		fmt.Fprintf(os.Stderr, "__writer keystore: %v\n", err)
		return 1
	}

	var lockFile, readyFile *os.File
	if *lockFD >= 0 {
		lockFile = os.NewFile(uintptr(*lockFD), "writer.lock")
	}
	if *readyFD >= 0 {
		readyFile = os.NewFile(uintptr(*readyFD), "writer.ready")
	}

	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	if err := writer.RunOwner(ctx, writer.OwnerOptions{
		Layout:      layout,
		KeyStore:    ks,
		Codec:       codec.PassthroughCodec{},
		IdleTimeout: idleTimeout,
		LockFile:    lockFile,
		ReadyWriter: readyFile,
	}); err != nil {
		fmt.Fprintf(os.Stderr, "__writer error: %v\n", err)
		return 1
	}
	return 0
}
