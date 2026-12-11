package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"kestrel/internal/clierr"
	"kestrel/internal/oob"
)

// defaultOOBSessionFile is where `kestrel oob register` saves a session, so a
// later `kestrel verify -verify-oob-state` can reuse it with no arguments.
const defaultOOBSessionFile = "oob-session.json"

// oobCommandOptions carries the parsed `kestrel oob` invocation.
type oobCommandOptions struct {
	Action string
	Server string
	Token  string
	State  string
	Wait   int
	JSON   bool
}

// runOOBCommand dispatches the `oob` (out-of-band interaction) sub-actions.
// `register` creates a correlation identity on an Interactsh server and saves
// it, printing the payload hostname to embed; `poll` retrieves and decrypts the
// callbacks observed for a saved session; `deregister` releases it. It needs no
// config, datastore or server, so it is usable in CI and before a run.
func runOOBCommand(out io.Writer, opts oobCommandOptions) error {
	action := strings.ToLower(strings.TrimSpace(opts.Action))
	if action == "" {
		action = "register"
	}
	state := strings.TrimSpace(opts.State)
	if state == "" {
		state = defaultOOBSessionFile
	}

	switch action {
	case "register", "new":
		return runOOBRegister(out, opts, state)
	case "poll", "records":
		return runOOBPoll(out, opts, state)
	case "deregister", "rm", "delete":
		return runOOBDeregister(out, opts, state)
	default:
		return clierr.New(clierr.CodeUsage, fmt.Sprintf("unknown oob action %q (want: register, poll, deregister)", opts.Action))
	}
}

func runOOBRegister(out io.Writer, opts oobCommandOptions, state string) error {
	client := &oob.Client{Server: opts.Server, Token: opts.Token}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	sess, err := client.Register(ctx)
	if err != nil {
		return clierr.New(clierr.CodeRuntime, err.Error())
	}
	if err := oob.Save(state, sess); err != nil {
		return clierr.New(clierr.CodeExportFailed, fmt.Sprintf("save OOB session: %v", err))
	}

	if opts.JSON {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		return enc.Encode(map[string]string{
			"payload_domain": sess.PayloadDomain,
			"correlation_id": sess.CorrelationID,
			"server":         sess.Server,
			"session_file":   state,
			"oob_payload":    "http://" + sess.PayloadDomain + "/",
			"oob_token":      sess.CorrelationID,
		})
	}

	fmt.Fprintf(out, "Registered out-of-band listener: %s\n", sess.PayloadDomain)
	fmt.Fprintf(out, "  server:         %s\n", sess.Server)
	fmt.Fprintf(out, "  correlation id: %s\n", sess.CorrelationID)
	fmt.Fprintf(out, "  session saved:  %s (0600 — it holds the decryption key)\n", state)
	fmt.Fprintf(out, "\nEmbed the payload in a blind sink, then verify against it:\n")
	fmt.Fprintf(out, "  \"oob_payload\": \"http://%s/\",\n", sess.PayloadDomain)
	fmt.Fprintf(out, "  \"oob_token\": \"%s\"\n", sess.CorrelationID)
	fmt.Fprintf(out, "  kestrel verify <vuln-id> -verify-recipe recipe.json -verify-oob-state %s\n", state)
	return nil
}

func runOOBPoll(out io.Writer, opts oobCommandOptions, state string) error {
	sess, err := oob.Load(state)
	if err != nil {
		return clierr.New(clierr.CodeUsage, fmt.Sprintf("load OOB session %s: %v (run `kestrel oob register` first)", state, err))
	}
	if opts.Wait > 0 {
		time.Sleep(time.Duration(opts.Wait) * time.Second)
	}

	client := &oob.Client{Server: sess.Server, Token: opts.Token}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	interactions, err := client.Poll(ctx, sess)
	if err != nil {
		return clierr.New(clierr.CodeRuntime, err.Error())
	}

	if opts.JSON {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		return enc.Encode(map[string]any{
			"payload_domain": sess.PayloadDomain,
			"correlation_id": sess.CorrelationID,
			"count":          len(interactions),
			"interactions":   interactions,
		})
	}

	if len(interactions) == 0 {
		fmt.Fprintf(out, "No out-of-band interactions recorded for %s.\n", sess.PayloadDomain)
		return nil
	}
	fmt.Fprintf(out, "%d out-of-band interaction(s) for %s:\n", len(interactions), sess.PayloadDomain)
	for _, in := range interactions {
		line := fmt.Sprintf("  [%s] %s", in.Protocol, in.FullID)
		if in.RemoteAddress != "" {
			line += " from " + in.RemoteAddress
		}
		if in.RawRequest != "" {
			line += " — " + firstLine(in.RawRequest)
		}
		fmt.Fprintln(out, line)
	}
	return nil
}

func runOOBDeregister(out io.Writer, opts oobCommandOptions, state string) error {
	sess, err := oob.Load(state)
	if err != nil {
		return clierr.New(clierr.CodeUsage, fmt.Sprintf("load OOB session %s: %v", state, err))
	}
	client := &oob.Client{Server: sess.Server, Token: opts.Token}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := client.Deregister(ctx, sess); err != nil {
		return clierr.New(clierr.CodeRuntime, err.Error())
	}
	if err := os.Remove(state); err != nil && !errors.Is(err, os.ErrNotExist) {
		return clierr.New(clierr.CodeRuntime, fmt.Sprintf("remove session file: %v", err))
	}
	fmt.Fprintf(out, "Deregistered %s and removed %s.\n", sess.CorrelationID, state)
	return nil
}

// firstLine returns the first line of s, trimmed, for compact one-line output.
func firstLine(s string) string {
	if i := strings.IndexAny(s, "\r\n"); i >= 0 {
		s = s[:i]
	}
	return strings.TrimSpace(s)
}
