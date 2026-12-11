package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"kestrel/internal/atomicfile"
	"kestrel/internal/clierr"
	"kestrel/internal/config"
	"kestrel/internal/labs"
	"kestrel/internal/preflight"
	"kestrel/internal/toolguard"
)

// labsCommandOptions carries the parsed `kestrel labs` invocation.
type labsCommandOptions struct {
	Action string
	Name   string
	Dir    string
	JSON   bool
}

// Seams so the command's orchestration can be tested without a container
// runtime or a live target.
var (
	// labsRunner is the container runtime the command drives.
	labsRunner = func() labs.Runner { return labs.ComposeRunner{Stderr: os.Stderr} }
	// labsWaitReady polls a lab's readiness URL.
	labsWaitReady = labs.WaitReady
	// labsPreflight runs the scan-readiness preflight against a lab target.
	labsPreflight = func(ctx context.Context, cfg *config.Config, target string, scope *toolguard.ScopeFilePolicy) *preflight.Report {
		return preflight.Run(ctx, preflight.Options{
			Config:         cfg,
			Targets:        []string{target},
			Scope:          scope,
			AllowLinkLocal: true,
			Timeout:        5 * time.Second,
		})
	}
)

// runLabsCommand dispatches `kestrel labs`: list the bundled vulnerable labs,
// bring one up, check that a running lab is scoped and reachable before a scan,
// or tear one down. The labs are deliberately vulnerable local applications for
// onboarding, demos and integration tests.
func runLabsCommand(out io.Writer, opts labsCommandOptions, cfg *config.Config) error {
	action := strings.ToLower(strings.TrimSpace(opts.Action))
	if action == "" {
		action = "list"
	}
	switch action {
	case "list", "ls":
		return runLabsList(out, opts)
	case "up", "start":
		return runLabsUp(context.Background(), out, opts)
	case "scan":
		return runLabsScan(context.Background(), out, opts, cfg)
	case "down", "stop", "teardown":
		return runLabsDown(context.Background(), out, opts)
	default:
		return clierr.New(clierr.CodeUsage, fmt.Sprintf("unknown labs action %q (want: list, up, scan, down)", opts.Action))
	}
}

func labsDir(opts labsCommandOptions) string {
	if d := strings.TrimSpace(opts.Dir); d != "" {
		return d
	}
	return "labs"
}

func labDirFor(opts labsCommandOptions, name string) string {
	return filepath.Join(labsDir(opts), name)
}

// resolveLab looks up a lab by name, failing with the known names when it is
// missing or unset.
func resolveLab(opts labsCommandOptions) (labs.Profile, error) {
	name := strings.TrimSpace(opts.Name)
	if name == "" {
		return labs.Profile{}, clierr.New(clierr.CodeUsage, "a lab name is required; run `kestrel labs list` to see the bundled labs")
	}
	p, ok := labs.Lookup(name)
	if !ok {
		return labs.Profile{}, clierr.New(clierr.CodeUsage, fmt.Sprintf("unknown lab %q (known: %s)", name, strings.Join(labs.Names(), ", ")))
	}
	return p, nil
}

// labFiles describes the files written for a lab under its directory.
type labFiles struct {
	Dir       string `json:"dir"`
	Compose   string `json:"compose_file"`
	ScopeFile string `json:"scope_file"`
}

// writeLabFiles renders the lab's compose and scope documents to its directory
// and returns their paths. It always regenerates them so a lab's on-disk scope
// matches the catalog.
func writeLabFiles(opts labsCommandOptions, p labs.Profile) (labFiles, error) {
	compose, err := p.ComposeDocument()
	if err != nil {
		return labFiles{}, clierr.Wrap(clierr.CodeRuntime, err)
	}
	scope, err := p.ScopeDocument()
	if err != nil {
		return labFiles{}, clierr.Wrap(clierr.CodeRuntime, err)
	}
	dir := labDirFor(opts, p.Name)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return labFiles{}, clierr.Wrap(clierr.CodeRuntime, fmt.Errorf("create lab directory %s: %w", dir, err))
	}
	files := labFiles{
		Dir:       dir,
		Compose:   filepath.Join(dir, "docker-compose.yaml"),
		ScopeFile: filepath.Join(dir, "scope.yaml"),
	}
	if err := atomicfile.WriteFile(files.Compose, compose, 0o644); err != nil {
		return labFiles{}, clierr.Wrap(clierr.CodeRuntime, err)
	}
	if err := atomicfile.WriteFile(files.ScopeFile, scope, 0o644); err != nil {
		return labFiles{}, clierr.Wrap(clierr.CodeRuntime, err)
	}
	return files, nil
}

func runLabsList(out io.Writer, opts labsCommandOptions) error {
	if strings.TrimSpace(opts.Name) != "" {
		p, err := resolveLab(opts)
		if err != nil {
			return err
		}
		if opts.JSON {
			enc := json.NewEncoder(out)
			enc.SetIndent("", "  ")
			return enc.Encode(p)
		}
		printLabDetail(out, p)
		return nil
	}
	all := labs.Catalog()
	if opts.JSON {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		return enc.Encode(all)
	}
	fmt.Fprintf(out, "Bundled labs (%d):\n", len(all))
	for _, p := range all {
		fmt.Fprintf(out, "  %-11s %s  [%s]\n", p.Name, p.Summary, p.TargetURL())
	}
	fmt.Fprintln(out, "\nBring one up with `kestrel labs up <name>`; check it is scoped and reachable with `kestrel labs scan <name>`; tear it down with `kestrel labs down <name>`.")
	return nil
}

func printLabDetail(out io.Writer, p labs.Profile) {
	fmt.Fprintf(out, "Lab: %s\n", p.Name)
	fmt.Fprintf(out, "  %s\n", p.Summary)
	fmt.Fprintf(out, "  image:        %s\n", p.Image)
	fmt.Fprintf(out, "  target:       %s\n", p.TargetURL())
	fmt.Fprintf(out, "  readiness:    %s (up to %s)\n", p.ReadyURL(), p.ReadyWindow())
	if p.Credentials != "" {
		fmt.Fprintf(out, "  credentials:  %s\n", p.Credentials)
	}
	if p.Notes != "" {
		fmt.Fprintf(out, "  note:         %s\n", p.Notes)
	}
}

func runLabsUp(ctx context.Context, out io.Writer, opts labsCommandOptions) error {
	p, err := resolveLab(opts)
	if err != nil {
		return err
	}
	files, err := writeLabFiles(opts, p)
	if err != nil {
		return err
	}
	compose, err := os.ReadFile(files.Compose)
	if err != nil {
		return clierr.Wrap(clierr.CodeRuntime, err)
	}
	runner := labsRunner()
	if err := runner.Up(ctx, p.RemoteName(), compose); err != nil {
		return clierr.Wrap(clierr.CodeRuntime, fmt.Errorf("start lab %q: %w", p.Name, err))
	}
	if err := labsWaitReady(ctx, p.ReadyURL(), 0, p.ReadyWindow(), nil); err != nil {
		return clierr.Wrap(clierr.CodeRuntime, fmt.Errorf("lab %q did not become ready: %w", p.Name, err))
	}
	if opts.JSON {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		return enc.Encode(map[string]any{
			"name":       p.Name,
			"target":     p.TargetURL(),
			"ready":      true,
			"dir":        files.Dir,
			"scope_file": files.ScopeFile,
		})
	}
	fmt.Fprintf(out, "Lab %q is up.\n", p.Name)
	fmt.Fprintf(out, "  target:  %s\n", p.TargetURL())
	fmt.Fprintf(out, "  scope:   %s\n", files.ScopeFile)
	if p.Credentials != "" {
		fmt.Fprintf(out, "  login:   %s\n", p.Credentials)
	}
	if p.Notes != "" {
		fmt.Fprintf(out, "  note:    %s\n", p.Notes)
	}
	fmt.Fprintf(out, "  next:    kestrel labs scan %s   (check scope and reachability)\n", p.Name)
	fmt.Fprintf(out, "           kestrel labs down %s   (tear down)\n", p.Name)
	return nil
}

// runLabsScan checks that a lab is up, in scope and reachable before an agent
// scan, using the real validate-only preflight against the lab's own enforced
// scope. It never contacts a model and never issues an exploit; it prints the
// scope file and the exact command that runs the ordinary Kestrel scan.
func runLabsScan(ctx context.Context, out io.Writer, opts labsCommandOptions, cfg *config.Config) error {
	p, err := resolveLab(opts)
	if err != nil {
		return err
	}
	files, err := writeLabFiles(opts, p)
	if err != nil {
		return err
	}
	scope, err := toolguard.LoadScopeFile(files.ScopeFile)
	if err != nil {
		return clierr.Wrap(clierr.CodeRuntime, fmt.Errorf("load lab scope: %w", err))
	}

	// The lab must already be answering: a scan preflight against a stopped lab
	// would report a reachability failure rather than the real verdict.
	if err := labsWaitReady(ctx, p.ReadyURL(), 500*time.Millisecond, 5*time.Second, nil); err != nil {
		return clierr.Wrap(clierr.CodePreflightFailed, fmt.Errorf("lab %q is not up: %w (run `kestrel labs up %s`)", p.Name, err, p.Name))
	}

	rep := labsPreflight(ctx, cfg, p.TargetURL(), scope)
	if opts.JSON {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		if err := enc.Encode(map[string]any{
			"name":       p.Name,
			"target":     p.TargetURL(),
			"scope_file": files.ScopeFile,
			"ok":         rep.OK,
			"report":     rep,
		}); err != nil {
			return err
		}
	} else {
		preflight.PrintReport(out, rep)
	}
	if !rep.OK {
		return clierr.Wrap(clierr.CodePreflightFailed, fmt.Errorf("lab %q failed its scan-readiness preflight (%s)", p.Name, rep.Summary()))
	}
	if !opts.JSON {
		fmt.Fprintf(out, "\nLab %q is in scope and reachable. Scan it with the enforced scope:\n", p.Name)
		fmt.Fprintf(out, "  kestrel -scope-file %s\n", files.ScopeFile)
		fmt.Fprintf(out, "  then point a run at %s (credentials: %s)\n", p.TargetURL(), dashIfEmpty(p.Credentials))
	}
	return nil
}

func runLabsDown(ctx context.Context, out io.Writer, opts labsCommandOptions) error {
	p, err := resolveLab(opts)
	if err != nil {
		return err
	}
	compose, err := p.ComposeDocument()
	if err != nil {
		return clierr.Wrap(clierr.CodeRuntime, err)
	}
	if err := labsRunner().Down(ctx, p.RemoteName(), compose); err != nil {
		return clierr.Wrap(clierr.CodeRuntime, fmt.Errorf("stop lab %q: %w", p.Name, err))
	}
	if opts.JSON {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		return enc.Encode(map[string]any{"name": p.Name, "down": true})
	}
	fmt.Fprintf(out, "Lab %q is down.\n", p.Name)
	return nil
}
