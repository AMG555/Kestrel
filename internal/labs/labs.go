// Package labs defines a small catalog of bundled vulnerable applications
// ("labs") that Kestrel can bring up, scan and tear down.
//
// The point of a bundled lab is a reproducible, lawful target: onboarding a new
// operator, demoing a run and exercising the pipeline in an integration test all
// want something to point at that is deliberately vulnerable, local, and known
// to be in scope. A lab is therefore a named *profile* — a container image, the
// local target it serves, an enforced scope document for exactly that target,
// and readiness/timeout parameters — and this package is the catalog plus the
// small orchestration primitives (a compose runner, a readiness poll and a
// scope-document generator). Nothing here is a scanner: the scan itself is the
// operator's ordinary Kestrel run against the lab's target.
//
// Every generated lab binds its container port to 127.0.0.1 only, never the
// host's external interfaces, so bringing a deliberately vulnerable app up
// never exposes it to the network by accident.
package labs

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"kestrel/internal/toolguard"
)

// DefaultReadyTimeout bounds how long a lab is given to answer after it is
// started, when a profile does not set its own.
const DefaultReadyTimeout = 3 * time.Minute

// DefaultReadyInterval is how often readiness is re-probed.
const DefaultReadyInterval = 2 * time.Second

// DefaultHost is the interface a lab's port is bound to. It is deliberately the
// loopback address, never 0.0.0.0, so a deliberately vulnerable app is not
// reachable from the network.
const DefaultHost = "127.0.0.1"

// Profile is one bundled lab.
type Profile struct {
	// Name is the stable, lower-case identifier used on the command line.
	Name string `json:"name"`
	// Summary is a one-line human description.
	Summary string `json:"summary"`
	// Image is the container image reference.
	Image string `json:"image"`
	// Service is the compose service name; defaults to "lab".
	Service string `json:"service,omitempty"`
	// HostPort is the port the lab is published on the host.
	HostPort int `json:"host_port"`
	// ContainerPort is the port the application listens on inside the container.
	ContainerPort int `json:"container_port"`
	// Target is the URL of a running lab; when empty it is derived from
	// Host/Name/HostPort.
	Target string `json:"target,omitempty"`
	// ReadinessPath is appended to the target URL when polling readiness.
	ReadinessPath string `json:"readiness_path,omitempty"`
	// ReadyTimeoutSeconds overrides DefaultReadyTimeout for this lab. A
	// non-positive value means the default.
	ReadyTimeoutSeconds int `json:"ready_timeout_seconds,omitempty"`
	// Credentials are the lab's documented login credentials, printed so an
	// operator (or a confirmation step) can exercise authenticated flows.
	Credentials string `json:"credentials,omitempty"`
	// Notes carry any usage caveat worth printing with the lab.
	Notes string `json:"notes,omitempty"`
}

// ServiceName is the compose service name, defaulting to "lab".
func (p Profile) ServiceName() string {
	if s := strings.TrimSpace(p.Service); s != "" {
		return s
	}
	return "lab"
}

// Host is the interface the lab binds to.
func (p Profile) Host() string { return DefaultHost }

// RemoteName is the compose project name for this lab. It is derived from the
// name and never from operator input beyond the known catalog, so it cannot
// select a different project.
func (p Profile) RemoteName() string { return "kestrel-lab-" + p.Name }

// TargetURL is the lab's target URL, derived from the profile when not set.
func (p Profile) TargetURL() string {
	if t := strings.TrimSpace(p.Target); t != "" {
		return strings.TrimRight(t, "/")
	}
	return fmt.Sprintf("http://%s:%d", p.Host(), p.HostPort)
}

// ReadyURL is the URL polled to decide the lab is up.
func (p Profile) ReadyURL() string {
	path := strings.TrimSpace(p.ReadinessPath)
	if path == "" || path == "/" {
		return p.TargetURL()
	}
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	return p.TargetURL() + path
}

// ReadyWindow is how long the lab is given to answer.
func (p Profile) ReadyWindow() time.Duration {
	if p.ReadyTimeoutSeconds > 0 {
		return time.Duration(p.ReadyTimeoutSeconds) * time.Second
	}
	return DefaultReadyTimeout
}

// Validate rejects a catalog entry that could not be run safely or at all.
func (p Profile) Validate() error {
	if strings.TrimSpace(p.Name) == "" {
		return errors.New("lab profile has no name")
	}
	if strings.TrimSpace(p.Image) == "" {
		return fmt.Errorf("lab %q has no image", p.Name)
	}
	if p.HostPort <= 0 || p.HostPort > 65535 {
		return fmt.Errorf("lab %q has an invalid host port %d", p.Name, p.HostPort)
	}
	if p.ContainerPort <= 0 || p.ContainerPort > 65535 {
		return fmt.Errorf("lab %q has an invalid container port %d", p.Name, p.ContainerPort)
	}
	return nil
}

// composeService is a single-service compose definition.
type composeService struct {
	Image   string   `yaml:"image"`
	Ports   []string `yaml:"ports"`
	Restart string   `yaml:"restart"`
}

type composeDocument struct {
	Services map[string]composeService `yaml:"services"`
}

// ComposeDocument renders the lab as a single-service compose document. The
// port is bound to loopback only, and the output is deterministic so a lab is
// byte-stable across invocations.
func (p Profile) ComposeDocument() ([]byte, error) {
	if err := p.Validate(); err != nil {
		return nil, err
	}
	doc := composeDocument{Services: map[string]composeService{
		p.ServiceName(): {
			Image:   p.Image,
			Restart: "unless-stopped",
			Ports:   []string{fmt.Sprintf("%s:%d:%d", p.Host(), p.HostPort, p.ContainerPort)},
		},
	}}
	out, err := yaml.Marshal(doc)
	if err != nil {
		return nil, fmt.Errorf("render compose document for lab %q: %w", p.Name, err)
	}
	return out, nil
}

// ScopeDocument renders the enforced scope document for the lab: the lab's own
// target is in scope, the document is fail-closed, and cloud metadata stays
// blocked. It is the same document type the scope guard reads, so it is a real
// scope and not a note.
func (p Profile) ScopeDocument() ([]byte, error) {
	t := true
	doc := toolguard.ScopeConfigFile{
		Version:    1,
		TargetName: p.Name,
		InScope: toolguard.ScopeRuleGroup{
			URLs: []string{p.TargetURL()},
		},
		Options: toolguard.ScopeOptions{
			FailClosed:         &t,
			BlockCloudMetadata: &t,
			AllowLocalhost:     &t,
		},
	}
	out, err := yaml.Marshal(doc)
	if err != nil {
		return nil, fmt.Errorf("render scope document for lab %q: %w", p.Name, err)
	}
	return out, nil
}

// catalog is the shipped set of labs. It is a var, not a function literal, so a
// test can assert the set is non-empty and valid.
var catalog = []Profile{
	{
		Name:          "dvwa",
		Summary:       "Damn Vulnerable Web Application — classic SQLi, XSS and file-inclusion exercises",
		Image:         "vulnerables/web-dvwa:latest",
		HostPort:      8081,
		ContainerPort: 80,
		ReadinessPath: "/login.php",
		Credentials:   "admin / password",
		Notes:         "Set the DVWA security level to low on first login; the low level is intentionally exploitable.",
	},
	{
		Name:          "juice-shop",
		Summary:       "OWASP Juice Shop — a modern, deliberately vulnerable web app for the OWASP Top Ten",
		Image:         "bkimminich/juice-shop:latest",
		HostPort:      3000,
		ContainerPort: 3000,
		ReadinessPath: "/",
		Credentials:   "admin@juice-sh.op / admin123 (a seeded demo user)",
		Notes:         "Registration is open; the challenge set spans injection, broken access control, XSS and more.",
	},
	{
		Name:          "webgoat",
		Summary:       "OWASP WebGoat — guided, lesson-based web security training",
		Image:         "webgoat/webgoat:latest",
		HostPort:      8082,
		ContainerPort: 8080,
		Target:        "http://127.0.0.1:8082/WebGoat",
		ReadinessPath: "/login",
		Credentials:   "webgoat / webgoat (created on first login)",
		Notes:         "The lesson user is created the first time you register or log in.",
	},
}

// Catalog returns the shipped labs, sorted by name.
func Catalog() []Profile {
	out := make([]Profile, len(catalog))
	copy(out, catalog)
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// Names returns the catalog's lab names, sorted.
func Names() []string {
	out := make([]string, 0, len(catalog))
	for _, p := range catalog {
		out = append(out, p.Name)
	}
	sort.Strings(out)
	return out
}

// Lookup returns the profile with the given name.
func Lookup(name string) (Profile, bool) {
	want := strings.ToLower(strings.TrimSpace(name))
	for _, p := range catalog {
		if p.Name == want {
			return p, true
		}
	}
	return Profile{}, false
}

// Runner starts and stops a lab. The default implementation drives `docker
// compose`; tests substitute a fake so orchestration is exercised without a
// container runtime.
type Runner interface {
	// Up brings the lab up.
	Up(ctx context.Context, project string, compose []byte) error
	// Down tears the lab down, removing its volumes.
	Down(ctx context.Context, project string, compose []byte) error
}

// ComposeRunner drives `docker compose` with the lab's generated document on
// stdin, so no compose file needs to be written for the container runtime to
// read.
type ComposeRunner struct {
	// Binary is the container runtime CLI; defaults to "docker".
	Binary string
	// Stderr receives the runtime's diagnostics; defaults to io.Discard.
	Stderr io.Writer
}

// Up runs `docker compose up -d` for the lab.
func (r ComposeRunner) Up(ctx context.Context, project string, compose []byte) error {
	return r.run(ctx, project, compose, "up", "-d")
}

// Down runs `docker compose down -v` for the lab.
func (r ComposeRunner) Down(ctx context.Context, project string, compose []byte) error {
	return r.run(ctx, project, compose, "down", "-v")
}

func (r ComposeRunner) run(ctx context.Context, project string, compose []byte, args ...string) error {
	binary := strings.TrimSpace(r.Binary)
	if binary == "" {
		binary = "docker"
	}
	full := append([]string{"compose", "-p", project, "-f", "-"}, args...)
	cmd := exec.CommandContext(ctx, binary, full...)
	cmd.Stdin = bytes.NewReader(compose)
	if r.Stderr != nil {
		cmd.Stderr = r.Stderr
	}
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("%s %s: %w", binary, strings.Join(full, " "), err)
	}
	return nil
}

// WaitReady polls url until the lab answers without a server error or the
// window elapses. A response of any status below 500 means the application is
// serving — a redirect, a login wall or a 404 all confirm it is up.
func WaitReady(ctx context.Context, url string, interval, timeout time.Duration, client *http.Client) error {
	if interval <= 0 {
		interval = DefaultReadyInterval
	}
	if timeout <= 0 {
		timeout = DefaultReadyTimeout
	}
	if client == nil {
		client = &http.Client{Timeout: 5 * time.Second}
	}
	deadline := time.Now().Add(timeout)
	var last string
	for {
		err := probeReady(ctx, client, url)
		if err == nil {
			return nil
		}
		last = err.Error()
		if ctx.Err() != nil {
			return fmt.Errorf("lab at %s was not ready: %w", url, ctx.Err())
		}
		if !time.Now().Before(deadline) {
			return fmt.Errorf("lab at %s was not ready within %s: %s", url, timeout, last)
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("lab at %s was not ready: %w", url, ctx.Err())
		case <-time.After(interval):
		}
	}
}

func probeReady(ctx context.Context, client *http.Client, url string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, http.NoBody)
	if err != nil {
		return err
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16))
	if resp.StatusCode >= 500 {
		return fmt.Errorf("HTTP %s", strconv.Itoa(resp.StatusCode))
	}
	return nil
}
