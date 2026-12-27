# Curated Toolchain Inspection & Setup

Kestrel runs its native probes (HTTP, reflection, verification oracle and the
passive analyzers) in Go without any external binaries. The shipped
`tools/*.yaml` recipes add optional wrappers around mature scanners (for
example `nmap`, `nuclei`, `ffuf`, `katana`, `dalfox`, `masscan` and the Python
`interactsh` helper). A missing recipe dependency is not a startup failure, but
it should be visible and actionable instead of failing mid-run with an opaque
`exec: not found`.

## Offline inspection: `kestrel toolchain list|check|plan`

All inspection is local and read-only:

```bash
./kestrel toolchain list                         # curated profiles and metadata
./kestrel toolchain list web                     # one profile with licenses and caveats
./kestrel toolchain check                        # inspect shipped tools/*.yaml
./kestrel toolchain check -profile web -json     # one profile, machine-readable
./kestrel toolchain check nmap nuclei            # specific recipes
./kestrel toolchain plan web                     # install commands for this host
```

`check` parses enabled recipes (YAML BOM-safe, filename fallback for `name`),
skips disabled and `internal:` recipes such as `query-execution-result`, checks
each command on `PATH`, and for Python helper recipes statically extracts
direct third-party imports from embedded source arguments. Python wrappers that
only shell out through `subprocess` require no third-party modules. Missing
dependencies name the missing binary or Python module/package and print a
remediation line. The check never installs anything or makes a network request.

Curated profiles carry explicit license expressions and installation steps per
package manager (`apt`, `dnf`, `apk`, `brew`, `pip`, `go`):

| Profile | Purpose | Notes |
| --- | --- | --- |
| `web` | Web discovery and conservative scanning | `nmap`, `nuclei`, `ffuf`, `katana`, `dalfox`, `interactsh`; Go tools install to `GOBIN` |
| `network` | Host discovery and port scanning | `nmap`, `masscan`, `arp-scan`, `nbtscan`; raw packet scans may need privileges |
| `http-helpers` | Python HTTP / OOB helpers | `requests`, `urllib3`, `httpx[http2]`, `h2`, `chardet`, `charset-normalizer`, `cryptography`, `arjun`, `dirsearch` |

`requirements.txt` includes `cryptography` for the encrypted interactsh helper.
Python helper recipes use the interpreter available to the server; on
PEP 668 externally-managed systems install them in that interpreter's virtual
environment or via distribution packages.

## Opt-in installation: `kestrel toolchain setup`

`plan` and `setup` without `-apply` only print the resolved commands, license
metadata and caveats. `setup` refuses to execute anything unless `-apply` is
given explicitly:

```bash
./kestrel toolchain setup -profile web            # print plan, exit usage error 2
./kestrel toolchain setup -profile web -apply     # execute the printed plan
./kestrel toolchain setup web -apply -json        # positional profile + JSON result
```

Execution is direct `argv` (never through a shell), stops at the first failing
step, bounds each step with `-timeout` (default 300 seconds), and captures
bounded output. Unavailable package managers are reported as skipped with a
reason. Nothing reaches the network unless `-apply` runs. Only use scanners
against targets you are authorized to test.

`kestrel doctor` adds a **Recipe Toolchain** warning when configured enabled
recipes are missing dependencies, naming the recipes and suggesting the
matching profile and `kestrel toolchain check` / `setup -profile ... -apply`
remediation. `kestrel preflight` reports the same advisory check when a config
is loaded. Both keep Kestrel's native probes usable and don't turn a missing
optional scanner into a failed start-up.
