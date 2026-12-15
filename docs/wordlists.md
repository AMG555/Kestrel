# Bundled wordlists

Kestrel embeds six small wordlists and can write them to disk so content
discovery tools have a real path to read on a host that has no wordlists of its
own. They are a quick first pass — enough to find the obvious surface on a web
root — not a replacement for a full corpus or a rules-based cracking run.

Off by default. With `wordlists.enabled: false` nothing is written, no directory
is created, and an agent that calls the tools is told the feature is
unavailable rather than being handed an empty file.

```yaml
wordlists:
  enabled: true
  dir: data/wordlists     # default; where the files are written
```

The settings are read at start-up. When enabled, the server writes every list
and a `manifest.json` into `dir` before accepting runs, and logs how many lists
and entries it installed. The bundled content is canonical: the files are
rewritten on every start-up, so an edited copy is replaced. Keep custom lists
elsewhere.

## What ships

| Name | Category | What it enumerates |
|---|---|---|
| `paths-common` | paths | Directories, backups, admin consoles and framework leftovers worth requesting on a web root. |
| `api-paths-common` | paths | Versioned REST prefixes, auth and token endpoints, documentation paths. |
| `subdomains-common` | subdomains | Mail, VPN, CI, staging, monitoring and similar host labels. |
| `params-common` | params | Query and body parameter names for hidden-parameter discovery, including redirect and file primitives. |
| `usernames-common` | credentials | Service and default account names for login spraying and default-credential checks. |
| `passwords-common` | credentials | Weak and default passwords for a bounded credential check, smallest first. |

Each file is plain text, one entry per line, no comments and no blank lines, so
a scanner that treats every line as a candidate behaves correctly. The entries
are curated in this repository; the binary is the source of truth.

`manifest.json` records each installed file's name, absolute path, entry count
and SHA-256. The digest covers the exact bytes on disk, so an operator can
verify that the file a scanner read is the file this binary shipped:

```sh
sha256sum data/wordlists/paths-common.txt
```

## For agents

Two tools expose the lists:

| Tool | What it does |
|---|---|
| `wordlist_list` | Names every list with its category, description, entry count, digest and installed path. When the feature is disabled it still describes the lists but installs no path, and says why. |
| `wordlist_get` | Returns entries from one list, optionally filtered by a case-insensitive substring and capped at `limit` (default 100, maximum 1000). Use it to inspect a list before spending a scanner run on it. |

Both need `agent:execute`, because handing a list to a run is part of executing
a tool. A typical flow:

1. `wordlist_list` → choose `paths-common`, read its `path`.
2. `wordlist_get` with `query: "admin"` → confirm the list covers what the
   target needs.
3. Run gobuster/feroxbuster/dirsearch with `-w <path>`.

The tools report the installed absolute path, which is what an external scanner
needs. A tool confined by `tools.sandbox` can still read it: the lists are
read-only content under the deployment directory, and the sandbox only narrows
what a tool may write.

## Without a server

The lists are embedded in the binary, so they can be read or exported on a
machine where the server has never run:

```sh
kestrel wordlists list
kestrel wordlists show paths-common
kestrel wordlists show paths-common -wordlists-query backup -wordlists-limit 20
kestrel wordlists export -wordlists-out /tmp/wordlists
kestrel wordlists list -wordlists-json
```

`export` writes every list and the manifest to the given directory. It is the
same operation start-up performs when the feature is enabled, and it is useful
for building a container image that pre-seeds the files.

## Limits

- The lists are intentionally small (39–131 entries each). They find the
  obvious paths, hosts and weak credentials quickly; they will not enumerate a
  large application.
- They are static. A target with a bespoke naming scheme needs a bespoke list;
  generate one from the application's own assets and JavaScript when that is
  the case.
- `passwords-common` is ordered smallest-first so a bounded credential check
  stops early on the weakest accounts. It is not a cracking wordlist and is not
  a substitute for a scoped, rate-limited test.
