#!/usr/bin/env python3
"""Run one bounded Kestrel assessment pass and save its findings.

Usage:
  python3 benchmarks/ginandjuice/run.py <base-url> <token-project-name> <prompt.md> <out-prefix>

`base-url` is a running Kestrel instance bound to a scope file that allows
ginandjuice.shop (see the README). The script logs in, creates a project, posts
one `/api/eino-agent` run with the prompt, and writes `<out-prefix>.json` (raw
response) and `<out-prefix>.md` (the agent's summary). Export the findings
afterwards with `GET /api/vulnerabilities?project_id=...` and score them with
`score.py`.
"""

import json
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

TARGET = "https://ginandjuice.shop"


def call(base, method, path, body=None, token=None, timeout=7200):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(base + path, data=data, method=method)
    req.add_header("Content-Type", "application/json")
    if token:
        req.add_header("Authorization", "Bearer " + token)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, resp.read().decode()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode()


def main():
    if len(sys.argv) < 5:
        sys.exit(__doc__)
    base, name, prompt_path, out_prefix = sys.argv[1:5]
    _, raw = call(base, "POST", "/api/auth/login", {"username": "admin", "password": "kestrel-demo-admin"})
    token = json.loads(raw)["token"]
    scope = json.dumps({"in_scope": [TARGET], "out_of_scope": ["*.gov", "*.mil"]})
    _, raw = call(
        base,
        "POST",
        "/api/projects",
        {"name": name, "description": "Bounded pass on a public scanner-test target", "scope_json": scope, "status": "active"},
        token=token,
    )
    project = json.loads(raw)["id"]
    started = time.time()
    status, raw = call(
        base,
        "POST",
        "/api/eino-agent",
        {"message": open(prompt_path).read(), "projectId": project, "aiChannelId": "ibm-bob"},
        token=token,
    )
    elapsed = round(time.time() - started, 1)
    open(out_prefix + ".json", "w").write(raw)
    try:
        summary = json.loads(raw).get("response") or ""
    except json.JSONDecodeError:
        summary = raw
    open(out_prefix + ".md", "w").write(summary)
    print(json.dumps({"project": project, "http": status, "elapsed_seconds": elapsed}))


if __name__ == "__main__":
    main()
