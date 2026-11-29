# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Grantstamp Authors
"""Keeping a mirror or a witness on time.

A mirror or a witness is a small job that must repeat every few minutes. This module holds the three
ways to make it repeat: a loop in this program, a web server for a local mirror folder, and a call
that starts a workflow on GitHub (from a loop here, or from this computer's cron).
"""

from __future__ import annotations

import functools
import http.server
import os
import re
import shlex
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Callable

import httpx

from .util import home_dir, iso

GITHUB_API = "https://api.github.com"
SHORTEST = 60          # seconds between rounds, at least
CRON_SHORTEST = 5      # minutes: GitHub starts a workflow fast enough for that, and not much faster
KNOWN_WORKFLOWS = ("mirror.yml", "witness.yml")


class TriggerError(Exception):
    """GitHub did not start the workflow. The message says what to fix."""


def every(seconds: int, job: Callable[[], str], *, rounds: int | None = None,
          sleep: Callable[[float], None] = time.sleep, say: Callable[[str], None] | None = None) -> int:
    """Run job again and again, seconds apart, and say what each round did. A round that fails is
    reported and the loop goes on: a mirror or a witness must survive a bad network. Returns the number
    of failed rounds (only reached with rounds set, as in tests)."""
    if seconds < SHORTEST:
        raise ValueError(f"--every must be {SHORTEST} seconds or more")
    say = say or (lambda line: print(line, file=sys.stderr, flush=True))
    failed = done = 0
    while rounds is None or done < rounds:
        try:
            say(f"{iso(int(time.time()))} {job()}")
        except KeyboardInterrupt:
            raise
        except Exception as exc:   # noqa: BLE001 - any failure of one round must not end the loop
            failed += 1
            say(f"{iso(int(time.time()))} FAILED: {exc}")
        done += 1
        if rounds is None or done < rounds:
            sleep(seconds)
    return failed


# ---------------------------------------------------------------- a local mirror's web server
class _MirrorHandler(http.server.SimpleHTTPRequestHandler):
    """Serves a mirror folder, read-only. Any site may read it: the files are public and every reader
    checks them."""

    server_version = "grantstamp-mirror"

    def end_headers(self):
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Cache-Control", "no-cache" if self.path.rstrip("/").endswith(("checkpoint", "latest.json"))
                         else "public, max-age=300")
        super().end_headers()

    def list_directory(self, path):   # no folder listings
        self.send_error(404)
        return None

    def do_POST(self):
        self.send_error(405)

    do_PUT = do_DELETE = do_PATCH = do_POST

    def log_message(self, fmt, *args):   # quiet: a mirror answers many small requests
        pass


def serve_folder(folder: str | Path, host: str, port: int) -> http.server.ThreadingHTTPServer:
    """Start serving folder in a background thread. Returns the server (server_address holds the port)."""
    Path(folder).mkdir(parents=True, exist_ok=True)
    handler = functools.partial(_MirrorHandler, directory=str(folder))
    srv = http.server.ThreadingHTTPServer((host, port), handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def parse_listen(text: str) -> tuple[str, int]:
    """'8080' or 'HOST:8080'. A bare port listens on every address, as a public mirror must."""
    host, _, port = text.rpartition(":")
    if not port.isdigit() or not 0 < int(port) < 65536:
        raise ValueError("--serve takes a port, or HOST:PORT")
    return host or "0.0.0.0", int(port)


# ---------------------------------------------------------------- starting a workflow on GitHub
def token_path() -> Path:
    return home_dir() / "github-token"


def read_token(path: str | Path | None = None) -> str | None:
    """The GitHub token: $GRANTSTAMP_GITHUB_TOKEN wins, then the file. None when there is none."""
    env = os.environ.get("GRANTSTAMP_GITHUB_TOKEN", "").strip()
    if env:
        return env
    p = Path(path) if path else token_path()
    return (p.read_text().strip() or None) if p.exists() else None


def save_token(token: str, path: str | Path | None = None) -> Path:
    p = Path(path) if path else token_path()
    p.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)   # never readable by others, not even briefly
    with os.fdopen(fd, "w") as f:
        f.write(token.strip() + "\n")
    p.chmod(0o600)
    return p


def check_repo(repo: str) -> str:
    if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repo):
        raise TriggerError(f"'{repo}' is not a repository name. Write it as OWNER/NAME.")
    return repo


def _client(token: str, http: httpx.Client | None) -> httpx.Client:
    h = http or httpx.Client(timeout=30, follow_redirects=True)
    h.headers.update({"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json",
                      "X-GitHub-Api-Version": "2022-11-28", "User-Agent": "grantstamp"})
    return h


def _explain(r: httpx.Response, repo: str, what: str) -> str:
    if r.status_code == 401:
        return "GitHub refused the token. It is wrong or it has expired. Make a new one and run: grantstamp trigger --set-token"
    if r.status_code in (403, 404):
        return (f"GitHub would not {what} in {repo}. The token needs 'Actions: Read and write' on this repository, "
                "and the name must be right.")
    if r.status_code == 422:
        return (f"GitHub would not {what} in {repo}: {r.json().get('message', 'not accepted')}. The workflow needs "
                "'workflow_dispatch' under 'on:', and Actions must be enabled in the repository.")
    return f"GitHub answered {r.status_code} when asked to {what} in {repo}"


def find_workflows(repo: str, token: str, http: httpx.Client | None = None) -> list[str]:
    """The mirror and witness workflows a repository holds, by file name."""
    h = _client(token, http)
    r = h.get(f"{GITHUB_API}/repos/{check_repo(repo)}/actions/workflows", params={"per_page": 100})
    if r.status_code != 200:
        raise TriggerError(_explain(r, repo, "list the workflows"))
    names = [w["path"].rsplit("/", 1)[-1] for w in r.json().get("workflows", []) if w.get("state") == "active"]
    return [n for n in names if n in KNOWN_WORKFLOWS]


def dispatch(repo: str, workflow: str, token: str, *, ref: str = "main", http: httpx.Client | None = None) -> None:
    """Ask GitHub to start one run of a workflow. This is the 'Run workflow' button."""
    h = _client(token, http)
    r = h.post(f"{GITHUB_API}/repos/{check_repo(repo)}/actions/workflows/{workflow}/dispatches", json={"ref": ref})
    if r.status_code not in (200, 204):
        raise TriggerError(_explain(r, repo, f"start {workflow}"))


# ---------------------------------------------------------------- this computer's cron
def cron_mark(repo: str) -> str:
    return f"# grantstamp trigger {repo}"


def cron_entry(repo: str, workflows: list[str], minutes: int, *, ref: str = "main", program: str | None = None,
               token_file: str | Path | None = None, log: str | Path | None = None) -> str:
    """One crontab line that starts the workflows every so many minutes, and the mark that finds it again."""
    if not CRON_SHORTEST <= minutes <= 59:
        raise ValueError(f"with --install, --every must be between {CRON_SHORTEST * 60} and 3540 seconds")
    cmd = [program or os.path.abspath(sys.argv[0]), "trigger", check_repo(repo), "--ref", ref]
    for w in workflows:
        cmd += ["--workflow", w]
    if token_file:
        cmd += ["--token-file", str(token_file)]
    log = log or home_dir() / "trigger.log"
    return f"*/{minutes} * * * * {shlex.join(cmd)} >> {shlex.quote(str(log))} 2>&1 {cron_mark(repo)}"


def edit_crontab(current: str, repo: str, entry: str | None) -> str:
    """The crontab text with this repository's line replaced by entry, or removed when entry is None."""
    mark = cron_mark(repo)
    lines = [ln for ln in current.splitlines() if not ln.rstrip().endswith(mark)]
    if entry:
        lines.append(entry)
    return "\n".join(lines) + ("\n" if lines else "")


def crontab(new: str | None = None) -> str:
    """Read this user's crontab, or replace it with new."""
    try:
        if new is None:
            r = subprocess.run(["crontab", "-l"], capture_output=True, text=True)
            return r.stdout if r.returncode == 0 else ""
        subprocess.run(["crontab", "-"], input=new, text=True, check=True)
        return new
    except FileNotFoundError:
        raise TriggerError("this computer has no 'crontab' command. Use --every without --install, "
                           "or install cron first.") from None


def cron_runs() -> bool | None:
    """Is a cron service running? None when that cannot be told."""
    try:
        r = subprocess.run(["pgrep", "-x", "cron|crond"], capture_output=True)
    except FileNotFoundError:
        return None
    return r.returncode == 0
