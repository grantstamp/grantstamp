# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Grantstamp Authors
"""Keeping a mirror or a witness on time: the loop, the local web server, GitHub triggers and cron."""

from __future__ import annotations

import json
import stat

import httpx
import pytest

from grantstamp import cli, keep


def test_the_loop_survives_a_failed_round_and_reports_it():
    said, slept, calls = [], [], iter([lambda: "one", lambda: 1 / 0, lambda: "three"])
    failed = keep.every(300, lambda: next(calls)(), rounds=3, sleep=slept.append, say=said.append)
    assert failed == 1 and slept == [300, 300]
    assert said[0].endswith(" one") and "FAILED: division by zero" in said[1] and said[2].endswith(" three")


def test_the_loop_refuses_to_hammer():
    with pytest.raises(ValueError, match="60 seconds or more"):
        keep.every(5, lambda: "x", rounds=1)


def test_a_local_mirror_is_served_read_only_and_readable_from_any_site(tmp_path):
    (tmp_path / "checkpoint").write_text("registry.example/log\n1\nroot\n")
    (tmp_path / "tile").mkdir()
    (tmp_path / "tile" / "000").write_bytes(b"\x01\x02")
    srv = keep.serve_folder(tmp_path, "127.0.0.1", 0)
    base = f"http://127.0.0.1:{srv.server_address[1]}"
    try:
        r = httpx.get(base + "/checkpoint")
        assert r.status_code == 200 and r.text.startswith("registry.example/log")
        assert r.headers["access-control-allow-origin"] == "*" and r.headers["cache-control"] == "no-cache"
        assert httpx.get(base + "/tile/000").headers["cache-control"] == "public, max-age=300"
        assert httpx.get(base + "/tile/").status_code == 404           # no folder listings
        assert httpx.get(base + "/../../etc/passwd").status_code == 404
        assert httpx.post(base + "/checkpoint", content=b"x").status_code == 405
        assert httpx.put(base + "/new", content=b"x").status_code == 405
        assert not (tmp_path / "new").exists()
    finally:
        srv.shutdown()


def test_where_a_mirror_listens():
    assert keep.parse_listen("8080") == ("0.0.0.0", 8080)
    assert keep.parse_listen("127.0.0.1:9000") == ("127.0.0.1", 9000)
    for bad in ("", "web", "host:", "0", "70000"):
        with pytest.raises(ValueError):
            keep.parse_listen(bad)


def _github(seen, *, status=204, workflows=("mirror.yml", "ci.yml")):
    def handle(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        if request.method == "GET":
            return httpx.Response(200, json={"workflows": [
                {"path": f".github/workflows/{w}", "state": "active"} for w in workflows]
                + [{"path": ".github/workflows/witness.yml", "state": "disabled_manually"}]})
        return httpx.Response(status, json={"message": "Workflow does not have 'workflow_dispatch' trigger"} if status == 422 else None)
    return httpx.Client(transport=httpx.MockTransport(handle))


def test_a_trigger_presses_run_on_github_with_the_token():
    seen = []
    http = _github(seen)
    assert keep.find_workflows("me/grantstamp-mirror", "tok", http) == ["mirror.yml"]   # active ones we know
    keep.dispatch("me/grantstamp-mirror", "mirror.yml", "tok", http=http)
    post = seen[-1]
    assert post.method == "POST" and post.headers["authorization"] == "Bearer tok"
    assert str(post.url) == "https://api.github.com/repos/me/grantstamp-mirror/actions/workflows/mirror.yml/dispatches"
    assert json.loads(post.content) == {"ref": "main"}


@pytest.mark.parametrize("status, words", [(401, "expired"), (403, "Actions: Read and write"),
                                           (404, "Actions: Read and write"), (422, "workflow_dispatch"), (500, "500")])
def test_a_refused_trigger_says_what_to_fix(status, words):
    with pytest.raises(keep.TriggerError, match=words):
        keep.dispatch("me/repo", "mirror.yml", "tok", http=_github([], status=status))


def test_a_trigger_never_sends_the_token_to_a_made_up_address():
    for bad in ("me", "me/repo/extra", "me/re po", "../x/y", "me/repo?x=1"):
        with pytest.raises(keep.TriggerError, match="OWNER/NAME"):
            keep.dispatch(bad, "mirror.yml", "tok", http=_github([]))


def test_the_token_file_is_private_and_the_environment_wins(tmp_path, monkeypatch):
    monkeypatch.delenv("GRANTSTAMP_GITHUB_TOKEN", raising=False)
    path = tmp_path / "sub" / "token"
    assert keep.read_token(path) is None
    keep.save_token("  abc123\n", path)
    assert stat.S_IMODE(path.stat().st_mode) == 0o600 and keep.read_token(path) == "abc123"
    monkeypatch.setenv("GRANTSTAMP_GITHUB_TOKEN", "from-env")
    assert keep.read_token(path) == "from-env"


def test_the_cron_line_is_replaced_not_repeated_and_leaves_other_lines_alone():
    entry = keep.cron_entry("me/grantstamp-witness", ["witness.yml"], 5, program="/usr/bin/grantstamp", log="/tmp/t.log")
    assert entry == ("*/5 * * * * /usr/bin/grantstamp trigger me/grantstamp-witness --ref main --workflow witness.yml "
                     ">> /tmp/t.log 2>&1 # grantstamp trigger me/grantstamp-witness")
    assert "tok" not in entry                                    # the token is never written into cron
    mine = "0 3 * * * /home/me/backup.sh\n"
    once = keep.edit_crontab(mine, "me/grantstamp-witness", entry)
    assert once == mine + entry + "\n"
    newer = keep.cron_entry("me/grantstamp-witness", ["witness.yml"], 10, program="/usr/bin/grantstamp", log="/tmp/t.log")
    twice = keep.edit_crontab(once, "me/grantstamp-witness", newer)
    assert twice == mine + newer + "\n"
    other = keep.edit_crontab(twice, "me/grantstamp-mirror", keep.cron_entry("me/grantstamp-mirror", ["mirror.yml"], 10,
                                                                             program="g", log="/tmp/t.log"))
    assert len(other.splitlines()) == 3 and newer in other      # one line for each repository
    assert keep.edit_crontab(twice, "me/grantstamp-witness", None) == mine
    assert keep.edit_crontab("", "me/grantstamp-witness", None) == ""
    for minutes in (0, 4, 60):
        with pytest.raises(ValueError):
            keep.cron_entry("me/r", ["w.yml"], minutes)


def test_the_command_installs_only_after_one_real_start(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("GRANTSTAMP_GITHUB_TOKEN", "tok")
    started, tab = [], {"text": "0 3 * * * keep-me\n"}
    monkeypatch.setattr(keep, "dispatch", lambda repo, w, token, ref="main", http=None: started.append((repo, w, token, ref)))
    monkeypatch.setattr(keep, "crontab", lambda new=None: tab["text"] if new is None else tab.update(text=new) or new)
    monkeypatch.setattr(keep, "cron_runs", lambda: False)
    cli.main(["trigger", "me/grantstamp-mirror", "--workflow", "mirror.yml", "--install", "--every", "600"])
    out = capsys.readouterr()
    assert started == [("me/grantstamp-mirror", "mirror.yml", "tok", "main")]
    assert tab["text"].startswith("0 3 * * * keep-me\n*/10 * * * * ") and "tok" not in tab["text"]
    assert "every 10 minutes" in out.out and "no cron service is running" in out.err
    cli.main(["trigger", "me/grantstamp-mirror", "--uninstall"])
    assert tab["text"] == "0 3 * * * keep-me\n"

    def refuse(*a, **k):
        raise keep.TriggerError("GitHub refused the token.")
    monkeypatch.setattr(keep, "dispatch", refuse)
    with pytest.raises(SystemExit, match="FAILED: GitHub refused the token"):
        cli.main(["trigger", "me/grantstamp-mirror", "--workflow", "mirror.yml", "--install"])
    assert tab["text"] == "0 3 * * * keep-me\n"                  # a token that does not work installs nothing
