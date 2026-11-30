# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Grantstamp Authors
"""The hosted timer in integrations/join/timer, run under Node."""
import json
import shutil
import subprocess
from pathlib import Path

import pytest

WORKER = Path(__file__).resolve().parents[1] / "integrations" / "join" / "timer" / "worker.js"
NODE = shutil.which("node")
pytestmark = pytest.mark.skipif(NODE is None, reason="needs Node")


def node(script: str):
    """Run a module script that imports the worker as w. It writes one JSON value with out(...)."""
    src = (f"import * as w from {json.dumps(WORKER.as_uri())};\n"
           "const out = (v) => process.stdout.write(JSON.stringify(v));\n" + script)
    r = subprocess.run([NODE, "--input-type=module", "-e", src], capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stderr
    return json.loads(r.stdout)


def test_targets_pick_their_wake_ups_and_their_tokens():
    got = node("""
const t = "a/b:w.yml c/d:m.yml,60 e/f:w.yml@FRIEND g/h:w.yml,60@OTHER_2";
out({ half: w.due(t, 10 * 60 + 30), hour: w.due(t, 11 * 60) });
""")
    own, friend = "GITHUB_TOKEN", "FRIEND"
    assert got["half"] == [{"repo": "a/b", "workflow": "w.yml", "secret": own},
                           {"repo": "e/f", "workflow": "w.yml", "secret": friend}]
    assert [(j["repo"], j["secret"]) for j in got["hour"]] == [
        ("a/b", own), ("c/d", own), ("e/f", friend), ("g/h", "OTHER_2")]


def test_a_target_it_cannot_read_stops_the_wake_up():
    got = node("""
const bad = ["a/b:w.yml@friend", "a/b:w.yml@", "a/b:w", "a/b:w.yml,3", "a/b:w.yml@FRIEND,60", "a:w.yml"];
out(bad.map((b) => { try { w.due(b, 0); return null; } catch (e) { return e.message; } }));
""")
    assert all(m and m.startswith("TARGETS:") for m in got), got


def test_each_target_is_started_with_its_own_token():
    got = node("""
const calls = [];
const send = async (url, init) => { calls.push({ url, auth: init.headers.Authorization, body: init.body }); return { ok: true, status: 204 }; };
const env = { GITHUB_TOKEN: "own-token", FRIEND: "friend-token" };
const done = [await w.start({ repo: "e/f", workflow: "w.yml", secret: "FRIEND" }, env, send),
              await w.start({ repo: "a/b", workflow: "w.yml", secret: "GITHUB_TOKEN" }, env, send)];
const fail = async (job, send) => { try { await w.start(job, env, send); return null; } catch (e) { return e.message; } };
const missing = await fail({ repo: "x/y", workflow: "w.yml", secret: "NOPE" }, send);
const refused = await fail({ repo: "e/f", workflow: "w.yml", secret: "FRIEND" }, async () => ({ ok: false, status: 401 }));
out({ calls, done, missing, refused });
""")
    assert [c["auth"] for c in got["calls"]] == ["Bearer friend-token", "Bearer own-token"]   # nothing sent without a token
    assert got["calls"][0]["url"] == "https://api.github.com/repos/e/f/actions/workflows/w.yml/dispatches"
    assert json.loads(got["calls"][0]["body"]) == {"ref": "main"}
    assert got["done"] == ["e/f w.yml: started", "a/b w.yml: started"]
    assert "no secret named NOPE" in got["missing"]
    assert "401" in got["refused"] and "FRIEND" in got["refused"] and "friend-token" not in got["refused"]


def test_one_target_that_fails_does_not_hold_back_the_others():
    got = node("""
const seen = [], logs = [];
globalThis.fetch = async (url, init) => { seen.push([url.split("/")[5], init.headers.Authorization]); return { ok: true, status: 204 }; };
console.log = (...a) => logs.push(a.join(" "));
const env = { TARGETS: "a/b:w.yml e/f:w.yml@FRIEND g/h:w.yml@GONE", GITHUB_TOKEN: "own", FRIEND: "fr" };
let thrown = null;
try { await w.default.scheduled({ scheduledTime: Date.UTC(2026, 11, 1, 10, 30) }, env, {}); } catch (e) { thrown = e.message; }
out({ seen, logs, thrown });
""")
    assert got["seen"] == [["b", "Bearer own"], ["f", "Bearer fr"]]
    assert "FAILED g/h w.yml: the timer has no secret named GONE" in got["logs"]
    assert got["thrown"] == "some workflows were not started"
    assert not any("own" in line.split(":")[0] or " fr" in line for line in got["logs"])   # no token is ever logged


def test_the_template_wakes_on_the_tick():
    toml = (WORKER.parent / "wrangler.toml").read_text()
    assert 'crons = ["*/30 * * * *"]' in toml
