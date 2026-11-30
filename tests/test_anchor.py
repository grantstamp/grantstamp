# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Grantstamp Authors
"""Hourly anchors: cosigned checkpoints kept for good and timestamped in Bitcoin, checked by anyone."""

import base64
import json
import sys
import types

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient

from conftest import FakeVerifier, make_client
from grantstamp import anchor, mirror, note, witness
from grantstamp.crypto import generate_key, private_key_to_pem

try:
    from grantstamp_server.app import create_app
    from grantstamp_server.config import Settings
except ImportError:  # pragma: no cover
    create_app = None

pytestmark = pytest.mark.skipif(create_app is None, reason="grantstamp-server not installed")

HOUR = 3600


def fake_ots(folder):
    """A stand-in for the OpenTimestamps client: stamp writes a pending proof, upgrade completes it
    once a file named "confirm" sits next to the script, info prints the proof."""
    script = folder / "ots"
    script.write_text(f"""#!{sys.executable}
import pathlib, sys
cmd, f = sys.argv[1], pathlib.Path(sys.argv[2])
here = pathlib.Path(__file__).parent
if cmd == "stamp":
    if (here / "down").exists():
        sys.exit("calendars unreachable")
    pathlib.Path(str(f) + ".ots").write_text("verify PendingAttestation('https://calendar.example')\\n")
elif cmd == "upgrade" and (here / "confirm").exists():
    f.write_text("verify BitcoinBlockHeaderAttestation(900123)\\n")
    pathlib.Path(str(f) + ".bak").write_text("old")
elif cmd == "info":
    print(f.read_text())
""")
    script.chmod(0o755)
    return script


@pytest.fixture()
def log(tmp_path):
    pem = private_key_to_pem(generate_key()).decode()
    text, vkey = witness.new_key("github.com/x/witness")
    s = Settings(db_url=f"sqlite:///{tmp_path}/reg.db", public_url="http://testserver", dev=True,
                 require_identity=False, registry_key_pem=pem, witness_policy=f"witness G {vkey}; quorum G")
    app = create_app(s, verifier=FakeVerifier())
    app.state.log_tree.push_client = None
    reg = {"app": app, "http": TestClient(app), "settings": s}
    policy = note.Policy.parse(reg["http"].get("/v1/log/policy").text)
    state = witness.State(tmp_path / "w.json")
    signer = witness.load_signer(text)

    def grow(name):
        make_client(reg, generate_key()).create_owner(name, f"{name.lower()}@example.org", None)
        witness.cosign_once("http://testserver", policy.logs, state, signer, http=reg["http"])

    return {"reg": reg, "policy": policy, "grow": grow}


def tree_of(log):
    return mirror.open_log(mirror.Source("http://testserver/log", http=log["reg"]["http"]), log["policy"]).tree


def test_quorum_time_is_when_enough_witnesses_had_cosigned():
    k = [witness.new_key(f"w{i}.example/w")[1] for i in range(3)]
    every = note.Policy.parse(f"witness A {k[0]}\nwitness B {k[1]}\ngroup both all A B\nquorum both\n")
    either = note.Policy.parse(f"witness A {k[0]}\nwitness B {k[1]}\ngroup one any A B\nquorum one\n")
    assert anchor.quorum_time({"A": 100, "B": 200}, every) == 200
    assert anchor.quorum_time({"A": 100, "B": 200}, either) == 100
    assert anchor.quorum_time({"A": 100}, every) is None
    assert anchor.quorum_time({}, note.Policy.parse(f"witness A {k[0]}\nquorum none\n")) is None


def test_an_anchor_an_hour_when_the_log_grew_and_bitcoin_completes_it(log, tmp_path):
    ots, folder, t0 = fake_ots(tmp_path), tmp_path / "anchors", 2_000_000_000
    http = log["reg"]["http"]
    log["grow"]("One")
    first = anchor.run("http://testserver", folder, log["policy"], ots=str(ots), http=http, now=t0)
    index = json.loads((folder / "index.json").read_text())
    size = index["anchors"][0]["size"]
    assert first["anchored"] == size and index["log"] == "testserver/log"
    a = index["anchors"][0]
    assert a["bitcoin"] is None and a["witnessed"] is not None and (folder / f"{size}.checkpoint.ots").is_file()
    assert note.verify_checkpoint((folder / a["file"]).read_text(), log["policy"]).checkpoint.size == size

    assert anchor.run("http://testserver", folder, log["policy"], ots=str(ots), http=http, now=t0 + 600) == {"due": False}
    same = anchor.run("http://testserver", folder, log["policy"], ots=str(ots), http=http, now=t0 + HOUR)
    assert same["anchored"] is None                                   # nothing new: no second anchor
    log["grow"]("Two")
    (tmp_path / "confirm").write_text("")                             # Bitcoin confirms the first timestamp
    later = anchor.run("http://testserver", folder, log["policy"], ots=str(ots), http=http, now=t0 + 2 * HOUR)
    index = json.loads((folder / "index.json").read_text())
    assert later["anchored"] > size and len(index["anchors"]) == 2
    assert index["anchors"][0]["bitcoin"] == 900123 and not list(folder.glob("*.bak"))
    assert anchor.covering(index, size) == (index["anchors"][0], None)
    assert anchor.covering(index, size + 1) == (index["anchors"][1], index["anchors"][0])


def test_nothing_is_anchored_without_the_witness_quorum_or_after_a_shrink(log, tmp_path):
    ots, folder = fake_ots(tmp_path), tmp_path / "anchors"
    http = log["reg"]["http"]
    make_client(log["reg"], generate_key()).create_owner("Unwitnessed", "u@example.org", None)
    with pytest.raises(anchor.AnchorError, match="not enough witnesses"):
        anchor.run("http://testserver", folder, log["policy"], ots=str(ots), http=http, force=True)
    assert not (folder / "index.json").exists()
    log["grow"]("One")
    anchor.run("http://testserver", folder, log["policy"], ots=str(ots), http=http, force=True)
    index = json.loads((folder / "index.json").read_text())
    index["anchors"][0]["size"] += 10                                 # as if the log once was longer
    (folder / "index.json").write_text(json.dumps(index))
    with pytest.raises(anchor.AnchorError, match="fewer than"):
        anchor.run("http://testserver", folder, log["policy"], ots=str(ots), http=http, force=True)


def test_anyone_can_check_the_anchors_against_the_current_log(log, tmp_path):
    ots, folder, t0 = fake_ots(tmp_path), tmp_path / "anchors", 2_000_000_000
    http = log["reg"]["http"]
    for i, name in enumerate(("One", "Two", "Three")):
        log["grow"](name)
        anchor.run("http://testserver", folder, log["policy"], ots=str(ots), http=http, now=t0 + i * HOUR)
    fetch = lambda p: (folder / p).read_bytes()  # noqa: E731
    rep = anchor.check(fetch, log["policy"], tree_of(log))
    assert rep["anchors"] == 3 and rep["pending"] == 3 and not rep["problems"]

    index = json.loads((folder / "index.json").read_text())
    index["anchors"][1]["root"] = base64.b64encode(b"\0" * 32).decode()          # an index that lies
    first = index["anchors"][0]
    forged = note.sign_note(note.Checkpoint.parse(note.split_note((folder / first["file"]).read_text())[0]).text,
                            note.Signer("testserver/log", note.SIG_ED25519, Ed25519PrivateKey.generate()))
    (folder / first["file"]).write_text(forged)                                   # a checkpoint someone else signed
    (folder / "index.json").write_text(json.dumps(index))
    rep = anchor.check(fetch, log["policy"], tree_of(log))
    assert rep["anchors"] == 1 and len(rep["problems"]) == 2


def test_the_ots_output_names_the_block():
    assert anchor.bitcoin_height("verify PendingAttestation('https://a.example')") is None
    assert anchor.bitcoin_height("x\nverify BitcoinBlockHeaderAttestation(900200)\n"
                                 "verify BitcoinBlockHeaderAttestation(900123)\n") == 900123


def test_a_checkpoint_is_kept_when_the_calendars_are_down_and_a_fork_is_refused(log, tmp_path):
    ots, folder, t0 = fake_ots(tmp_path), tmp_path / "anchors", 2_000_000_000
    http = log["reg"]["http"]
    log["grow"]("One")
    (tmp_path / "down").write_text("")
    first = anchor.run("http://testserver", folder, log["policy"], ots=str(ots), http=http, now=t0)
    size = first["anchored"]
    assert first["not_stamped"] == [size] and (folder / f"{size}.checkpoint").is_file()
    (tmp_path / "down").unlink()
    later = anchor.run("http://testserver", folder, log["policy"], ots=str(ots), http=http, now=t0 + HOUR)
    assert later["not_stamped"] == [] and (folder / f"{size}.checkpoint.ots").is_file()

    index = json.loads((folder / "index.json").read_text())
    index["anchors"][-1]["root"] = base64.b64encode(b"\1" * 32).decode()     # as if another history was anchored
    (folder / "index.json").write_text(json.dumps(index))
    with pytest.raises(anchor.AnchorError, match="FORK"):
        anchor.run("http://testserver", folder, log["policy"], ots=str(ots), http=http, force=True)
    log["grow"]("Two")                  # a longer log must extend the anchored one, not merely be longer
    with pytest.raises(anchor.AnchorError, match="does not extend"):
        anchor.run("http://testserver", folder, log["policy"], ots=str(ots), http=http, force=True)
    assert len(json.loads((folder / "index.json").read_text())["anchors"]) == 1


def test_the_job_is_told_apart_due_not_due_and_broken(tmp_path, monkeypatch):
    from grantstamp import cli

    folder = tmp_path / "anchors"

    def check_due():
        with pytest.raises(SystemExit) as e:
            cli.main(["anchor", "http://testserver", "--dir", str(folder), "--check-due"])
        return e.value.code

    assert check_due() == 0                                           # nothing anchored yet: due
    folder.mkdir()
    (folder / "index.json").write_text(json.dumps({"log": "x", "checked": 2_000_000_000, "anchors": [
        {"size": 1, "root": "", "file": "1.checkpoint", "saved": 2_000_000_000, "bitcoin": None}]}))
    monkeypatch.setattr(cli, "time", types.SimpleNamespace(time=lambda: 2_000_000_000 + 600))
    assert check_due() == 3                                           # anchored ten minutes ago: not due
    (folder / "index.json").write_text("{not json")
    with pytest.raises(ValueError):                                   # broken: fails, never reads as "not due"
        cli.main(["anchor", "http://testserver", "--dir", str(folder), "--check-due"])
