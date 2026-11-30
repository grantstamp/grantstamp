# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Grantstamp Authors
"""Each upload logs what it commits to, and the registry can open any one leaf of it later (0.7)."""

import pytest

from conftest import FakeVerifier, make_client
from grantstamp.commit import FILE, OpeningError, check_opening, feature_value
from grantstamp.crypto import generate_key
from grantstamp.fingerprint import fingerprint

try:
    from fastapi.testclient import TestClient
    from grantstamp_server.app import create_app
    from grantstamp_server.config import Settings
    from grantstamp_server.store import LAYER_NAMES, private_subject
except ImportError:  # pragma: no cover
    create_app = None


def app_at(path):
    if create_app is None:
        pytest.skip("grantstamp-server not installed")
    verifier = FakeVerifier()
    app = create_app(Settings(db_url=f"sqlite:///{path}/registry.db", public_url="http://testserver", dev=True,
                              require_identity=False), verifier=verifier)
    return app, TestClient(app), verifier


def owner_on(http, verifier):
    client = make_client({"http": http}, generate_key())
    oid = client.create_owner("Starfall Studio", "legal@starfall.example", "https://starfall.example")["owner"]["id"]
    verifier.ok["starfall.example"] = client.add_domain(oid, "starfall.example")["challenge"]
    client.verify_domain(oid, "starfall.example")
    return client


def two_files(tmp_path, tag):
    d = tmp_path / tag
    d.mkdir()
    (d / "a.txt").write_bytes((tag + " first file ").encode() * 3000)
    (d / "b.txt").write_bytes((tag + " second file ").encode() * 3000)
    return fingerprint(d)


def entries(store, kind):
    log = [e for e in store.log_entries(0, 5000) if e["kind"] == kind]
    openings = store.openings_for([e["seq"] for e in log])
    return [(e, openings[str(e["seq"])]) for e in log]


def opens_everything(store, seq, sid, logged):
    """Every leaf the registry holds for the upload opens against what the log holds, and nothing else does."""
    upload = store.upload_commitment(seq, sid)
    assert upload is not None and upload.logged() == logged
    row = store.db.one("SELECT files FROM upload_commits WHERE seq = ? AND stamp_id = ?", (seq, sid))
    import json
    for i, fid in enumerate(json.loads(row["files"])):
        sha = store.db.one("SELECT sha256 FROM files WHERE id = ?", (fid,))["sha256"]
        assert check_opening(upload.open(i, FILE, sha), logged)[:3] == (i, FILE, sha)
        feats = store.db.query("SELECT layer, h FROM feats WHERE file_id = ? LIMIT 5", (fid,))
        assert feats
        for f in feats:
            layer, value = LAYER_NAMES[f["layer"]], feature_value(f["h"])
            assert check_opening(upload.open(i, layer, value), logged)[:3] == (i, layer, value)
    with pytest.raises(OpeningError):
        upload.open(0, FILE, "0" * 64)
    return upload


def test_each_upload_logs_its_own_commitment(tmp_path, monkeypatch):
    import grantstamp.client as client_mod
    monkeypatch.setattr(client_mod, "UPLOAD_MAX_FILES", 1)          # two files: a registration and one more upload
    app, http, verifier = app_at(tmp_path)
    store = app.state.store
    sid = owner_on(http, verifier).register(two_files(tmp_path, "game"), title="Starfall", version="1",
                                            policy={"preset": "standard", "contact": "legal@starfall.example"})["stamp"]["id"]
    [(reg, reg_payload)] = entries(store, "stamp.registered")
    [(more, more_payload)] = entries(store, "stamp.files")
    for e, payload in ((reg, reg_payload), (more, more_payload)):
        assert set(payload["commit"]) == {"root", "parts"}
        upload = opens_everything(store, e["seq"], sid, payload["commit"])
        assert upload.parts >= 2                                     # the file's own hash, and its features
    assert reg_payload["commit"]["root"] != more_payload["commit"]["root"]
    assert not entries(store, "stamp.roots")                         # nothing from before 0.7 here


def test_stamps_from_before_get_their_roots_in_one_entry(tmp_path):
    app, http, verifier = app_at(tmp_path)
    client = owner_on(http, verifier)
    policy = {"preset": "standard", "contact": "legal@starfall.example"}
    shown = client.register(two_files(tmp_path, "shown"), title="Shown", version="1", policy=policy)["stamp"]["id"]
    hidden = client.register(two_files(tmp_path, "hidden"), title="Hidden", version="1", policy=policy,
                             listed=False)["stamp"]["id"]
    app.state.store.db.execute("DELETE FROM upload_commits")         # as a registry before 0.7 kept none
    app, http, _ = app_at(tmp_path)                                  # the upgrade: a restart on the same database
    store = app.state.store
    [(roots, payload)] = entries(store, "stamp.roots")
    assert roots["subject"] == "registry"
    named = {s["stamp"]: s for s in payload["stamps"]}
    assert set(named) == {shown, private_subject(hidden)}            # an unlisted stamp is not named in the log
    for sid, key in ((shown, shown), (hidden, private_subject(hidden))):
        opens_everything(store, roots["seq"], sid, {k: named[key][k] for k in ("root", "parts")})
    app_at(tmp_path)                                                 # a second restart adds nothing
    assert len(entries(store, "stamp.roots")) == 1


def test_a_purged_upload_can_no_longer_be_opened(tmp_path):
    app, http, verifier = app_at(tmp_path)
    store = app.state.store
    sid = owner_on(http, verifier).register(two_files(tmp_path, "gone"), title="Gone", version="1",
                                            policy={"preset": "standard", "contact": "legal@starfall.example"})["stamp"]["id"]
    [(reg, _)] = entries(store, "stamp.registered")
    assert store.upload_commitment(reg["seq"], sid) is not None
    store.purge_files(sid)                                           # the fingerprints go, the log entry stays
    assert store.upload_commitment(reg["seq"], sid) is None
