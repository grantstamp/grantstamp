# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Grantstamp Authors
"""Each upload logs what it commits to, and the registry can open any one leaf of it later (0.7)."""

import json

import pytest

from conftest import FakeVerifier, make_client
from grantstamp.commit import FILE, IMAGE, OpeningError, check_opening, check_openings, feature_value
from grantstamp.crypto import generate_key
from grantstamp.fingerprint import fingerprint

try:
    from fastapi.testclient import TestClient
    from grantstamp_server.app import create_app
    from grantstamp_server.config import Settings
    from grantstamp_server.store import LAYER_NAMES, private_subject
except ImportError:  # pragma: no cover
    create_app = None

POLICY = {"preset": "standard", "contact": "legal@starfall.example"}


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


def two_files(tmp_path, tag, image=False):
    d = tmp_path / tag
    d.mkdir()
    (d / "a.txt").write_bytes((tag + " first file ").encode() * 3000)
    (d / "b.txt").write_bytes((tag + " second file ").encode() * 3000)
    if image:
        from PIL import Image
        Image.radial_gradient("L").resize((64, 64)).save(d / "c.png")
    return fingerprint(d)


def entries(store, kind):
    log = [e for e in store.log_entries(0, 5000) if e["kind"] == kind]
    kept = {r["seq"]: json.loads(r["payload"]) for r in store.db.query("SELECT seq, payload FROM log_openings")}
    return [(e, kept[e["seq"]]) for e in log]


def opens_everything(store, seq, sid, logged):
    """Every leaf the registry holds for the upload opens against what the log holds, and nothing else does."""
    upload = store.upload_commitment(seq, sid)
    assert upload is not None and upload.logged() == logged
    row = store.db.one("SELECT files FROM upload_commits WHERE seq = ? AND stamp_id = ?", (seq, sid))
    shown = []
    for i, fid in enumerate(json.loads(row["files"])):
        f = store.db.one("SELECT sha256, dhash FROM files WHERE id = ?", (fid,))
        shown.append(upload.open(i, FILE, f["sha256"]))
        if f["dhash"]:
            shown.append(upload.open(i, IMAGE, f["dhash"].lower()))
        feats = store.db.query("SELECT layer, h FROM feats WHERE file_id = ?", (fid,))
        assert feats
        shown += [upload.open(i, LAYER_NAMES[x["layer"]], feature_value(x["h"])) for x in feats[:6] + feats[-6:]]
    for got in check_openings(shown, logged):                           # all at once: one part each, under the caps
        assert got["layer"] in (FILE, IMAGE) or got["meta"] or got["layer"] == "dhash"
    with pytest.raises(OpeningError):
        upload.open(0, FILE, "0" * 64)
    return upload


def test_each_upload_logs_its_own_commitment(tmp_path, monkeypatch):
    import grantstamp.client as client_mod
    monkeypatch.setattr(client_mod, "UPLOAD_MAX_FILES", 1)          # each file its own upload
    app, http, verifier = app_at(tmp_path)
    store = app.state.store
    sid = owner_on(http, verifier).register(two_files(tmp_path, "game", image=True), title="Starfall", version="1",
                                            policy=POLICY)["stamp"]["id"]
    [(reg, reg_payload)] = entries(store, "stamp.registered")
    more = entries(store, "stamp.files")
    assert len(more) == 2
    for e, payload in [(reg, reg_payload), *more]:
        assert set(payload["commit"]) == {"root", "parts"}
        opens_everything(store, e["seq"], sid, payload["commit"])
    image = [f for f in store.db.query("SELECT dhash FROM files WHERE stamp_id = ?", (sid,)) if f["dhash"]]
    assert image                                                       # the image's whole hash went in too
    assert store.db.one("SELECT COUNT(*) AS n FROM files WHERE commit_seq IS NULL")["n"] == 0
    assert store.commit_old_uploads() == []                            # nothing left without a commitment


def test_files_from_before_get_their_roots_one_stamp_at_a_time(tmp_path):
    app, http, verifier = app_at(tmp_path)
    store = app.state.store
    client = owner_on(http, verifier)
    shown = client.register(two_files(tmp_path, "shown"), title="Shown", version="1", policy=POLICY)["stamp"]["id"]
    hidden = client.register(two_files(tmp_path, "hidden"), title="Hidden", version="1", policy=POLICY,
                             listed=False)["stamp"]["id"]
    store.db.execute("DELETE FROM upload_commits")                     # as a registry before 0.7 kept none
    store.db.execute("UPDATE files SET commit_seq = NULL")
    made = store.commit_old_uploads()
    assert {e["subject"] for e in made} == {shown, private_subject(hidden)}   # an unlisted stamp is not named
    for e, payload in entries(store, "stamp.roots"):
        sid = shown if e["subject"] == shown else hidden
        opens_everything(store, e["seq"], sid, payload["commit"])
        assert any(x["seq"] == e["seq"] for x in store.log_for(sid))   # the stamp's own log finds its roots
    assert store.commit_old_uploads() == []                            # a second run adds nothing


def test_only_the_files_without_a_commitment_get_one(tmp_path):
    """A stamp moved in, or one that got files later, may have some files covered and some not."""
    app, http, verifier = app_at(tmp_path)
    store = app.state.store
    sid = owner_on(http, verifier).register(two_files(tmp_path, "mixed"), title="Mixed", version="1",
                                            policy=POLICY)["stamp"]["id"]
    last = store.db.one("SELECT MAX(id) AS id FROM files WHERE stamp_id = ?", (sid,))["id"]
    store.db.execute("UPDATE files SET commit_seq = NULL WHERE id = ?", (last,))
    [entry] = store.commit_old_uploads()
    row = store.db.one("SELECT files FROM upload_commits WHERE seq = ?", (entry["seq"],))
    assert json.loads(row["files"]) == [last]
    [(_, payload)] = entries(store, "stamp.roots")
    opens_everything(store, entry["seq"], sid, payload["commit"])


def test_a_purge_takes_the_seeds_with_the_fingerprints(tmp_path):
    app, http, verifier = app_at(tmp_path)
    store = app.state.store
    sid = owner_on(http, verifier).register(two_files(tmp_path, "gone"), title="Gone", version="1",
                                            policy=POLICY)["stamp"]["id"]
    [(reg, _)] = entries(store, "stamp.registered")
    assert store.upload_commitment(reg["seq"], sid) is not None
    store.purge_files(sid)                                             # the fingerprints go, the log entry stays
    assert store.upload_commitment(reg["seq"], sid) is None
    assert store.db.one("SELECT COUNT(*) AS n FROM upload_commits WHERE stamp_id = ?", (sid,))["n"] == 0


def test_an_upload_over_the_cap_is_refused(tmp_path):
    from grantstamp.commit import MAX_LEAVES
    from grantstamp.client import RegistryError
    app, http, verifier = app_at(tmp_path)
    bundle = two_files(tmp_path, "big")
    bundle["files"][0]["chunks"] = {"s": 1, "h": [feature_value(x) for x in range(1, MAX_LEAVES + 2)]}
    with pytest.raises(RegistryError, match="at most"):
        owner_on(http, verifier).register(bundle, title="Big", version="1", policy=POLICY)
