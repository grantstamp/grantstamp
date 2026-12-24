# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Grantstamp Authors
"""Openings in the map (0.7, docs/design/0.7-sealed-map.md, Openings): what a check matched in a registered file
opens under the commitment its upload logged, from hosts alone, and nothing else does."""

import hashlib
import json
import shutil
import time

import pytest
from fastapi.testclient import TestClient

from conftest import FakeVerifier, make_client
from grantstamp import checkmap, commit, mirror, note, sealmap, tlog
from grantstamp.crypto import generate_key
from grantstamp.fingerprint import REF_CAP, Options, fingerprint

try:
    from grantstamp_server import nodemap
    from grantstamp_server.app import create_app
    from grantstamp_server.config import Settings
    from grantstamp_server.nodecheck import check as node_check
except ImportError:  # pragma: no cover
    create_app = None

pytestmark = pytest.mark.skipif(create_app is None, reason="grantstamp-server not installed")
POLICY = {"preset": "standard", "contact": "licensing@starfall.example"}


@pytest.fixture()
def reg(tmp_path):
    settings = Settings(db_url=f"sqlite:///{tmp_path}/r.db", public_url="http://testserver", dev=True,
                        require_identity=False, map_enabled=True, map_dir=str(tmp_path / "maps"),
                        limits={"anonymous": 600, "registered": 600, "trusted": 6000, "owner": 600, "dispute": 5})
    app = create_app(settings, verifier=FakeVerifier())
    r = {"app": app, "http": TestClient(app), "maps": app.state.maps, "tmp": tmp_path}
    c = make_client(r, generate_key())
    oid = c.create_owner("Starfall Studio", "legal@starfall.example", "https://starfall.example")["owner"]["id"]
    r.update(owner={"client": c, "id": oid})
    return r


def register(r, builds, name="release", title="Starfall Courier", listed=True):
    b = fingerprint(builds[name], Options(cap=REF_CAP))
    return r["owner"]["client"].register(b, title=title, version="0.9.4", policy=POLICY, listed=listed)["stamp"]


def pull(r, dest, **kw):
    policy = note.Policy.parse(r["http"].get("/v1/log/policy").text)
    return mirror.pull(mirror.Source("http://testserver/log", http=r["http"]), dest, policy,
                       registry="http://testserver", **kw)


def opens(r, bundle, hosts, places):
    http = r["http"]
    policy = note.Policy.parse(http.get("/v1/log/policy").text)
    return node_check(bundle, "port", registry="http://testserver", log=hosts if hosts.where[0] != "http://testserver"
                      else mirror.Source("http://testserver/log", http=http), hosts=hosts, policy=policy, http=http,
                      use_last_seen=False, openings=places)


def test_what_a_check_matched_opens_under_the_logged_commitment_from_a_mirror(reg, builds, tmp_path):
    listed = register(reg, builds)
    unlisted = register(reg, builds, "debug_O0", "Unlisted Build", listed=False)
    reg["maps"].refresh(force=True)
    dest = tmp_path / "mirror"
    rep = pull(reg, dest)
    assert rep["problems"] == [] and rep["payloads_missing"] == 0
    here = mirror.Source(str(dest))
    for name, stamp in (("release", listed), ("debug_O0", unlisted)):
        got = opens(reg, fingerprint(builds[name]), here, here)
        assert got["verdict"]["band"] == "exact"
        o = got["openings"]
        assert o["errors"] == {} and o["files"]
        subject = "sha256:" + hashlib.sha256(stamp["id"].encode()).hexdigest()
        own = [f for f in o["files"].values() if f["subject"] == subject]
        assert own and any(commit.FILE in {leaf["layer"] for leaf in f["leaves"]} for f in own)   # its exact hash
        assert all(f["stamp"] == (stamp["id"] if stamp["listed"] else None) for f in own)   # an alias is not named
        for f in o["files"].values():                    # and the features it shares with every file that opened
            assert {leaf["layer"] for leaf in f["leaves"]} - {commit.FILE}
            assert f["entry"] == f["upload"] + 1 == f["dates_from"] + 1 and len(f["leaves"]) > 10
    # the registry serves the same, for a check that reads it directly
    direct = opens(reg, fingerprint(builds["release"]), mirror.Source("http://testserver", http=reg["http"]),
                   mirror.Source("http://testserver", http=reg["http"]))
    assert direct["openings"]["errors"] == {} and direct["openings"]["files"]


def test_a_feature_the_check_did_not_hold_opens_nothing(reg, builds, tmp_path):
    """A check opens only what it matched itself: a near copy opens its shared features, never the rest."""
    register(reg, builds)
    reg["maps"].refresh(force=True)
    dest = tmp_path / "mirror"
    pull(reg, dest)
    here = mirror.Source(str(dest))
    full = opens(reg, fingerprint(builds["release"]), here, here)["openings"]["files"]
    near = opens(reg, fingerprint(builds["size_Os"]), here, here)["openings"]["files"]
    if near:   # a near copy opens fewer leaves, and never the file's own hash
        n_full = {h: len(f["leaves"]) for h, f in full.items()}
        for h, f in near.items():
            assert len(f["leaves"]) <= n_full.get(h, len(f["leaves"]))
            assert commit.FILE not in {leaf["layer"] for leaf in f["leaves"]}


def test_a_host_that_changes_opening_data_or_a_commitment_is_caught(reg, builds, tmp_path):
    register(reg, builds)
    reg["maps"].refresh(force=True)
    dest = tmp_path / "mirror"
    pull(reg, dest)
    notice = json.loads((dest / "map" / json.loads((dest / "map" / "latest.json").read_text())["generation"].__str__()
                         / "notice.json").read_text())
    bundle = fingerprint(builds["release"])

    # every opening file changed in one byte: no place serves it as the index lists it
    bad = tmp_path / "bad"
    shutil.copytree(dest, bad)
    for f in (bad / "map" / sealmap.OPEN_DIR / str(notice["epoch"])).iterdir():
        data = bytearray(f.read_bytes())
        data[-1] ^= 1
        f.write_bytes(bytes(data))
    got = opens(reg, bundle, mirror.Source(str(bad)), mirror.Source(str(bad)))
    assert got["verdict"]["band"] == "exact"                                # the check itself still answers
    assert not got["openings"]["files"] and all("opens with its key" in e for e in got["openings"]["errors"].values())
    # with a good place after it, the changed copies are passed over
    got = opens(reg, bundle, mirror.Source(str(bad), str(dest)), mirror.Source(str(dest)))
    assert got["openings"]["errors"] == {} and got["openings"]["files"]

    # a commitment changed in the payload files: its digest is not the log's
    worse = tmp_path / "worse"
    shutil.copytree(dest, worse)
    for f in (worse / "payloads").iterdir():
        held = json.loads(f.read_text())
        held = {k: ({**v, "commit": {**v["commit"], "root": "00" * 32}} if "commit" in v else v) for k, v in held.items()}
        f.write_text(json.dumps(held))
    got = opens(reg, bundle, mirror.Source(str(dest)), mirror.Source(str(worse)))
    assert not got["openings"]["files"] and all("payload" in e for e in got["openings"]["errors"].values())



def test_a_head_for_another_place_in_the_upload_opens_nothing(reg, builds, tmp_path, monkeypatch):
    """A registry that seals one file's head under another's key: the head names its own place in the upload."""
    two = fingerprint(builds["release"], Options(cap=REF_CAP))
    two["files"] += fingerprint(builds["size_Os"], Options(cap=REF_CAP))["files"]
    reg["owner"]["client"].register(two, title="Two files", version="1", policy=POLICY, listed=True)
    real = commit.Paged.file

    def shifted(self, i):
        head, pages = real(self, (i + 1) % self.count)
        return head, pages
    monkeypatch.setattr(commit.Paged, "file", shifted)
    reg["maps"].refresh(force=True)
    dest = tmp_path / "mirror"
    pull(reg, dest)
    here = mirror.Source(str(dest))
    got = opens(reg, fingerprint(builds["release"]), here, here)["openings"]
    assert not got["files"] and any("another file" in e for e in got["errors"].values())


def test_two_records_that_name_one_place_open_nothing():
    """A registry could copy one file's record under another stamp. Two records that name one place in one
    upload are refused before anything is read."""
    up = {"log": b"\1" * 16, "entry": 9, "place": 0, "key": b"\2" * 32}
    rec = {"stamp": 0, "upload": up, "layers": {}}
    sealed = checkmap.Opened(holders={}, files={0: rec, 1: dict(rec, stamp=1)}, stamps={}, markers={})

    def never(*a):
        raise AssertionError("nothing is read")
    got = checkmap.open_leaves(checkmap.MapView(1, {"epoch": 1}, [], [], [], None, None), sealed,
                               {0: [("aa", "exact", "bb")], 1: [("aa", "exact", "bb")]}, never)
    assert not got["files"] and all("same place" in e for e in got["errors"].values()) and len(got["errors"]) == 2


def test_opening_data_keeps_its_names_within_a_week_and_changes_them_every_week(reg, builds, monkeypatch, tmp_path):
    register(reg, builds)
    first = reg["maps"].refresh(force=True)
    week = lambda n: reg["tmp"] / "maps" / sealmap.OPEN_DIR / str(n["epoch"])   # noqa: E731
    names = sorted(p.name for p in week(first).iterdir())
    register(reg, builds, "debug_O0", "Second")                       # a new generation in the same week
    second = reg["maps"].refresh(force=True)
    assert second["epoch"] == first["epoch"] and set(names) < {p.name for p in week(second).iterdir()}
    later = nodemap.epoch_of() + 1
    monkeypatch.setattr(nodemap, "epoch_of", lambda ts=None: later)
    third = reg["maps"].refresh(force=True)
    assert third["epoch"] == later and not set(names) & {p.name for p in week(third).iterdir()}
    register(reg, builds, "size_Os", "Third")
    reg["maps"].refresh(force=True)                                    # the generations of the first week are gone
    assert not week(first).exists() and week(third).is_dir()


def test_a_restart_writes_the_same_opening_data_again(reg, builds):
    register(reg, builds)
    notice = reg["maps"].refresh(force=True)
    base = reg["tmp"] / "maps"
    before = {p.name: p.read_bytes() for p in (base / sealmap.OPEN_DIR / str(notice["epoch"])).iterdir()}
    shutil.rmtree(base)                                                # a host without a disk of its own
    assert reg["maps"].restore() is not None
    after = {p.name: p.read_bytes() for p in (base / sealmap.OPEN_DIR / str(notice["epoch"])).iterdir()}
    assert after == before


def test_each_upload_logs_its_commitment_in_an_entry_of_its_own(reg, builds):
    stamp = register(reg, builds, listed=False)
    got = reg["http"].get("/v1/log/commits").json()["commits"]
    assert len(got) == 1 and got[0]["kind"] == "stamp.commit" and got[0]["subject"].startswith("sha256:")
    payload = got[0]["payload"]
    assert sorted(payload) == ["commit", "upload"] and sorted(payload["commit"]) == ["parts", "root"]
    assert "Unlisted" not in json.dumps(got) and stamp["id"] not in json.dumps(got)   # no title, no id
    store = reg["app"].state.store
    row = store.db.one("SELECT seq, entry FROM upload_commits")
    assert row["entry"] == got[0]["seq"] and row["seq"] == payload["upload"]


def test_uploads_from_before_0_7_get_their_commitment_in_an_entry_of_their_own(reg, builds, tmp_path):
    """Listed stamps' uploads only: an unlisted stamp's count of files was never public."""
    listed = register(reg, builds)
    unlisted = register(reg, builds, "debug_O0", "Unlisted Build", listed=False)
    store = reg["app"].state.store
    store.db.execute("UPDATE upload_commits SET entry = NULL")        # as 0.6.4 to 0.6.10 left them
    n = len(reg["http"].get("/v1/log/commits").json()["commits"])
    made = store.commit_old_uploads()
    assert len(made) == 1 and made[0]["kind"] == "stamp.commit" and made[0]["subject"] == listed["id"]
    rows = {r["stamp_id"]: r["entry"] for r in store.db.query("SELECT stamp_id, entry FROM upload_commits")}
    assert rows == {listed["id"]: made[0]["seq"], unlisted["id"]: None}
    assert store.commit_old_uploads() == [] and len(reg["http"].get("/v1/log/commits").json()["commits"]) == n + 1
    # it dates from its own entry, not the upload's
    reg["maps"].refresh(force=True)
    dest = tmp_path / "mirror"
    pull(reg, dest)
    here = mirror.Source(str(dest))
    files = opens(reg, fingerprint(builds["release"]), here, here)["openings"]["files"]
    mine = [f for f in files.values() if f["stamp"] == listed["id"]]
    assert mine and all(f["dates_from"] == f["entry"] == made[0]["seq"] > f["upload"] + 1 for f in mine)
    theirs = opens(reg, fingerprint(builds["debug_O0"]), here, here)["openings"]
    assert not [f for f in theirs["files"].values() if f["upload"] == rows[listed["id"]]] and theirs["errors"]


def test_openings_hold_when_a_stamp_is_listed_or_unlisted_later(reg, builds, tmp_path):
    """The log names an unlisted stamp by the hash of its id, so a stamp's entries name it two ways once its
    listing changes. Both are the same stamp (found in review)."""
    a = register(reg, builds)
    b = register(reg, builds, "debug_O0", "Unlisted Build", listed=False)
    c = reg["owner"]["client"]
    c.set_listing(a["id"], False) if hasattr(c, "set_listing") else reg["app"].state.store.db.execute(
        "UPDATE stamps SET listed = 0 WHERE id = ?", (a["id"],))
    store = reg["app"].state.store
    store.db.execute("UPDATE stamps SET listed = 1 WHERE id = ?", (b["id"],))
    store.db.execute("UPDATE upload_commits SET entry = NULL WHERE stamp_id = ?", (b["id"],))
    made = store.commit_old_uploads()   # logged under the plain id now, while its upload's entry names the hash
    assert len(made) == 1 and made[0]["subject"] == b["id"]
    reg["maps"].refresh(force=True)
    dest = tmp_path / "mirror"
    pull(reg, dest)
    here = mirror.Source(str(dest))
    for name, stamp in (("release", a), ("debug_O0", b)):
        o = opens(reg, fingerprint(builds[name]), here, here)["openings"]
        subject = "sha256:" + hashlib.sha256(stamp["id"].encode()).hexdigest()
        assert [f for f in o["files"].values() if f["subject"] == subject], (name, o["errors"])


def test_a_record_that_names_a_commitment_of_another_stamp_or_no_upload_opens_nothing(reg, builds, tmp_path):
    """A registry could log a commitment entry that repeats one upload's root under another stamp, or names an
    entry that is no upload, and seal records that point there. The verifier checks both entries' kinds and
    subjects against the signed log."""
    first = register(reg, builds)
    other = register(reg, builds, "debug_O0", "Another")
    store = reg["app"].state.store
    mine = store.db.one("SELECT seq, root, parts FROM upload_commits WHERE stamp_id = ?", (first["id"],))
    theirs = store.db.one("SELECT seq FROM upload_commits WHERE stamp_id = ?", (other["id"],))
    bundle = fingerprint(builds["release"])
    cases = {
        "another stamp": store.log_append("stamp.commit", other["id"], {
            "commit": {"root": mine["root"], "parts": int(mine["parts"])}, "upload": int(theirs["seq"])}),
        "no upload": store.log_append("stamp.commit", first["id"], {
            "commit": {"root": mine["root"], "parts": int(mine["parts"])},
            "upload": int(store.db.one("SELECT MIN(seq) AS s FROM log")["s"])}),
    }
    for why, entry in cases.items():
        store.db.execute("UPDATE upload_commits SET entry = ? WHERE stamp_id = ?", (entry["seq"], first["id"]))
        reg["maps"].refresh(force=True)
        dest = tmp_path / why.replace(" ", "-")
        pull(reg, dest)
        here = mirror.Source(str(dest))
        got = opens(reg, bundle, here, here)["openings"]
        theirs_ok = [f for f in got["files"].values() if f["stamp"] == first["id"]]
        assert not theirs_ok, why
        assert any(("another stamp" in e) or ("no upload of the same stamp" in e) for e in got["errors"].values()), why


def test_the_token_service_answers_for_an_earlier_week_blinded_and_a_few_at_a_time(reg, builds):
    """An order proof dates an upload from the first map that held it, so it needs tokens for that map's week and
    key (0.7). The service gives them for blinded features only, at most MAX_EARLIER in a call, each at a higher
    price, and never for a week to come or a key it never had."""
    from grantstamp_server.nodemap import MAX_EARLIER, TokenKey

    register(reg, builds)
    reg["maps"].refresh(force=True)
    store, http = reg["app"].state.store, reg["http"]
    key = TokenKey(store, 1)
    now = nodemap.epoch_of()
    feats = {"exact": ["ab" * 32], "strings": ["%016x" % i for i in range(5)]}
    for week in (now - 3, now - 40):
        got = checkmap.ask_tokens("http://testserver", week, feats, http, token_key=key.public, key_generation=1)
        for layer, values in feats.items():
            want = key.tokens(week, layer, [checkmap.feature_bytes(layer, v) for v in values])
            assert got["tokens"][layer] == [t.hex() for t in want]
        assert got["epoch"] == week and got["key_generation"] == 1
    plain = http.post("/v1/tokens", json={"epoch": now - 3, **feats})
    assert plain.status_code == 400 and "blinded" in plain.text            # the service never sees them
    from grantstamp import maptokens, oprf

    one = oprf.blind([bytes(8)], maptokens.info("strings", now - 3), key.public).elements[0].hex()   # a real element
    elements = {"strings": [one]}
    assert http.post("/v1/tokens", json={"epoch": now - 3, "blinded": elements}).status_code == 200
    for body in ({"epoch": now + 1, "blinded": elements}, {"epoch": now - 3, "key_generation": 0, "blinded": elements},
                 {"epoch": now - 3, "key_generation": 2, "blinded": elements},
                 {"epoch": now - 3, "blinded": {"strings": [one] * (MAX_EARLIER + 1)}},
                 {"epoch": "now", "blinded": elements}, {"epoch": now - 3, "key_generation": True, "blinded": elements}):
        assert http.post("/v1/tokens", json=body).status_code == 400, body
    got = checkmap.ask_tokens("http://testserver", now, feats, http, token_key=key.public)   # this week, as before
    assert got["tokens"]["exact"] == [key.tokens(now, "exact", [bytes.fromhex("ab" * 32)])[0].hex()]
    reg["maps"].key.generation = 2                                    # the key rotated: the earlier key still answers
    newer = TokenKey(store, 2)
    old = checkmap.ask_tokens("http://testserver", now, {"exact": ["cd" * 32]}, http, token_key=key.public,
                              key_generation=1)
    assert old["tokens"]["exact"] == [key.tokens(now, "exact", [bytes.fromhex("cd" * 32)])[0].hex()]
    assert old["key_id"] == key.key_id() != newer.key_id()


def test_a_record_must_grade_with_the_numbers_its_upload_committed(reg, builds, tmp_path, monkeypatch):
    """A record that says a layer has more features than the upload committed would grade a match lower or
    higher than the commitment allows: the opening refuses it."""
    register(reg, builds)
    real = nodemap._rate_and_count
    monkeypatch.setattr(nodemap, "_rate_and_count", lambda r, n: (lambda s, k: (s, k + 1000 if k else k))(*real(r, n)))
    reg["maps"].refresh(force=True)
    dest = tmp_path / "mirror"
    pull(reg, dest)
    here = mirror.Source(str(dest))
    got = opens(reg, fingerprint(builds["release"]), here, here)["openings"]
    assert not got["files"] and any("other than its record's" in e for e in got["errors"].values())


def test_an_unlisted_stamps_roots_from_before_0_7_stay_private(reg, builds):
    """Files committed later, in a "stamp.roots" entry: for an unlisted stamp from before 0.7 its count of parts
    was never public, so the route leaves it out."""
    a = register(reg, builds)
    b = register(reg, builds, "debug_O0", "Unlisted Build", listed=False)
    store = reg["app"].state.store
    store.db.execute("DELETE FROM upload_commits")
    store.db.execute("UPDATE files SET commit_seq = NULL")            # as files from before 0.6.4
    made = {e["subject"]: e for e in store.commit_old_uploads()}
    shown = {c["seq"] for c in reg["http"].get("/v1/log/commits").json()["commits"]}
    assert made[a["id"]]["seq"] in shown and not [e for s, e in made.items() if s != a["id"] and e["seq"] in shown]
    assert b["id"] not in made                                         # its entry names it by the hash of its id


def test_a_notice_holds_roots_over_the_records_and_one_record_shows_by_a_path(reg, builds, tmp_path):
    """0.7: a notice holds RFC 6962 roots over the sealed records, so one record can be shown with a path, as an
    upload's first-map evidence will. A map whose notice gives other roots is refused."""
    register(reg, builds)
    register(reg, builds, "debug_O0", "Second", listed=False)
    notice = reg["maps"].refresh(force=True)
    gdir = reg["tmp"] / "maps" / str(notice["generation"])
    files = sealmap.decode_files((gdir / sealmap.FILE_DOC).read_bytes())
    stamps = sealmap.decode_stamps((gdir / sealmap.STAMP_DOC).read_bytes())
    roots = {k: bytes.fromhex(v) for k, v in notice["records"].items()}
    for records, root in ((files, roots["files_root"]), (stamps, roots["stamps_root"])):
        for h, sealed in enumerate(records):
            path = sealmap.record_path(records, h)
            assert sealmap.check_record(sealed, h, len(records), path, root)
            assert not sealmap.check_record(sealed[:-1] + bytes([sealed[-1] ^ 1]), h, len(records), path, root)
            assert not sealmap.check_record(sealed, (h + 1) % len(records), len(records), path, root) or len(records) == 1

    # a registry that logs a notice whose roots are not its records': a check refuses the map
    host = tmp_path / "host"
    shutil.copytree(gdir, host / "map" / str(notice["generation"] + 1))
    bad = {**notice, "generation": notice["generation"] + 1,
           "records": {**notice["records"], "files_root": "00" * 32}}
    (host / "map" / str(bad["generation"]) / "notice.json").write_bytes(json.dumps(bad).encode())
    (host / "map" / "latest.json").write_text(json.dumps({"generation": bad["generation"]}))
    reg["app"].state.store.log_append("map.generation", "map", bad)
    http = reg["http"]
    with pytest.raises(checkmap.MapError, match="roots over the records"):
        node_check(fingerprint(builds["release"]), "port", registry="http://testserver",
                   log=mirror.Source("http://testserver/log", http=http), hosts=mirror.Source(str(host)),
                   policy=note.Policy.parse(http.get("/v1/log/policy").text), http=http, use_last_seen=False)


def _first_map_world(reg, builds, listed=True):
    stamp = register(reg, builds, listed=listed)
    notice = reg["maps"].refresh(force=True)
    http = reg["http"]
    policy = note.Policy.parse(http.get("/v1/log/policy").text)
    opened = mirror.open_log(mirror.Source("http://testserver/log", http=http), policy)
    store = reg["app"].state.store
    row = store.db.one("SELECT seq, entry, files FROM upload_commits WHERE stamp_id = ?", (stamp["id"],))
    sha = fingerprint(builds["release"])["files"][0]["sha256"]
    fid = store.db.one("SELECT id FROM files WHERE stamp_id = ? AND sha256 = ?", (stamp["id"], sha))["id"]
    args = dict(stamp_id=stamp["id"], commit_entry=int(row["entry"]), place=json.loads(row["files"]).index(fid),
                token=checkmap.token_in("http://testserver", http))
    return stamp, notice, opened, sha, args


def _docs(reg, opened, after):
    return checkmap.first_map_docs(opened, mirror.Source("http://testserver", http=reg["http"]), after)


def test_a_listed_upload_gets_first_map_evidence_and_it_checks_from_that_map_alone(reg, builds):
    """docs/design/0.7-order-proofs.md: at the first sealed build that holds a listed upload, the registry writes
    evidence for its files' exact hashes with the generation's log entry, sealed under each hash's output, so
    only someone who holds the file finds and opens it."""
    stamp, notice, opened, sha, args = _first_map_world(reg, builds)
    docs = list(_docs(reg, opened, args["commit_entry"]))
    with_it = [(m, d) for m, d in docs if args["commit_entry"] in d["uploads"]]
    assert len(with_it) == 1
    m, doc = with_it[0]
    assert doc["notice"] == notice and doc["blobs"] and m > args["commit_entry"]
    assert sha not in json.dumps(doc) and stamp["id"] not in json.dumps(doc)       # sealed: nothing to read
    got = checkmap.check_first_map(doc, opened, sha, **args)
    assert {k: got[k] for k in ("map_entry", "generation", "made", "expires")} == {
        "map_entry": m, "generation": notice["generation"], "made": notice["made"], "expires": notice["expires"]}
    assert got["blob"] in doc["blobs"].values() and doc["bundles"][str(got["leaf"] // 256)] == got["bundle"]

    name = next(iter(doc["blobs"]))
    flip = lambda h: h[:-2] + format(int(h[-2:], 16) ^ 1, "02x")   # noqa: E731
    bad = {"a changed blob": {**doc, "blobs": {n: flip(b) for n, b in doc["blobs"].items()}},
           "no blob": {**doc, "blobs": {}}, "another notice": {**doc, "notice": {**notice, "seal_salt": "00" * 16}},
           "another index": {**doc, "index": doc["index"][1:] or ["00" * 16]}, "another map entry": {**doc, "map_entry": m - 1},
           "not named": {**doc, "uploads": []}, "another format": {**doc, "format": "grantstamp.first-maps/0"}}
    assert name
    bad["a changed copy beside the right one"] = {**doc, "blobs": {n: [flip(b), b] for n, b in doc["blobs"].items()}}
    assert checkmap.check_first_map(bad.pop("a changed copy beside the right one"), opened, sha, **args)["map_entry"] == m
    for why, b in bad.items():
        with pytest.raises(checkmap.MapError):
            checkmap.check_first_map(b, opened, sha, **args)
    for key, value in {"stamp_id": "stamp_0000000000000000", "commit_entry": args["commit_entry"] - 1,
                       "place": args["place"] + 1}.items():
        with pytest.raises(checkmap.MapError):
            checkmap.check_first_map(doc, opened, sha, **{**args, key: value})
    with pytest.raises(checkmap.MapError):                             # another file's hash: another token and output
        checkmap.check_first_map(doc, opened, "ab" * 32, **args)

    # a later build within two hours writes it again, so that one of its maps is the one checks read at an hourly
    # anchor. After that, never again
    store = reg["app"].state.store
    upload = int(store.db.one("SELECT seq FROM upload_commits WHERE stamp_id = ?", (stamp["id"],))["seq"])
    register(reg, builds, "debug_O0", "Second")
    written = []
    real = store.keep_first_maps
    store.keep_first_maps = lambda m_, n_, made: written.extend(u["upload"] for u in made["uploads"]) or real(m_, n_, made)
    reg["maps"].refresh(force=True)
    assert upload in written and len(written) == 2
    written.clear()
    later = time.time() + nodemap.EVIDENCE_WINDOW + 60
    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(nodemap.time, "time", lambda: later)
        register(reg, builds, "size_Os", "Third")
        reg["maps"].refresh(force=True)
    assert upload not in written


def test_a_forged_first_map_is_refused(reg, builds, monkeypatch):
    """A registry that seals evidence of its own making: what it says must be what the map held, read as a check
    of that map would read it."""
    stamp, notice, opened, sha, args = _first_map_world(reg, builds)
    m, doc = next((m, d) for m, d in _docs(reg, opened, args["commit_entry"]) if args["commit_entry"] in d["uploads"])
    tok, out = args["token"](notice, sha)
    name = sealmap.first_map_name(out, notice["generation"], args["commit_entry"])
    body = json.loads(sealmap.open_first_map(out, notice["generation"], name, bytes.fromhex(doc["blobs"][name])))

    def resealed(**change):
        _n, sealed = sealmap.seal_first_map(out, notice["generation"], args["commit_entry"],
                                            json.dumps({**body, **change}).encode())
        return {**doc, "blobs": {name: sealed.hex()}}
    rec = body["records"][0]

    def swapped(bundle_hex):   # the bundle's leaves in another order: what a lookup refuses
        leaves = tlog.decode_bundle(bytes.fromhex(bundle_hex))
        return tlog.encode_bundle(leaves[::-1] if len(leaves) > 1 else leaves + leaves).hex()
    assert len(tlog.decode_bundle(bytes.fromhex(next(iter(doc["bundles"].values()))))) > 1
    cases = {
        "another stamp's name": resealed(stamp_id="stamp_0000000000000000"),
        "another place": resealed(places=[p + 1 for p in body["places"]]),
        "a path cut short": resealed(path=body["path"][:-1]),
        "another leaf": resealed(leaf=body["leaf"] + 1),
        "a record twice": resealed(records=[rec, {**rec, "handle": rec["handle"] + notice["files"]}]),
        "a record's path changed": resealed(records=[{**rec, "path": ["00" * 32] + rec["path"][1:]}]),
        "the stamp's path changed": resealed(stamp={**body["stamp"], "path": ["00" * 32] + body["stamp"]["path"][1:]}),
        "another stamp handle": resealed(stamp={**body["stamp"], "handle": body["stamp"]["handle"] + 1}),
        "no bundle": {**resealed(), "bundles": {}},
        "a bundle out of order": {**resealed(), "bundles": {k: swapped(v) for k, v in doc["bundles"].items()}},
        "a bundle cut short": {**resealed(), "bundles": {k: tlog.encode_bundle(tlog.decode_bundle(
            bytes.fromhex(v))[:-1]).hex() for k, v in doc["bundles"].items()}},
        "an index of another length": {**resealed(), "index": doc["index"] + ["ff" * 16]},
    }
    assert checkmap.check_first_map(resealed(), opened, sha, **args)["map_entry"] == m   # resealing alone changes nothing
    for why, d in cases.items():
        with pytest.raises(checkmap.MapError):
            checkmap.check_first_map(d, opened, sha, **args)


def test_evidence_for_a_stamp_that_was_not_listed_in_that_map_is_refused(reg, builds, monkeypatch):
    """A registry that writes evidence for an upload whose stamp the map held unlisted: the stamp's record in
    that map, which the verifier opens itself, says so."""
    real = nodemap._first_map_evidence

    def lying(store, commits, stamp_rows, *a, **k):
        return real(store, commits, [{**r, "listed": 1} for r in stamp_rows], *a, **k)
    monkeypatch.setattr(nodemap, "_first_map_evidence", lying)
    stamp, notice, opened, sha, args = _first_map_world(reg, builds, listed=False)
    m, doc = next((m, d) for m, d in _docs(reg, opened, args["commit_entry"]) if args["commit_entry"] in d["uploads"])
    with pytest.raises(checkmap.MapError, match="listed"):
        checkmap.check_first_map(doc, opened, sha, **args)


def test_an_unlisted_upload_gets_its_evidence_at_the_first_build_after_it_is_listed(reg, builds):
    stamp, first, opened, sha, args = _first_map_world(reg, builds, listed=False)
    store = reg["app"].state.store
    assert not [d for _m, d in _docs(reg, opened, args["commit_entry"]) if args["commit_entry"] in d["uploads"]]
    store.db.execute("UPDATE stamps SET listed = 1 WHERE id = ?", (stamp["id"],))
    later = reg["maps"].refresh(force=True)
    policy = note.Policy.parse(reg["http"].get("/v1/log/policy").text)
    opened = mirror.open_log(mirror.Source("http://testserver/log", http=reg["http"]), policy)
    m, doc = next((m, d) for m, d in _docs(reg, opened, args["commit_entry"]) if args["commit_entry"] in d["uploads"])
    assert checkmap.check_first_map(doc, opened, sha, **args)["generation"] == later["generation"] > first["generation"]


def test_mirrors_keep_first_map_evidence_and_a_withdrawn_stamp_loses_its_own(reg, builds, tmp_path):
    stamp, notice, opened, sha, args = _first_map_world(reg, builds)
    dest = tmp_path / "mirror"
    rep = pull(reg, dest)
    assert rep["problems"] == [] and rep["first_maps_written"] >= 1 and rep["first_maps_missing"] == 0
    here = mirror.Source(str(dest))
    m, doc = next((m, d) for m, d in checkmap.first_map_docs(opened, here, args["commit_entry"])
                  if args["commit_entry"] in d["uploads"])
    assert checkmap.check_first_map(doc, opened, sha, **args)["map_entry"] == m       # from the mirror alone
    again = pull(reg, dest)
    assert again["first_maps_written"] == 0 and again["first_maps_missing"] == 0
    store = reg["app"].state.store
    store.purge_files(stamp["id"])                                     # withdrawn: no longer the earlier side
    gone = next(d for x, d in _docs(reg, opened, args["commit_entry"]) if x == m)
    left = store.db.query("SELECT hashes, packed, size FROM first_maps WHERE stamp_id = ?", (stamp["id"],))
    assert gone["blobs"] == {} and all(r["hashes"] == "[]" and r["packed"] is None for r in left)
    assert sum(int(r["size"]) for r in left) > 0   # what the mirror copied counts in its file, which can still grow


def test_a_first_map_made_with_a_key_the_log_had_replaced_is_refused(reg, builds, monkeypatch):
    """Checks ask the token service, which answers with the key the log holds. A map made with an older key, after
    the log took a new one, is a map no check could read: its evidence does not count."""
    maps = reg["maps"]
    maps.key_entry()                                   # generation 1's key, logged
    maps.key.generation = 2
    maps.key_entry()                                   # a new key, logged
    maps.key.generation = 1                            # and the map made with the old one all the same
    monkeypatch.setattr(maps, "key_entry", lambda: None)
    stamp, notice, opened, sha, args = _first_map_world(reg, builds)
    assert notice["tokens"]["key_generation"] == 1
    m, doc = next((m, d) for m, d in _docs(reg, opened, args["commit_entry"]) if args["commit_entry"] in d["uploads"])
    with pytest.raises(checkmap.MapError, match="token key the log did not hold"):
        checkmap.check_first_map(doc, opened, sha, **args)


def test_a_bundle_a_lookup_would_refuse_is_refused_whatever_its_path():
    """check_bundle: the bundle a lookup by the evidence's token reads must be one a check accepts, though a
    registry built its tree over it: in order, where the index puts it, each leaf long enough for an entry, with
    the evidence's leaf in it and the evidence's path through it."""
    def leaf(t, extra=4):
        return bytes([t]) * 16 + b"\x00" * (sealmap.SEALED_EXTRA + extra)

    def case(leaves, index, j=0, path=None):
        hashes = [tlog.leaf_hash(x) for x in leaves]
        ev = {"leaf": j, "data": leaves[j].hex(),
              "path": path if path is not None else [p.hex() for p in tlog.MemoryTree(hashes).at().inclusion_proof(j)]}
        checkmap.check_bundle({"map": {"size": len(leaves)}}, index, ev, tlog.encode_bundle(leaves).hex())

    good = [leaf(1), leaf(2), leaf(3), leaf(4)]
    first = [good[0][:16].hex()]
    case(good, first, j=2)
    for why, leaves, index, j in (("not in order", [leaf(1), leaf(3), leaf(2), leaf(4)], first, 0),
                                  ("not in order", [leaf(1), leaf(2), leaf(2), leaf(4)], first, 0),
                                  ("not in order", good, [leaf(0)[:16].hex()], 0),
                                  ("too short", [leaf(1), leaf(2), leaf(3, extra=-4)[:-1], leaf(4)], first, 0)):
        with pytest.raises(checkmap.MapError, match=why):
            case(leaves, index, j)
    with pytest.raises(checkmap.MapError, match="not in order"):   # running into the next bundle's place
        case(good, first + [leaf(3)[:16].hex()], 0)
    with pytest.raises(checkmap.MapError, match="path goes through"):
        case(good, first, 1, path=["00" * 32, "00" * 32])


def test_a_notice_whose_key_id_is_not_its_keys_is_refused(reg, builds):
    """What a check refuses in a notice, the first-map check refuses too: here, a key id that is not the id of
    the token key the notice names, logged as the log would hold it."""
    import types
    from grantstamp.util import digest_json
    _stamp, notice, _opened, _sha, _args = _first_map_world(reg, builds)
    index = json.loads(reg["http"].get(f"/map/{notice['generation']}/index.json").content)

    def log_of(n):
        entries = [{"seq": 1, "kind": "token.key", "subject": n["key_id"], "ts": n["made"], "digest": "x"},
                   {"seq": 2, "kind": "map.generation", "subject": "map", "ts": n["made"], "digest": digest_json(n)}]
        return types.SimpleNamespace(checkpoint=types.SimpleNamespace(size=2),
                                     bundle=lambda i: [json.dumps(e).encode() for e in entries],
                                     entries=lambda after=0: iter([e for e in entries if e["seq"] > after]))
    checkmap._logged_map(log_of(notice), 2, notice, index)                       # as logged, it holds
    other = {**notice, "key_id": "00" * 8}
    with pytest.raises(checkmap.MapError, match="key id that is not its token key"):
        checkmap._logged_map(log_of(other), 2, other, index)
    for when in (notice["made"] - 1, notice["expires"]):   # a map logged outside the time its notice gives
        late = {**notice, "made": notice["made"]}

        def log_at(n, ts=when):
            entries = [{"seq": 1, "kind": "token.key", "subject": n["key_id"], "ts": ts, "digest": "x"},
                       {"seq": 2, "kind": "map.generation", "subject": "map", "ts": ts, "digest": digest_json(n)}]
            return types.SimpleNamespace(checkpoint=types.SimpleNamespace(size=2),
                                         bundle=lambda i: [json.dumps(e).encode() for e in entries],
                                         entries=lambda after=0: iter([e for e in entries if e["seq"] > after]))
        with pytest.raises(checkmap.MapError, match="outside the time its notice gives"):
            checkmap._logged_map(log_at(late), 2, late, index)


def test_an_upload_that_can_have_no_evidence_yet_is_tried_for_a_week_and_starts_no_window(reg, builds, monkeypatch):
    """An upload none of whose hashes can have evidence yet, here because no file counts as an exact copy, is
    tried at later builds for a week, with one row to say so, and its window of six hours starts only with its
    first real evidence."""
    store = reg["app"].state.store
    t0 = time.time()
    clock = {"now": t0}
    monkeypatch.setattr(nodemap.time, "time", lambda: clock["now"])
    real_min = nodemap.MIN_EXACT_BYTES
    monkeypatch.setattr(nodemap, "MIN_EXACT_BYTES", 1 << 40)   # no file is an exact copy: no hash can have evidence
    old = register(reg, builds, "release", "Old")
    reg["maps"].refresh(force=True)

    def rows(stamp):
        return [json.loads(r["hashes"]) for r in store.db.query("SELECT hashes FROM first_maps WHERE stamp_id = ? "
                                                                 "ORDER BY made", (stamp["id"],))]
    clock["now"] = t0 + 86400
    reg["maps"].refresh(force=True)
    assert rows(old) == [[]]                                  # tried again, with no second row
    clock["now"] = t0 + nodemap.EVIDENCE_GIVE_UP + 3600       # more than a week later
    new = register(reg, builds, "debug_O0", "New")
    reg["maps"].refresh(force=True)
    assert rows(new) == [[]]
    monkeypatch.setattr(nodemap, "MIN_EXACT_BYTES", real_min)
    clock["now"] += 3600
    written = []
    real = store.keep_first_maps
    store.keep_first_maps = lambda m_, n_, made: written.extend(u["stamp_id"] for u in made["uploads"]) or real(m_, n_, made)
    reg["maps"].refresh(force=True)
    assert new["id"] in written and old["id"] not in written   # the old one was given up
    assert rows(old) == [[]] and len(rows(new)) == 2 and rows(new)[1]
