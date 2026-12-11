# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Grantstamp Authors
"""A check against every registry on the list, each read through its map (0.7, Section 2)."""

import pytest

from conftest import FakeVerifier, confirm_origin, make_client
from grantstamp import note, witness
from grantstamp.crypto import generate_key, private_key_to_pem, public_jwk
from grantstamp.fingerprint import REF_CAP, Options, fingerprint
from grantstamp.registries import Registry

try:
    from fastapi.testclient import TestClient

    from grantstamp_server.app import create_app
    from grantstamp_server.config import Settings
    from grantstamp_server.nodecheck import check_registries
except ImportError:  # pragma: no cover
    create_app = None

pytestmark = pytest.mark.skipif(create_app is None, reason="grantstamp-server not installed")
POLICY = {"preset": "standard", "contact": "legal@studio.example"}


class Reg:
    """One registry with its own witness, its map, and its entry as the list would name it."""

    def __init__(self, tmp_path, host, **more):
        self.url = f"https://{host}"
        w_text, w_vkey = witness.new_key(f"w.{host}/witness")
        settings = Settings(db_url=f"sqlite:///{tmp_path}/{host}.db", public_url=self.url, dev=True,
                            limits={"anonymous": 600, "registered": 600, "trusted": 600, "owner": 600},
                            require_identity=False, registry_key_pem=private_key_to_pem(generate_key()).decode(),
                            witness_policy=f"witness W {w_vkey}; quorum W", map_enabled=True,
                            map_dir=str(tmp_path / f"maps-{host}"), **more)
        self.app = create_app(settings, verifier=FakeVerifier())
        self.app.state.log_tree.push_client = None
        self.http = TestClient(self.app, base_url=self.url)
        policy = note.Policy.parse(self.http.get("/v1/log/policy").text)
        self.wstate, self.wsigner, self.logs = witness.State(tmp_path / f"{host}.w.json"), witness.load_signer(w_text), policy.logs
        self.entry = Registry.parse({"url": self.url, "operator": f"the people at {host}",
                                     "log": {"origin": policy.logs[0].name, "vkey": policy.logs[0].vkey,
                                             "witnesses": {"W": w_vkey}, "quorum": 1},
                                     "keys": [public_jwk(generate_key())]})
        self.owner = make_client({"http": self.http}, generate_key())
        self.owner.base = self.url
        self.oid = self.owner.create_owner(f"Studio at {host}", f"legal@{host}", None)["owner"]["id"]

    def register(self, folder, title, origin=True):
        """origin: an arbiter confirmed that the files come from the owner (0.7.2), so byte-for-byte copies deny.
        These tests are about reading several registries, which carry that through their maps."""
        stamp = self.owner.register(fingerprint(folder, Options(cap=REF_CAP)), title=title, policy=POLICY)["stamp"]
        if origin:
            confirm_origin({"app": self.app}, stamp["id"])
        self.publish()
        return stamp

    def publish(self):
        self.app.state.maps.refresh(force=True)
        witness.cosign_once(self.url, self.logs, self.wstate, self.wsigner, http=self.http)


def _work(tmp_path, name):
    d = tmp_path / name
    d.mkdir()
    for i in range(3):
        (d / f"f{i}.c").write_text("\n".join(f"int {name}_{i}_{j} = {j * 7919 + i};" for j in range(400)))
    return d


@pytest.fixture()
def two(tmp_path, monkeypatch):
    monkeypatch.setenv("GRANTSTAMP_HOME", str(tmp_path / "home"))
    a, b = Reg(tmp_path, "a.test"), Reg(tmp_path, "b.test")
    for r in (a, b):
        r.publish()
    return a, b


def _check(folder, regs, **kw):
    clients = {r.url: r.http for r in regs}
    return check_registries(fingerprint(folder), "train", [r.entry for r in regs], http=clients, **kw)


def test_a_match_at_one_registry_decides_as_that_registry_would(two, tmp_path):
    a, b = two
    work = _work(tmp_path, "courier")
    a.register(work, "Starfall Courier")
    res = _check(work, two)
    assert res["decision"] == "deny" and res["missing"] == [] and res["reasons"] == []
    assert res["owners"] == [{"registry": a.url, "owner": a.oid}]
    decided = {p["registry"]: p["answer"]["verdict"]["decision"] for p in res["registries"]}
    assert decided == {a.url: "deny", b.url: "no-claim"}
    assert _check(_work(tmp_path, "unrelated"), two)["decision"] == "no-claim"


def test_strong_matches_at_two_registries_ask_and_name_both_owners(two, tmp_path):
    a, b = two
    work = _work(tmp_path, "courier")
    a.register(work, "Starfall Courier")
    b.register(work, "A copy of it")
    res = _check(work, two)
    assert res["decision"] == "ask" and "which came first cannot be shown yet" in res["reasons"][0]
    assert res["owners"] == sorted([{"registry": a.url, "owner": a.oid}, {"registry": b.url, "owner": b.oid}],
                                   key=lambda o: (o["registry"], o["owner"]))


def test_a_registry_that_does_not_answer_keeps_a_check_from_allowing(two, tmp_path):
    import httpx

    a, b = two
    work = _work(tmp_path, "unrelated")
    down = httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(503)))
    res = check_registries(fingerprint(work), "train", [a.entry, b.entry], http={a.url: a.http, b.url: down})
    assert res["decision"] == "ask" and res["missing"] == [b.url] and "no answer from https://b.test" in res["reasons"]
    partial = check_registries(fingerprint(work), "train", [a.entry, b.entry], http={a.url: a.http, b.url: down},
                               allow_partial=True)
    assert partial["decision"] == "no-claim" and partial["partial"] is True


def test_a_match_at_a_registry_that_closed_asks(two, tmp_path):
    import dataclasses

    a, b = two
    work = _work(tmp_path, "courier")
    b.register(work, "Starfall Courier")
    closed = dataclasses.replace(b.entry, retired="closed")
    res = check_registries(fingerprint(work), "train", [a.entry, closed], http={a.url: a.http, b.url: b.http})
    assert res["decision"] == "ask" and "a match at a registry that closed" in res["reasons"]


def _picture(folder, name, seed):
    """A small picture of noise: over 1 KiB, so a byte-for-byte copy can match exactly."""
    import random

    from PIL import Image

    rng = random.Random(seed)
    img = Image.new("RGB", (64, 64))
    img.putdata([(rng.randrange(256), rng.randrange(256), rng.randrange(256)) for _ in range(64 * 64)])
    img.save(folder / name)


def test_an_image_no_map_could_check_asks_and_one_matched_byte_for_byte_does_not(two, tmp_path):
    pytest.importorskip("PIL")
    a, b = two
    work = _work(tmp_path, "courier")
    _picture(work, "cover.png", 3)
    plain = _check(work, two)
    assert plain["decision"] == "ask" and plain["images_unchecked"] and "only your own registry" in plain["reasons"][-1]
    a.register(work, "Starfall Courier")                              # the same image, byte for byte, at a
    res = _check(work, two)
    assert res["images_unchecked"] == [] and res["decision"] == "deny"


def test_a_host_that_fails_in_any_way_is_passed_over_and_a_resting_registry_counts_as_not_answering(two, tmp_path):
    import dataclasses

    import httpx

    a, b = two
    work = _work(tmp_path, "courier")
    a.register(work, "Starfall Courier")
    garbled = tmp_path / "garbled"                                   # a mirror whose checkpoint is not even text
    garbled.mkdir()
    (garbled / "checkpoint").write_bytes(b"\xff\xfe\x00 not a checkpoint")
    with_mirror = dataclasses.replace(a.entry, mirrors=(str(garbled),))
    res = check_registries(fingerprint(work), "train", [with_mirror, b.entry], http={a.url: a.http, b.url: b.http})
    assert res["decision"] == "deny" and res["missing"] == []          # the registry itself answered
    resting = httpx.Client(transport=httpx.MockTransport(
        lambda r: httpx.Response(503, json={"detail": "resting", "resting": {"until": 2_000_000_000}})))
    res = check_registries(fingerprint(_work(tmp_path, "other")), "train", [a.entry, b.entry],
                           http={a.url: a.http, b.url: resting})
    assert res["decision"] == "ask" and res["missing"] == [b.url]


def test_matches_at_two_registries_on_different_files_keep_their_own_decisions(two, tmp_path):
    a, b = two
    a.register(_work(tmp_path, "courier"), "Starfall Courier")
    b.register(_work(tmp_path, "engine"), "Starfall Engine")
    both = tmp_path / "both"                                         # a folder holding both works, side by side
    for name in ("courier", "engine"):
        __import__("shutil").copytree(tmp_path / name, both / name)
    res = _check(both, two)
    assert res["decision"] == "deny" and res["reasons"] == []          # no shared files: no question of order


def test_an_image_far_down_a_large_folder_is_seen_as_matched(two, tmp_path):
    pytest.importorskip("PIL")
    a, b = two
    work = _work(tmp_path, "courier")
    for i in range(205):                                               # each over 1 KiB, so each matches exactly
        (work / f"note{i:03}.txt").write_text("".join(f"note {i}, line {j}: a little text to fill it\n" for j in range(30)))
    _picture(work, "zz-cover.png", 5)                                 # after 205 other exact matches
    a.register(work, "Starfall Courier")
    assert _check(work, two)["images_unchecked"] == []


def test_a_check_that_reaches_no_registry_cannot_allow_and_skipped_ones_are_named(two, tmp_path):
    res = check_registries(fingerprint(_work(tmp_path, "courier")), "train", [], skipped=["https://gone.test"])
    assert res["decision"] == "ask" and "no registry to check" in res["reasons"][0]
    assert res["skipped"] == ["https://gone.test"]
