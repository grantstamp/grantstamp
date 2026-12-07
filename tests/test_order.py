# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Grantstamp Authors
"""0.7, Sections 3 and 4: which of two log entries came first, from hash links alone. Two registries follow
one Bitcoin chain, in memory. One anchors its log in a block, and the other logs an upload after a beacon that
names that block or a later one."""

import base64
import hashlib
import time

import pytest

from conftest import FakeVerifier, make_client
from grantstamp import mirror, note, order, ots, witness
from grantstamp.bitcoin import Chain, retarget
from grantstamp.crypto import generate_key, private_key_to_pem
from grantstamp.fingerprint import fingerprint
from test_beacons import PIN, Source, branch
from test_bitcoin import EASY, mine

try:
    import grantstamp_server.app as appmod
    from fastapi.testclient import TestClient

    from grantstamp_server.app import create_app
    from grantstamp_server.beacons import Beacons
    from grantstamp_server.config import Settings
except ImportError:  # pragma: no cover
    appmod = None

pytestmark = pytest.mark.skipif(appmod is None, reason="grantstamp-server not installed")
POLICY = {"preset": "standard", "contact": "legal@studio.example"}


class World:
    """One Bitcoin chain in memory, which every registry here follows."""

    def __init__(self):
        self.miner = Chain(PIN, 800, EASY)
        self.blocks = {800: PIN, **branch(self.miner, PIN, 12)}
        self.sources = {"http://a": Source(self.blocks)}
        self.clock = {"now": time.time()}

    def grow(self, n=1, root=None):
        """n more blocks on the tip. With root, the first holds it as its transactions' Merkle root. Every few
        blocks the difficulty changes, as the chain's rules say."""
        made = []
        for i in range(n):
            tip = self.miner.tip
            tag = int.from_bytes(root, "little") if root is not None and i == 0 else 0
            height, bits = self.miner.height(tip.hash) + 1, tip.bits
            if height % EASY.interval == 0:
                first = self.miner.ancestor(tip.hash, height - EASY.interval)
                bits = retarget(tip.bits, first.header.time, tip.time, EASY)
            block = mine(tip, tip.time + 10, bits, tag)
            self.miner.add(block)
            self.blocks[self.miner.height(block.hash)] = block
            made.append(block)
        self.sources["http://a"].blocks = dict(self.blocks)
        return made


class Reg:
    """A registry with beacons from the world's chain, and one witness of its own."""

    def __init__(self, tmp_path, host, world, monkeypatch, **extra):
        made = []

        def factory(store, urls):
            bc = Beacons(store, urls, pin=(800, PIN.raw.hex()), params=EASY,
                         open_source=lambda u: world.sources[u], clock=lambda: world.clock["now"])
            bc.run, bc.tick = bc.tick, (lambda: None)
            made.append(bc)
            return bc

        monkeypatch.setattr(appmod, "Beacons", factory)
        self.url = f"https://{host}"
        w_text, w_vkey = witness.new_key(f"w.{host}/witness")
        i_text, i_vkey = witness.new_key(f"i.{host}/witness")    # a witness the registry's operator runs
        self.wsigner, self.isigner = witness.load_signer(w_text), witness.load_signer(i_text)
        settings = Settings(db_url=f"sqlite:///{tmp_path}/{host}.db", public_url=self.url, dev=True,
                            limits={"anonymous": 600, "registered": 600, "trusted": 600, "owner": 600},
                            require_identity=False, registry_key_pem=private_key_to_pem(generate_key()).decode(),
                            witness_policy=f"witness W {w_vkey}; witness I {i_vkey}; group G any W I; quorum G",
                            bitcoin_sources="http://a", **extra)
        self.app = create_app(settings, verifier=FakeVerifier())
        self.app.state.log_tree.push_client = None
        self.http = TestClient(self.app, base_url=self.url)
        self.beacons = made[0]
        self.policy = note.Policy.parse(self.http.get("/v1/log/policy").text)
        self.wstate = witness.State(tmp_path / f"{host}.w.json")
        self.istate = witness.State(tmp_path / f"{host}.i.json")
        self.owner = make_client({"http": self.http}, generate_key())
        self.owner.base = self.url
        self.owner.create_owner(f"Studio at {host}", f"legal@{host}", None)

    def upload(self, tmp_path, name):
        f = tmp_path / f"{name}.bin"
        f.write_bytes(name.encode() * 4096)
        self.beacons.refresh()
        self.owner.register(fingerprint(f), title=name, policy=POLICY)
        return max(e["seq"] for e in self.owner.log() if e["kind"] == "stamp.registered")

    def cosign(self):
        """Both witnesses cosign the log as it is: the outside one, and the one its operator runs. A list that names
        an outside witness needs both, its quorum being more than the witnesses its operator runs."""
        witness.cosign_once(self.url, self.policy.logs, self.wstate, self.wsigner, http=self.http)
        witness.cosign_once(self.url, self.policy.logs, self.istate, self.isigner, http=self.http)
        return self.http.get("/log/checkpoint").text

    def view(self):
        return mirror.open_log(mirror.Source(self.url + "/log", http=self.http), self.policy)

    def beacon_payloads(self):
        got = self.http.get("/v1/bitcoin/beacons", params={"limit": 50}).json()["beacons"]
        return {b["seq"]: b["payload"] for b in got}


def anchor_files(text):
    """An anchor folder for one cosigned checkpoint, and the Merkle root a block must hold to confirm it."""
    cp = note.Checkpoint.parse(note.split_note(text)[0])
    digest = hashlib.sha256(text.encode()).digest()
    return cp, digest, {"index.json": ('{"anchors": [{"size": %d, "file": "%d.checkpoint"}]}' % (cp.size, cp.size)).encode(),
                        f"{cp.size}.checkpoint": text.encode()}


def with_proof(files, cp, digest, height):
    proof = ots.MAGIC + b"\x01\x08" + digest + b"\x00" + ots.BITCOIN + bytes([len(_varuint(height))]) + _varuint(height)
    return {**files, f"{cp.size}.checkpoint.ots": proof}


def _varuint(n):
    out = bytearray()
    while True:
        b, n = n & 0x7F, n >> 7
        out.append(b | (0x80 if n else 0))
        if not n:
            return bytes(out)


@pytest.fixture()
def two(tmp_path, monkeypatch):
    monkeypatch.setenv("GRANTSTAMP_HOME", str(tmp_path / "home"))
    world = World()
    a, b = Reg(tmp_path, "a.test", world, monkeypatch), Reg(tmp_path, "b.test", world, monkeypatch)
    return world, a, b


def test_an_anchored_entry_comes_before_an_upload_logged_after_a_beacon_on_its_block(two, tmp_path):
    world, a, b = two
    early = b.upload(tmp_path, "early")                  # before a's anchor: its beacon names an older block
    a_seq = a.upload(tmp_path, "courier")
    text = a.cosign()
    cp, digest, files = anchor_files(text)
    x = world.grow(1, root=digest)[0]                    # the block that confirms a's anchor
    world.grow(2)
    files = with_proof(files, cp, digest, world.miner.height(x.hash))
    late = b.upload(tmp_path, "copy")                    # after a beacon on a later block
    b.cosign()

    headers = order.Headers()
    payloads = b.beacon_payloads()
    of = lambda e: payloads.get(e["seq"])                              # noqa: E731
    fetch = lambda name, limit: files[name]                            # noqa: E731
    after_late = order.beacons_before(b.view(), late, of, headers)
    after_early = order.beacons_before(b.view(), early, of, headers)
    before = order.anchors_before(a.view(), a_seq, fetch, headers, frozenset({"W"}))
    assert [x_.block for x_ in before] == [x.hash] and before[0].size == cp.size
    pair = order.first(before, after_late, headers)
    assert pair is not None and pair[0].block == x.hash and headers.descends(x.hash, pair[1].block)
    assert order.first(before, after_early, headers) is None          # unordered: b's early upload came first
    assert len(after_late) > len(after_early) >= 1

    # an entry the anchor does not hold yet is not before the anchor's block
    later = a.upload(tmp_path, "sequel")
    a.cosign()
    assert order.anchors_before(a.view(), later, fetch, headers, frozenset({"W"})) == []


def test_only_a_witness_outside_the_registry_makes_an_anchor_count(two, tmp_path):
    world, a, b = two
    a_seq = a.upload(tmp_path, "courier")
    text = a.cosign()
    cp, digest, files = anchor_files(text)
    x = world.grow(1, root=digest)[0]
    files = with_proof(files, cp, digest, world.miner.height(x.hash))
    headers = order.Headers()
    headers.add([x])
    fetch = lambda name, limit: files[name]                            # noqa: E731
    with pytest.raises(order.OrderError, match="no witness outside"):
        order.anchors_before(a.view(), a_seq, fetch, headers, frozenset({"someone else"}))
    assert order.anchors_before(a.view(), a_seq, fetch, headers, frozenset({"W"}))[0].block == x.hash
    # an anchored checkpoint that only the registry's own witness cosigned does not count, though the log's
    # policy takes it: the registry could have kept that history from everyone else
    inside = note.sign_note(cp.text, a.app.state.log_tree.signer) + note.cosign(cp, a.isigner)
    assert note.verify_checkpoint(inside, a.policy).cosigned.keys() == {"I"}
    d = hashlib.sha256(inside.encode()).digest()
    y = world.grow(1, root=d)[0]
    headers.add([y])
    inside_files = with_proof(anchor_files(inside)[2], cp, d, world.miner.height(y.hash))
    assert order.anchors_before(a.view(), a_seq, lambda n, lim: inside_files[n], headers, frozenset({"W"})) == []
    assert order.anchors_before(a.view(), a_seq, lambda n, lim: inside_files[n], headers,
                                frozenset({"W", "I"}))[0].block == y.hash   # were I outside, it would count


def test_a_signed_checkpoint_of_another_history_is_evidence_of_two(two, tmp_path):
    world, a, b = two
    a_seq = a.upload(tmp_path, "courier")
    text = a.cosign()
    cp = note.Checkpoint.parse(note.split_note(text)[0])
    forked = note.Checkpoint(cp.origin, cp.size, hashlib.sha256(b"another history").digest(), cp.extensions)
    signed = note.sign_note(forked.text, a.app.state.log_tree.signer) + note.cosign(forked, a.wsigner)
    digest = hashlib.sha256(signed.encode()).digest()
    x = world.grow(1, root=digest)[0]
    files = {"index.json": ('{"anchors": [{"size": %d, "file": "%d.checkpoint"}]}' % (cp.size, cp.size)).encode(),
             f"{cp.size}.checkpoint": signed.encode()}
    files = with_proof(files, cp, digest, world.miner.height(x.hash))
    headers = order.Headers()
    headers.add([x])
    with pytest.raises(order.OrderError, match="two histories"):
        order.anchors_before(a.view(), a_seq, lambda n, lim: files[n], headers, frozenset({"W"}))


def test_a_host_cannot_make_one_entry_look_earlier(two, tmp_path):
    world, a, b = two
    a_seq = a.upload(tmp_path, "courier")
    text = a.cosign()
    cp, digest, files = anchor_files(text)
    x = world.grow(1, root=digest)[0]
    headers = order.Headers()
    headers.add([x])
    good = with_proof(files, cp, digest, world.miner.height(x.hash))
    view = a.view()
    for broken in (
            {**good, "index.json": b"not json"},                                     # an unreadable index
            {**good, f"{cp.size}.checkpoint": text.encode() + b" "},                 # another file
            {k: v for k, v in good.items() if not k.endswith(".ots")},              # no timestamp
            with_proof(files, cp, hashlib.sha256(b"x").digest(), 801)):             # a timestamp of something else
        try:
            got = order.anchors_before(view, a_seq, lambda n, lim, f=broken: f[n], headers, frozenset({"W"}))
        except order.OrderError as exc:
            assert "cannot be read" in str(exc)
            continue
        assert got == []
    # a beacon payload that is not what the log holds is not read
    b_seq = b.upload(tmp_path, "copy")
    b.cosign()
    payloads = b.beacon_payloads()
    changed = {s: {**p, "height": p["height"] + 1} for s, p in payloads.items()}
    assert order.beacons_before(b.view(), b_seq, lambda e: changed.get(e["seq"]), order.Headers()) == []
    assert order.beacons_before(b.view(), b_seq, lambda e: payloads.get(e["seq"]), order.Headers())
    # headers that do not link to the anchor's block show nothing
    assert not order.Headers().descends(x.hash, PIN.hash) and order.Headers().descends(x.hash, x.hash)


def test_a_timestamp_counts_only_for_the_checkpoint_it_was_made_for(two, tmp_path):
    """An older checkpoint's timestamp, put beside a newer anchor, would date the newer one's entries too early."""
    world, a, b = two
    a.upload(tmp_path, "first")
    old_text = a.cosign()
    old_cp, old_digest, _ = anchor_files(old_text)
    x_old = world.grow(1, root=old_digest)[0]
    a_seq = a.upload(tmp_path, "courier")                # after the old anchor's block was made
    new_text = a.cosign()
    new_cp, _new_digest, files = anchor_files(new_text)
    swapped = {**files, f"{new_cp.size}.checkpoint.ots": with_proof({}, old_cp, old_digest,
                                                                     world.miner.height(x_old.hash))[
                                                                     f"{old_cp.size}.checkpoint.ots"]}
    headers = order.Headers()
    headers.add([x_old])
    assert order.anchors_before(a.view(), a_seq, lambda n, lim: swapped[n], headers, frozenset({"W"})) == []
