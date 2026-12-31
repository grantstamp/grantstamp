"""0.7.10: letting go of files, looked at a second time: how much of the database one owner's statement takes, files
that came back, words and answers that signed away more than their owner meant, and what an audit says in between."""

import contextlib
import json
from pathlib import Path

import httpx
import pytest

from conftest import make_client
from grantstamp import claims, client as client_mod, hints, letgo, mirror
from grantstamp.client import Client, RegistryError
from grantstamp.crypto import generate_key, public_jwk, thumbprint
from test_disclaim import (THEIRS, a_week_passes, at_terminal, case, code, entry_of, found, last_stamp, made, own,
                           own_client, problems, project, sha, shell, stamped, zipped)

try:
    from grantstamp_server import admin, app as app_module, nodemap, store as store_module
except ImportError:  # pragma: no cover
    pytest.skip("grantstamp-server not installed", allow_module_level=True)

assert shell   # the fixture
NOW_LEFT = "An earlier stamp of yours claims 1 file that is left out now, though you were not asked"
MOON = "# Copyright (c) 2026 Moon Harbor Games\n"


# ---------------------------------------------------------------- one owner, and all the others
@contextlib.contextmanager
def counted(store, monkeypatch):
    """How many statements the database gets in a transaction meanwhile, while everybody else waits."""
    seen, depth = [0], [0]
    with monkeypatch.context() as m:
        for name in ("_raw_execute", "_found"):
            def one(*args, real=getattr(store.db, name)):
                seen[0] += depth[0] > 0
                return real(*args)
            m.setattr(store.db, name, one)
        real = store.db.transaction

        @contextlib.contextmanager
        def transaction(*args, **kw):
            with real(*args, **kw) as x:
                depth[0] += 1
                try:
                    yield x
                finally:
                    depth[0] -= 1
        m.setattr(store.db, "transaction", transaction)
        yield seen


def test_a_statement_about_many_uploads_holds_up_nobody_for_longer(registry, monkeypatch):
    """There were ten statements for each upload, in one transaction, on the only connection. A new account with 48
    uploads of one file could stop a registry with a hosted database for half a minute."""
    c, store = own(registry), registry["app"].state.store
    taken = []
    for uploads in (2, 12):
        sid = stamped(c, 500, title=f"With {uploads}")
        for k in range(uploads):
            c._request("POST", f"/v1/stamps/{sid}/files", {"files": [made(k)]}, sign=True)
        with counted(store, monkeypatch) as seen:
            c.disclaim(sid, [sha(k) for k in range(uploads)])
        taken.append(seen[0])
        assert problems(c, sid) == [] and found(registry, 1) == {} and list(found(registry, 500)) == [sid]
        c.withdraw(sid)
    assert taken[0] == taken[1] < 40


def test_many_claims_at_once_take_as_many_statements_as_one(registry, monkeypatch):
    """A stamp moves to another registry with up to a hundred of them."""
    c, store = own(registry), registry["app"].state.store
    kid, taken = thumbprint(public_jwk(c.key)), []
    for n in (1, 9):
        sid = stamped(c, *range(10), title=f"With {n}")
        said = [([sha(k)], kid, claims.sign(c.key, "disclaim", stamp=sid, n=1, files=claims.disclaimed_digest(
            [sha(k)], f"{k:032x}")), f"{k:032x}") for k in range(n)]
        with counted(store, monkeypatch) as seen, store.db.transaction():
            seqs = store.keep_disclaimers(sid, c.oid, said)
        taken.append(seen[0])
        assert store.stamp_public(sid)["disclaimed"] == n == len(set(seqs)) and store.let_go_known(sid) == n
        assert [x["files"] for x in c.disclaimers(sid)] == [[sha(k)] for k in range(n)]
        c.withdraw(sid)
    assert taken[0] == taken[1]


def test_who_claims_a_file_is_found_with_few_statements_for_many_stamps(registry, monkeypatch):
    """Two for each stamp made a minute of 501 of them, and the client gave up."""
    c, store = own(registry), registry["app"].state.store
    registry["settings"].quota_stamps_unverified = 0
    sids = sorted(stamped(c, 1, 2, 100 + k, title=f"Game {k}") for k in range(30))
    asked = [sha(1), sha(2), sha(3), *(f"{k:064x}" for k in range(3000))]
    with monkeypatch.context() as m:
        seen, real = [0], store.db._raw_execute
        m.setattr(store.db, "_raw_execute", lambda *a: (seen.__setitem__(0, seen[0] + 1), real(*a))[1])
        held = c.claiming(asked)
    assert {h: sorted(s) for h, s in held.items() if s} == {sha(1): sids, sha(2): sids} and seen[0] < 40


def test_the_public_count_is_a_round_number(registry, monkeypatch):
    """How far it fell when a stamp let go of a file told which file that was, to whoever had a list of candidates."""
    http, store = registry["http"], registry["app"].state.store
    monkeypatch.setattr(store, "features_stored", lambda: {"total": 23_456})
    assert http.get("/v1/status").json()["database"]["features"] == 20_000


# ---------------------------------------------------------------- what comes back
def by_an_older_registry(c, monkeypatch, sid, *seeds):
    """An upload as a registry of 0.7.9 on the same database takes it, which knows nothing of what a stamp let go of."""
    with monkeypatch.context() as m:
        m.setattr(store_module.Store, "let_go_of", lambda self, sid, shas: set())
        m.setattr(store_module.Store, "let_go_known", lambda self, sid: 10 ** 9)
        c._request("POST", f"/v1/stamps/{sid}/files", {"files": [made(s) for s in seeds]}, sign=True)


def test_what_an_older_registry_took_back_goes_again(registry, monkeypatch):
    """As while a new version starts, or after it was set back. The file was claimed again for good, though its owner
    had signed that it is not theirs. A second statement was answered as done, and changed nothing."""
    c, app = own(registry), registry["app"]
    sid = stamped(c, 1, 2, 3)
    c.disclaim(sid, [sha(1)])
    by_an_older_registry(c, monkeypatch, sid, 1, 4)
    assert list(found(registry, 1)) == [sid] and list(found(registry, 4)) == [sid]
    app.state.cache.clear()
    app.state.sweep()
    assert found(registry, 1) == {} and list(found(registry, 4)) == [sid] and problems(c, sid) == []
    assert c.stamp(sid)["disclaimed"] == 1
    # each time that it happens, also when something else went on meanwhile
    by_an_older_registry(c, monkeypatch, sid, 1)
    stamped(c, 9, title="More")
    assert app.state.store.close_again() == 1 and found(registry, 1) == {} and app.state.store.close_again() == 0
    # and at once where the owner says it once more
    by_an_older_registry(c, monkeypatch, sid, 1)
    assert list(found(registry, 1)) == [sid]
    assert c.disclaim(sid, [sha(1)])["repeated"] is True and found(registry, 1) == {}
    by_an_older_registry(c, monkeypatch, sid, 1)
    c.disclaim(sid, [sha(2)])
    assert found(registry, 1) == {} == found(registry, 2) and c.stamp(sid)["disclaimed"] == 2
    entries = registry["http"].get("/v1/log").json()["entries"]
    rec = {"stamp": c.stamp(sid), "proof": c.proof(sid)}
    assert problems(c, sid) == [] == mirror.record_problems(sid, rec, entries)
    # with nothing to do, it changes nothing
    before = app.state.store.stamp(sid)["updated"]
    assert app.state.store.close_again() == 0 and app.state.store.stamp(sid)["updated"] == before
    # and when the stamp changes under its hands, it tries again the next time
    by_an_older_registry(c, monkeypatch, sid, 1)
    with monkeypatch.context() as m:
        m.setattr(app.state.store, "as_read", lambda *a: False)
        app.state.store.close_again()
    assert list(found(registry, 1)) == [sid]
    assert app.state.store.close_again() == 1 and found(registry, 1) == {}


def test_the_map_is_made_anew_when_a_file_went_again(registry, monkeypatch, tmp_path):
    """The log has no entry for it, and the map was only made anew for one."""
    c, store = own(registry), registry["app"].state.store
    sid = stamped(c, 1, 2, 3)
    c.disclaim(sid, [sha(1)])
    by_an_older_registry(c, monkeypatch, sid, 1)
    maps = nodemap.MapService(store, tmp_path / "maps")
    assert maps.refresh(force=True)["files"] == 3 and not maps.needs_build()
    assert store.close_again() == 1 and maps.needs_build()
    assert maps.refresh(force=True)["files"] == 2 and not maps.needs_build()


@pytest.mark.parametrize("meanwhile", ["let go", "withdrawn", "nothing"])
def test_an_upload_that_was_checked_before_the_stamp_changed(registry, monkeypatch, meanwhile):
    """Two servers run while a new version starts. One checks an upload, and the other takes the owner's statement about
    a file in it before the first one stores it."""
    c, store = own(registry), registry["app"].state.store
    sid = stamped(c, 1, 2, 3)
    real = store.hold_stamp

    def held(sid):
        if meanwhile == "let go":
            store.db.execute("UPDATE stamps SET disclaimed = 1 WHERE id = ?", (sid,))
            store.db.execute("INSERT INTO shipped (stamp_id, sha256, disclaimed) VALUES (?, ?, 5)", (sid, sha(1)))
        elif meanwhile == "withdrawn":
            store.db.execute("UPDATE stamps SET status = 'withdrawn' WHERE id = ?", (sid,))
        return real(sid)
    monkeypatch.setattr(store, "hold_stamp", held)
    files = {"files": [made(1), made(4)]}
    if meanwhile == "nothing":
        c._request("POST", f"/v1/stamps/{sid}/files", files, sign=True)
        assert list(found(registry, 4)) == [sid]
        return
    with pytest.raises(RegistryError) as e:
        c._request("POST", f"/v1/stamps/{sid}/files", files, sign=True)
    assert e.value.status == 409 and {"let go": "you let go of 1 of these files", "withdrawn": "was withdrawn"}[
        meanwhile] in e.value.detail
    assert found(registry, 4) == {}


def test_a_statement_begins_again_when_the_stamp_changed_meanwhile(registry, monkeypatch):
    """What stays of the files is worked out before the transaction, for which the others wait."""
    c, store = own(registry), registry["app"].state.store
    sid = stamped(c, 1, 2, 3)
    case(store, sid)
    real, tries, c.busy_tries = store.closing, [], 0

    def closing(sid, shas):
        out = real(sid, shas)
        if len(tries) < more:   # and then another process stores the same file once more
            tries.append(1)
            store.add_files(sid, c.oid, [made(1)], [])
        return out
    monkeypatch.setattr(store, "closing", closing)
    more = 99
    with pytest.raises(RegistryError) as e:
        c.disclaim(sid, [sha(1)])
    assert e.value.status == 503 and len(tries) == store_module.CLOSE_TRIES and list(found(registry, 1)) == [sid]
    # nothing is left of that, as of a file that was taken out while a case held it
    assert c.stamp(sid)["disclaimed"] == 0 and not store.db.query("SELECT * FROM barred")
    more = len(tries) + 1
    c.disclaim(sid, [sha(1)])
    assert len(tries) == more and found(registry, 1) == {} and c.stamp(sid)["disclaimed"] == 1


# ---------------------------------------------------------------- what no test had noticed
def test_a_running_registry_asks_once_a_week_by_itself(registry, monkeypatch):
    a, b, app = own(registry, "One"), own(registry, "Two"), registry["app"]
    stamped(a, 1, 2)
    stamped(b, 3, shipped=[1])
    app.state.cache.clear()
    app.state.sweep()
    assert a.questions() == []   # the list came in this week
    week = store_module.now() // store_module.WEEK * store_module.WEEK + store_module.WEEK
    monkeypatch.setattr(store_module, "now", lambda: week + 5)
    app.state.cache.clear()
    app.state.sweep()
    assert [q["sha256"] for q in a.questions()] == [sha(1)]
    assert [x["kind"] for x in a.alerts()["alerts"]] == ["asked"]


def test_a_file_is_free_again_once_the_owner_won_the_case(registry):
    c, store = own(registry), registry["app"].state.store
    sid = stamped(c, 1, 2)
    did = case(store, sid)
    c.disclaim(sid, [sha(1)])
    with pytest.raises(RegistryError):
        stamped(c, 1, title="Again")
    dry = c.register({"files": [made(1), made(3)]}, title="Again", dry_run=True)
    assert dry["held_by_case"] == [0]
    store.db.execute("UPDATE disputes SET status = 'rejected' WHERE id = ?", (did,))
    assert not c.register({"files": [made(1)]}, title="Again", dry_run=True).get("held_by_case")
    again = stamped(c, 1, title="Again")
    assert list(found(registry, 1)) == [again]


def test_what_a_case_holds_is_no_reason_against_a_change_of_policy(registry):
    """Nobody else claims it, and another stamp of the owner that has the file too goes on as it is."""
    c, store = own(registry), registry["app"].state.store
    one, two = stamped(c, 1, 2), stamped(c, 1, 3, title="Two")
    case(store, one)
    c.disclaim(one, [sha(1)])
    c.set_policy(two, {"preset": "all-rights-reserved", "contact": "legal@moon.example"})
    assert c.stamp(two)["policy"]["default"] == "deny" and two in found(registry, 1)


def test_the_later_owner_is_not_asked_about_files_signed_with_their_own_key(registry):
    a, b, store = own(registry, "One"), own(registry, "Two"), registry["app"].state.store
    stamped(a, 9, shipped=[1, 2])
    a_week_passes(registry)
    store.db.execute("INSERT INTO codesign_keys (owner_id, key, publisher, proven_at) VALUES (?, ?, 'Two', 1)",
                     (b.oid, "ab" * 32))
    files = [{**made(1), "kind": "pe", "signed_by": {"key": "ab" * 32, "publisher": "Two"}}, made(2)]
    assert b.register({"files": files}, title="Theirs", dry_run=True)["listed_by_others"] == {"1": 1}
    assert b.register({"files": [made(1), made(2)]}, title="Theirs", dry_run=True)["listed_by_others"] == {
        "0": 1, "1": 1}


def test_what_an_owner_asks_costs_their_rate(registry):
    limits = registry["settings"].limits
    limits.update(dict.fromkeys(limits, 200))
    c = make_client(registry, generate_key())
    c.create_owner("Moon Harbor Games", "a@moon.example", "https://moon.example")
    sid = stamped(c, 1, 2)
    for ask in (c.questions, lambda: c.claiming([sha(1)]), lambda: c._request(
            "GET", f"/v1/stamps/{sid}/disclaimers", sign=True)):
        with pytest.raises(RegistryError) as e:
            for _ in range(99):
                ask()
        assert e.value.status == 429


def test_a_statement_about_no_file_is_none(registry):
    c = own(registry)
    sid = stamped(c, 1, 2)
    entries = registry["http"].get("/v1/log").json()["entries"]
    proof, pub = c.proof(sid), c.stamp(sid)
    jws = claims.sign(c.key, "disclaim", stamp=sid, files=claims.disclaimed_digest([], "0" * 32), n=0)
    proof["disclaimers"] = [{"jws": jws}]
    said = Client("http://testserver", http=registry["http"])._audit_stamp(
        sid, {e["seq"]: e["hash"] for e in entries}, None, False, proof=proof, pub=pub)["problems"]
    assert said and mirror.tie_problems(sid, {"stamp": pub, "proof": proof}, entries)


# ---------------------------------------------------------------- what an audit says meanwhile
def test_an_audit_reads_past_a_cache_before_it_says_that_something_is_wrong(registry, monkeypatch):
    """A cache in front of a registry can have a proof from before the statement. For a minute, an audit called an
    honest registry a liar. It did so too when a statement came between its two reads."""
    c = own(registry)
    sid = stamped(c, 1, 2, 3)
    old, asked = {"stamp": c.stamp(sid), "proof": c.proof(sid)}, []
    c.disclaim(sid, [sha(2)])
    real, waits = c._request, []
    monkeypatch.setattr(client_mod, "READ_AGAIN", (0.0, 5.0, 60.0))
    monkeypatch.setattr(c, "sleep", waits.append)

    def behind(*stale, broken=False):
        """The registry behind a cache that has these from before. ``broken``: whatever the address is."""
        def request(method, path, body=None, *, params=None, **kw):
            what = "proof" if path.endswith("/proof") else "stamp" if path == f"/v1/stamps/{sid}" else ""
            if what:
                asked.append((what, bool(params)))
                if what in stale and (broken or not params):
                    return json.loads(json.dumps(old[what]))
            return real(method, path, body, params=params, **kw)
        monkeypatch.setattr(c, "_request", request)
        asked.clear()
        waits.clear()
        return problems(c, sid)
    assert behind() == [] and asked == [("proof", False), ("stamp", False)] and waits == []
    for stale in (("proof",), ("stamp",), ("proof", "stamp")):
        assert behind(*stale) == [] and waits == [], stale
        assert asked[2:] == [("proof", True), ("stamp", True)]
    assert behind("proof", broken=True) and waits == [5.0, 60.0] and len(asked) == 8
    # the other stamps of one audit do not wait a minute each
    monkeypatch.setattr(c, "_request", real)
    more = stamped(c, 4, 5, title="More")
    with monkeypatch.context() as m:
        waits.clear()
        m.setattr(c, "stamp", lambda s, **_k: {**Client.stamp(c, s), "title": "Another"})
        res = c.audit([sid, more], witness=None, check_dns=False)
        assert all(x["problems"] for x in res["stamps"]) and waits == [5.0, 60.0]


def test_an_audit_of_a_registry_that_was_set_back_says_why_a_statement_is_missing(registry, monkeypatch):
    c = own(registry)
    sid = stamped(c, 1, 2)
    c.disclaim(sid, [sha(1)])

    def proof(s, **_k):
        out = Client.proof(c, s)
        out.pop("disclaimers")
        return out
    monkeypatch.setattr(c, "proof", proof)
    monkeypatch.setattr(c, "stamp", lambda s, **_k: {k: v for k, v in Client.stamp(c, s).items() if k != "disclaimed"})
    assert problems(c, sid) == [client_mod.UNSHOWN]
    monkeypatch.setattr(Client, "supports", lambda self, f: f != "disclaim")
    assert problems(c, sid) == [client_mod.UNSHOWN + ". The registry runs a version from before 0.7.10 now, which "
                                "shows none"]


def test_a_mirror_reads_a_record_again_that_does_not_fit(registry, monkeypatch):
    """It dropped the stamp then, and a stamp that did not change since was not read again."""
    c = own(registry)
    sid = stamped(c, 1, 2, 3)
    old = c.proof(sid)
    c.disclaim(sid, [sha(2)])
    asked = []

    class Http:
        def get(self, url, **kw):
            asked.append(url)
            path = url.removeprefix("http://testserver")
            if path == f"/v1/stamps/{sid}/proof":   # what a cache has
                return httpx.Response(200, json=old, request=httpx.Request("GET", url))
            return registry["http"].get(path, **kw)

    class Source:
        http = Http()
    entries = registry["http"].get("/v1/log").json()["entries"]
    stale = mirror._fetch_record(Source, "http://testserver", sid)
    fresh = mirror._fetch_record(Source, "http://testserver/", sid, True)
    assert mirror.record_problems(sid, stale, entries) and mirror.record_problems(sid, fresh, entries) == []
    assert [x.partition("?")[1] for x in asked] == ["", "", "?", "?"] and asked[2].partition("?")[2] == \
        asked[3].partition("?")[2]


# ---------------------------------------------------------------- a file that nobody was asked about
def away(shell, sid):
    """Another computer registered this stamp: no list of its files is here."""
    for path in (shell["home"] / "reports").glob(f"{sid}*"):
        path.unlink()


def test_a_file_that_nobody_was_asked_about_is_never_called_refused(shell, registry):
    """The owner's own file, copied to a folder that is not theirs. At the second release after that, the output said
    that they had called it not theirs, and asked them to let go of it in its own project. After two yeses it was
    gone."""
    alpha = project(shell, "Alpha", tool=code(950), main=code(951))
    away(shell, alpha)
    assert shell["register"](typed=THEIRS)[0] == 0   # what is in third_party is not
    (shell["game"] / "third_party" / "tool.py").write_bytes(code(950))
    for version in "234":
        done, out = shell["register"]("--version", version, typed=["y"], last="")
        assert done == 0 and NOW_LEFT in out and "third_party/tool.py. To say whether it is yours, write" in out
        assert "Let go of" not in out and "that you now say are not yours" not in out, version
        assert last_stamp(shell, registry)["shipped"] == 3   # as the owner said of them, and not of this one
    done, out = shell["run"]("disclaim")
    assert "Nobody lists a file that you claim" in out and make_client(registry).stamp(alpha)["disclaimed"] == 0
    # and a build job of the project that it belongs to registers it, as no stamp says that it is not theirs
    again = project(shell, "Alpha", tool=code(950), main=code(952))
    assert sorted(found(registry, 950)) == sorted([alpha, again])
    # once the owner is asked and says so, it can go
    doc = json.loads(shell["answers"].read_text())
    for q in doc["questions"]:
        q["answer"] = "open" if q["what"] == "third_party" else q["answer"]
    shell["answers"].write_text(json.dumps(doc))
    done, out = shell["register"]("--version", "5", typed=["n", "n", "y", "y", "y"], last="")
    assert done == 0 and last_stamp(shell, registry)["shipped"] == 4 and "Let go of it there too?" in out and sum(
        make_client(registry).stamp(s)["disclaimed"] for s in (alpha, again)) == 2


def test_a_file_that_the_owner_gave_the_key_of_up_is_not_called_refused(shell, registry, tmp_path, monkeypatch):
    """Their own signed program is left out once its key counts as nobody's. The owner never said a word about it."""
    import pubtools as P

    ca = P.Authority()
    monkeypatch.setenv("GRANTSTAMP_CODESIGN_ROOTS", str(ca.pem(tmp_path / "roots.pem")))
    key, cert = ca.issue("Moon Harbor Games")
    (shell["game"] / "game.exe").write_bytes(P.sign_pe(P.minimal_pe(code(71)), key, cert, [ca.mid]))
    signer, store = entry_of(shell, "game.exe")["signed_by"]["key"], registry["app"].state.store
    oid = store.db.one("SELECT id FROM owners")["id"]
    store.db.execute("INSERT INTO codesign_keys (owner_id, key, publisher, issuer, proven_at) VALUES (?, ?, "
                     "'Moon Harbor Games', 'Test', 1)", (oid, signer))
    assert shell["register"](typed=THEIRS)[0] == 0
    first = shell["last"][-1]
    assert last_stamp(shell, registry)["files"] == 4
    admin.withdraw_key(store, oid, signer, "two accounts proved it")
    done, out = shell["register"]("--version", "2", typed=["y"], last="")
    assert done == 0 and "1 file signed by Moon Harbor Games, with a key that you have not proven" in out
    assert "Earlier stamps of yours" not in out and NOW_LEFT not in out and "Let go of" not in out
    assert last_stamp(shell, registry)["shipped"] == 3 and make_client(registry).stamp(first)["disclaimed"] == 0


def test_what_the_owner_said_is_theirs_is_not_offered_again(shell, registry):
    """They had refused it in this project once, and said later, when asked by name, that it is theirs."""
    alpha = project(shell, "Alpha", util=code(41), main=code(42))
    away(shell, alpha)
    (shell["game"] / "src" / "util.py").write_bytes(code(41))
    done, out = shell["register"](typed=[*THEIRS, "src/util.py", "y", "n"], last="")
    assert done == 0 and "Earlier stamps of yours still claim 1 file that you say is not yours" in out
    done, out = shell["register"]("--version", "2", typed=["y", "n"], last="")
    assert done == 0 and "Earlier stamps of yours still claim 1 file that you say is not yours" in out
    letgo.say_mine([sha(41)])
    done, out = shell["register"]("--version", "3", typed=["y"], last="")
    assert done == 0 and "Earlier stamps of yours" not in out and NOW_LEFT not in out
    # but what they say in this very run counts over it
    letgo.say_mine([entry_of(shell, "src/c.py")["sha256"]])
    project(shell, "Beta", c=(shell["game"] / "src" / "c.py").read_bytes(), more=code(43))
    done, out = shell["register"]("--version", "4", typed=["src/c.py", "y", "n"], last="")
    assert done == 0 and "Earlier stamps of yours still claim 1 file that you say is not yours" in out


def test_another_file_at_a_refused_place_is_not_offered(shell, registry):
    """It can be the next version of what the owner refused there, or any other file, as their own one from another
    project here. Nobody was asked about it, so they are told that it is left out, and it is not put up to be signed
    away with a single "y"."""
    alpha = project(shell, "Alpha", util=code(41), main=code(42))
    away(shell, alpha)
    assert shell["register"](typed=[*THEIRS, "src/util.py", "y"], last="")[0] == 0
    assert last_stamp(shell, registry)["shipped"] == 4
    (shell["game"] / "src" / "util.py").write_bytes(code(41))
    done, out = shell["register"]("--version", "2", typed=["y"], last="")
    assert done == 0 and NOW_LEFT in out and "Earlier stamps of yours still claim" not in out
    assert last_stamp(shell, registry)["shipped"] == 3   # nor does the new stamp say that it is not theirs
    # once they say so of this very file, it is
    doc = json.loads(shell["answers"].read_text())
    [question] = [q for q in doc["questions"] if "src/util.py" in doc["files"][q["id"]]]
    question["answer"] = "open"
    shell["answers"].write_text(json.dumps(doc))
    done, out = shell["register"]("--version", "3", typed=["n", "y", "n"], last="")
    assert done == 0 and "Earlier stamps of yours still claim 1 file that you say is not yours" in out
    assert last_stamp(shell, registry)["shipped"] == 4


def test_an_owner_whose_stamps_disagree_is_asked_which_is_right(shell, registry):
    alpha = project(shell, "Alpha", util=code(41), main=code(42))
    c = own_client(shell, registry)
    c.register({"files": [made(77)], "shipped": [sha(41)]}, title="Lists it")
    done, out = at_terminal(shell, typed=["n", "y"])
    assert done == 0 and "\nYou claim 1 file, though another stamp of yours says that it is not yours:\n\n" \
        "    src/util.py\n" in out and make_client(registry).stamp(alpha)["disclaimed"] == 1


@pytest.mark.parametrize("signed", [False, True])
def test_what_only_the_list_of_another_stamp_says_is_not_passed_on(shell, registry, signed):
    """Up to 0.7.9 such a list held files that the owner was never asked about. A build job leaves the file out at each
    release, and does not say in the owner's name that it is not theirs: neither in the new stamp nor in the answers.
    What they signed about it by its hash is another matter."""
    assert shell["register"](typed=THEIRS)[0] == 0
    c = own_client(shell, registry)
    sid = c.register({"files": [made(77), *([made(41)] if signed else [])],
                      **({} if signed else {"shipped": [sha(41)]})}, title="Another")["stamp"]["id"]
    if signed:
        c.disclaim(sid, [sha(41)])
    (shell["game"] / "src" / "tool.py").write_bytes(code(41))
    for version in "23":
        done, out = shell["register"]("--version", version)
        assert done == 0 and last_stamp(shell, registry)["shipped"] == 3 + signed, out
        assert ('1 file that another stamp of yours let go of. If it is yours after all, write "mine" for it into the '
                "answers file." in out) == (signed and version == "2")
        assert ("1 file that another stamp of yours lists as not yours. If it is yours after all, register once at a "
                "terminal, where you are asked." in out) == (not signed)
        assert found(registry, 41) == {} and "Earlier stamps of yours" not in out and NOW_LEFT not in out


def test_a_list_that_differs_from_what_the_owner_signed_here_stops_no_second_job(shell, registry):
    """They looked through the files and said yes, and another stamp of theirs lists one of them. The first build job
    left it out and wrote that down as their answer. The next one, with nothing changed, stopped at a question about two
    answers of theirs that differ."""
    c = own_client(shell, registry)
    c.register({"files": [made(77)], "shipped": [sha(41)]}, title="Another")
    (shell["game"] / "src" / "util.py").write_bytes(code(41))
    done, _ = shell["run"]("report", str(shell["game"]), "--settle", typed=[*THEIRS, "y"])
    assert done == 0
    for version in "123":
        done, out = shell["register"]("--version", version)
        assert done == 0 and "    src/util.py\n" in out and found(registry, 41) == {}, out
    # at a terminal they are asked, and what they say holds
    done, out = shell["register"]("--version", "4", typed=["m"])
    assert done == 0 and "It is not yours, as another stamp of yours says." in out
    done, out = shell["register"]("--version", "5")
    assert done == 0 and "another stamp of yours" not in out and found(registry, 41) != {}


# ---------------------------------------------------------------- what a word names
def names(word, *paths, root=Path("/nowhere")):
    """What it stands for among these paths, each with other contents unless "path=contents" says so."""
    files = [(p.partition("=")[0], p.partition("=")[2] or p) for p in paths]
    got, several = letgo.meant(word, files, root)
    return several or sorted(got)


def test_a_path_names_that_file_alone(tmp_path):
    """As a pattern of --exclude it took each path that ends so, in letters of either kind. The tool itself tells
    scripts to name a file so."""
    some = ("src/util.py", "engine/src/util.py", "src/Util.py", "src/util.py.bak", "main.py")
    assert names("src/util.py", *some) == ["src/util.py"] == names("./src/util.py", *some)
    assert names("src/Util.py", *some) == ["src/Util.py"] == names("src\\Util.py", *some)
    assert names("'src/util.py'", *some) == ["src/util.py"]
    assert names("engine", *some) == ["engine/src/util.py"] == names("engine/src/", *some)
    # with a name that is a pattern too
    routes = ("pages/[id].tsx", "pages/d.tsx", "pages/[slug].tsx", "old/pages/[id].tsx", "a?.c", "ab.c")
    assert names("pages/[id].tsx", *routes) == ["pages/[id].tsx"] and names("a?.c", *routes) == ["a?.c"]
    assert names("[slug].tsx", *routes) == ["pages/[slug].tsx"]
    # what is on this disk, as a shell completes it
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "util.py").write_text("x")
    assert names(str(tmp_path / "src" / "util.py"), *some, root=tmp_path) == ["src/util.py"]


def test_a_word_that_fits_several_things_names_none(shell, registry):
    some = ("src/util.py", "engine/src/util.py", "src/Util.py", "main.py")
    assert names("util.py", *some) == ["engine/src/util.py", "src/Util.py", "src/util.py"]
    assert names("SRC/UTIL.PY", *some) == ["engine/src/util.py", "src/Util.py", "src/util.py"]
    assert names("lib", "a/lib/x.c", "a/lib/y.c", "b/lib/x.c") == ["a/lib", "b/lib"]
    assert names("[id].tsx", "a/[id].tsx", "b/[id].tsx", "i.tsx") == ["a/[id].tsx", "b/[id].tsx"]
    # one thing, wherever it is, or several that hold the same
    assert names("main.py", *some) == ["main.py"] == names("MAIN.py", *some)
    assert names("util.py", "a/util.py=1", "b/util.py=1") == ["a/util.py", "b/util.py"]
    assert names("lib", "a/lib/x.c=1", "b/lib/x.c=1") == ["a/lib/x.c", "b/lib/x.c"]
    assert names("lib", "a/lib/x.c=1", "b/lib/y.c=1") == ["a/lib", "b/lib"]
    assert names("pack.zip", "a/pack.zip", "a/pack.zip!/x.c") == ["a/pack.zip", "a/pack.zip!/x.c"]
    # a pattern is one that says so
    assert names("*util.py", *some) == ["engine/src/util.py", "src/Util.py", "src/util.py"]
    assert names("nothing.c", *some) == [] == names("", *some) == names(".", *some)

    sid = project(shell, "Engine", **{"a/util": code(1), "b/util": code(2), "b/more": code(3)})
    done, out = shell["run"]("disclaim", "util.py", "--yes")
    assert done == 'nothing was signed: "util.py" can mean src/a/util.py and src/b/util.py, and these differ. Name ' \
        'one by its whole path, as it stands here, or all of them with a pattern, as "*util.py"'
    assert make_client(registry).stamp(sid)["disclaimed"] == 0
    assert shell["run"]("disclaim", "src/a/util.py", "--yes")[0] == 0 and found(registry, 1) == {}
    assert list(found(registry, 2)) == [sid] and shell["run"]("disclaim", "*util.py", "--yes")[0] == 0
    assert found(registry, 2) == {} and list(found(registry, 3)) == [sid]


def test_a_long_path_shows_which_file_it_is(shell, registry):
    """Cut at its end, two files in a deep folder looked alike, and the owner signed about one of them."""
    deep = "/".join(f"Region{k:02d}" for k in range(30))
    paths = [f"{deep}/{name}.py" for name in ("Own", "Vendor")]
    assert len(deep) > 200 and hints.tidy(paths[0], 160) == hints.tidy(paths[1], 160)
    for most in (60, 100, 160):
        assert len(hints.short(paths[0], most)) <= most and hints.short(paths[0], most).endswith("/Own.py")
        assert hints.short(paths[0], most).startswith("Region00/") and " ... " in hints.short(paths[0], most)
    assert hints.short("a\x1b[2Jb") == "a [2Jb" and hints.short("src/x.c", 160) == "src/x.c"
    sid = project(shell, "Deep", **{f"{deep}/Own": code(1), f"{deep}/Vendor": code(2), "main": code(3)})
    c = own(registry, "Someone Else")
    stamped(c, 9, shipped=[2])
    a_week_passes(registry)
    done, out = at_terminal(shell, typed=["n", "n"])
    assert done == 0 and out.count(f"src/{deep}/Vendor.py") == 2 and "Own.py" not in out
    assert make_client(registry).stamp(sid)["disclaimed"] == 0


# ---------------------------------------------------------------- what is signed with one word
def test_the_yes_of_a_registration_signs_nothing_away(shell, registry):
    """At a terminal, `register --yes` signed at once that older files are not the owner's. The one question before
    that had named twelve of fourteen."""
    ext = shell["game"] / "ext"
    ext.mkdir()
    for k in range(14):
        (ext / f"part{k:02d}.py").write_bytes(code(600 + k))
    assert shell["register"](typed=[*THEIRS, "y"], last="")[0] == 0
    first = shell["last"][-1]
    for k in range(14):
        (ext / f"part{k:02d}.py").write_bytes(b"# Copyright (c) 2019 Rival Works\n" + code(700 + k))
    done, out = shell["register"]("--version", "2", "--yes", typed=["", "n", "n", "n"], last="")
    assert done == 0 and "Register them?" not in out and out.count("Are they yours?") == 1 == out.count("Sign that?")
    assert "    ext/part13.py\n" in out.partition("You are about to sign")[2] and "Nothing was signed." in out
    assert make_client(registry).stamp(first)["disclaimed"] == 0
    # in `grantstamp disclaim FILE --yes` it is about just that
    assert shell["run"]("disclaim", "ext/part13.py", "--stamp", first, "--yes")[0] == 0
    assert make_client(registry).stamp(first)["disclaimed"] == 1


def test_an_archive_goes_with_its_files_from_another_computer_too(shell, registry, monkeypatch):
    game = shell["game"].parent / "pack"
    zipped(game / "lib" / "pack.zip", inside=code(41), more=code(42))
    sid = project(shell, "Pack", main=code(44))
    monkeypatch.setattr("grantstamp.letgo.kept_lists", dict)
    done, out = shell["run"]("disclaim", "pack.zip!/inside.py", "--path", str(game), "--yes")
    assert done == 0 and make_client(registry).stamp(sid)["disclaimed"] == 1 and "    lib/pack.zip\n" not in out
    done, out = shell["run"]("disclaim", "pack.zip!/more.py", "--path", str(game), "--yes")
    assert done == 0 and "    lib/pack.zip\n    lib/pack.zip!/more.py\n" in out
    assert make_client(registry).stamp(sid)["disclaimed"] == 3


def test_a_list_that_went_in_part_says_so(shell, registry, monkeypatch):
    sid = project(shell, "Many", **{f"f{k}": code(k) for k in range(7)})
    monkeypatch.setattr(claims, "MAX_DISCLAIMED", 2)
    real, sent = Client.disclaim, []

    def disclaim(self, stamp, shas, **kw):
        sent.append(len(shas))
        if len(sent) == 3:
            raise RegistryError(409, "this stamp is suspended")
        return real(self, stamp, shas, **kw)
    monkeypatch.setattr(Client, "disclaim", disclaim)
    done, out = shell["run"]("disclaim", "src/f[0-5].py", "--yes")
    assert done == 1 and f"  Many ({sid}) let go of 4 files\n" in out
    assert f"  NOT DONE for 2 of the 6 files of Many ({sid}): this stamp is suspended\n" in out
    assert "What you signed is kept in" in out and make_client(registry).stamp(sid)["disclaimed"] == 4


# ---------------------------------------------------------------- the next release
def test_the_next_release_names_each_file_that_was_let_go_of(shell, registry):
    """One of under 1 KiB, and one that another stamp of the owner still claims, were claimed again without a word."""
    small = (MOON + "def tiny(a, b):\n    return a * 7 + b\n" + "".join(
        f"def tiny_{k}(a): return a + {k * 31}\n" for k in range(12))).encode()
    assert 128 < len(small) < 1024
    (shell["game"] / "src" / "small.py").write_bytes(small)
    assert shell["register"](typed=THEIRS)[0] == 0
    other = project(shell, "Other", util=(shell["game"] / "src" / "util.py").read_bytes(), own=code(50))
    for name in ("src/small.py", "src/util.py"):
        assert shell["run"]("disclaim", name, "--title", "Moonrise", "--yes")[0] == 0
    done, out = shell["register"]("--version", "2")   # nobody is there
    assert done == 0 and "left out without asking: 2 files that another stamp of yours let go of." in out
    assert "\n    src/small.py\n    src/util.py\n" in out and last_stamp(shell, registry)["files"] == 2
    assert list(found(registry, 50)) == [other]
    # what the owner registers again after that is theirs, whatever they signed before
    c = own_client(shell, registry)
    files = {"files": [entry_of(shell, "src/small.py"), entry_of(shell, "src/util.py")]}
    for e in files["files"]:
        e["path"] = "#0"
    assert len(c.register(files, title="Moonrise", dry_run=True)["let_go_before"]) == 2
    c.register(files, title="Moonrise")
    assert c.register(files, title="Moonrise", dry_run=True)["let_go_before"] == []


@pytest.mark.parametrize("fails", [429, 500, 503, "timeout"])
def test_a_question_that_fails_stops_no_release(shell, registry, monkeypatch, fails):
    (shell["game"] / "third_party" / "tool.py").write_bytes(code(41))
    alpha = project(shell, "Alpha", util=code(41), main=code(42))
    away(shell, alpha)
    real, asked = Client.claiming, []

    def claiming(self, shas):
        asked.append(1)
        if len(asked) <= down:
            raise httpx.ReadTimeout("no answer") if fails == "timeout" else RegistryError(fails, "it is busy")
        return real(self, shas)
    monkeypatch.setattr(Client, "claiming", claiming)
    down = 99
    done, out = shell["register"](typed=[*THEIRS, "y"], last="")
    assert done == 0 and asked and "registered stamp" in out
    why = "it could not be reached" if fails == "timeout" else "it is busy"
    assert "\nnote: the registry could not say whether earlier stamps of yours claim what is not yours now: " \
           f"{why}. The next release asks it again.\n" in out
    down = 0
    done, out = shell["register"]("--version", "2")
    assert done == 0 and "Earlier stamps of yours claim files that you now say are not yours" in out


def test_alerts_say_what_they_are_about(shell, registry, monkeypatch):
    """Those about an appeal, and any that a newer registry sends, were three times "None"."""
    some = [("appealed", {"case": "case_1"}),
            ("appeal_decided", {"case": "case_1", "status": "rejected", "note": "x"}),
            ("match", {"band": "exact", "use": "port", "ptype": "anonymous", "principal": "p"}),
            ("something", {"x": 1})]
    monkeypatch.setattr(Client, "alerts", lambda self, since=0: {
        "alerts": [{"kind": k, "ts": 1, "stamp_id": "stamp_x", "detail": d} for k, d in some], "summary": []})
    out = shell["run"]("alerts")[1]
    assert "None" not in out and "case case_1: the claimant appealed the decision." in out
    assert "the appeal in case case_1 was decided: rejected (x)." in out and "band=exact use=port" in out
    assert "this version of grantstamp does not know such an alert" in out
    assert app_module.alert_text({"kind": "appealed", "detail": {"case": "c"}}).startswith("case c: the claimant")
    assert "was decided: upheld" in app_module.alert_text({"kind": "appeal_decided", "detail": {"status": "upheld"}})

