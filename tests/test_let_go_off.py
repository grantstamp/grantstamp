"""0.7.10: letting go of single files is built, and a registry has it off until its operator turns it on. Off means that
nothing of it is offered, asked, told or counted. What an owner signed while it was on holds all the same."""

import json

import pytest

from conftest import restart
from grantstamp.client import DISCLAIM, SALTED, RegistryError
from test_disclaim import (THEIRS, asked, entry_of, found, last_stamp, made, own, own_client, problems, sha, shell,
                           stamped)
from test_portability import cosign, owner_at, peer_entry, _registry

try:
    from grantstamp_server import store as store_module
    from grantstamp_server.config import Settings
except ImportError:  # pragma: no cover
    pytest.skip("grantstamp-server not installed", allow_module_level=True)

assert shell   # the fixture


@pytest.fixture()
def registry(registry):
    return restart(registry, letting_go=False)


def a_week_passes(registry):
    """As the registry itself does what it does once a week, with its other work."""
    app = registry["app"]
    app.state.store.db.execute("UPDATE stamps SET created = created - ?", (store_module.WEEK,))
    app.state.store.db.execute("DELETE FROM meta WHERE k = 'lists_shown'")
    app.state.cache.clear()
    app.state.sweep()


def test_it_is_off_until_an_operator_turns_it_on(monkeypatch, tmp_path):
    monkeypatch.undo()   # the tests turn it on
    monkeypatch.setenv("GRANTSTAMP_DB", f"sqlite:///{tmp_path}/r.db")
    assert Settings().letting_go is False and Settings.from_env().letting_go is False
    for value, on in (("1", True), ("0", False), ("", False), ("yes", False)):
        monkeypatch.setenv("GRANTSTAMP_LETTING_GO", value)
        assert Settings.from_env().letting_go is on, value


def test_it_is_not_offered_and_nothing_is_signed(registry):
    c = own(registry)
    sid = stamped(c, 1, 2)
    entries, before = len(c.log()), c.stamp(sid)
    assert not c.supports(DISCLAIM) and c.supports(SALTED)
    for ask in (lambda: c.disclaim(sid, [sha(1)]), lambda: c.questions(), lambda: c.claiming([sha(1)])):
        with pytest.raises(RegistryError) as e:
            ask()
        assert e.value.status == 404 and "does not let a stamp let go of single files" in str(e.value.detail)
    assert len(c.log()) == entries and c.stamp(sid) == before and found(registry, 1) == {sid: "exact"}
    assert problems(c, sid) == []


def test_nobody_is_asked_or_told_of_a_list(registry):
    """What others ship and do not claim is stored with their stamps, as in 0.7.9, and nobody hears of it."""
    first, lists, store = own(registry, "First Come"), own(registry, "Ships It"), registry["app"].state.store
    old = stamped(first, 1, 2, 3)
    theirs = stamped(lists, 10, shipped=[1, 4, 7])
    a_week_passes(registry)
    # the earlier owner gets no alert, the later one no question, and the owner of the list no reminder of it
    later = own(registry, "Comes Later")
    for c, files in ((later, [made(4), made(5)]), (lists, [made(7), made(6)])):
        for kw in ({"dry_run": True}, {}):
            res = c.register({"files": files}, title="Mine", **kw)
            assert (res["listed_by_others"], res["listed_before"], res["let_go_before"]) == ({}, [], {})
    a_week_passes(registry)
    assert [asked(c) for c in (first, lists, later)] == [[], [], []]
    for rows in ("lists WHERE shown = 1", "questions", "disclaimers"):
        assert store.db.one(f"SELECT COUNT(*) AS n FROM {rows}")["n"] == 0, rows
    assert lists.stamp(theirs)["shipped"] == 3 and found(registry, 1) == {old: "exact"}


def test_turned_on_later_it_asks_about_the_lists_from_before(registry):
    first, lists = own(registry, "First Come"), own(registry, "Ships It")
    stamped(first, 1, 2, 3)
    stamped(lists, 10, shipped=[1])
    a_week_passes(registry)
    assert asked(first) == []
    restart(registry, letting_go=True)
    first.http = lists.http = registry["http"]
    a_week_passes(registry)
    assert [a["detail"] for a in asked(first)] == [{"files": 1, "owners": 1}]
    assert [q["sha256"] for q in first.questions()] == [sha(1)]


def test_what_was_signed_while_it_was_on_holds(registry):
    """An operator can turn it off again. The file is not claimed again for that, and an audit finds the statement."""
    restart(registry, letting_go=True)
    c, store = own(registry), registry["app"].state.store
    sid = stamped(c, 1, 2, 3)
    c.disclaim(sid, [sha(1)])
    restart(registry, letting_go=False)
    c.http = registry["http"]
    assert not type(c)(c.base, c.key, http=c.http).supports(DISCLAIM)
    assert c.stamp(sid)["disclaimed"] == 1 and problems(c, sid) == [] and found(registry, 1) == {}
    assert [x["files"] for x in c.disclaimers(sid)] == [[sha(1)]]
    a_week_passes(registry)
    assert found(registry, 1) == {} and store.let_go_known(sid) == 1
    # the next release hears of it, and a program that knows nothing of it is refused
    said = c.register({"files": [made(1), made(4)]}, title="Next", dry_run=True)
    assert list(said["let_go_before"]) == ["0"]
    with pytest.raises(RegistryError) as e:
        c._request("POST", f"/v1/stamps/{sid}/files", {"files": [made(1)]}, sign=True)
    assert e.value.status == 409 and "let go of" in str(e.value.detail)


def test_a_stamp_that_let_go_of_files_moves_only_to_a_registry_that_has_it_on(tmp_path, monkeypatch):
    """Another one would have to keep what it does not offer. Nothing is stored there, and the stamp stays as it is."""
    from grantstamp import portable, witness
    from grantstamp.crypto import generate_key

    w_text, w_vkey = witness.new_key("github.com/x/witness")
    a = _registry(tmp_path, "a", witness_vkey=w_vkey)
    b = _registry(tmp_path, "b", witness_vkey=w_vkey, peers=json.dumps([peer_entry(a)]))
    pair, key = {"witness": witness.load_signer(w_text), "tmp": tmp_path}, generate_key()
    (at_a, oid), (at_b, _oid) = owner_at(a, key), owner_at(b, key)
    uploads = {}
    for title, seeds in (("Courier", (1, 2)), ("Plain", (3,))):
        kept = []
        sid = at_a.register({"files": [made(s) for s in seeds]}, title=title,
                            keep=lambda _sid, _i, upload, kept=kept: kept.append(upload))["stamp"]["id"]
        for i, upload in enumerate(kept):
            (tmp_path / "bundles" / sid).mkdir(parents=True, exist_ok=True)
            (tmp_path / "bundles" / sid / f"{i}.json").write_text(json.dumps(upload))
        uploads[title] = sid
    at_a.disclaim(uploads["Courier"], [sha(1)])
    cosign(pair, a)
    b["settings"].letting_go = False
    doc = portable.build_export(at_a, oid, bundles=tmp_path / "bundles")
    got = at_a.move_ticket(oid, b["url"], [s["stamp"] for s in doc["stamps"]])
    items = {s["stamp"]: s for s in doc["stamps"]}
    entries = len(at_b.log())
    with pytest.raises(RegistryError) as e:
        at_b.import_stamp(a["url"], got["ticket"], items[uploads["Courier"]])
    assert e.value.status == 409 and "this stamp let go of files" in str(e.value.detail)
    assert len(at_b.log()) == entries
    assert at_b.import_stamp(a["url"], got["ticket"], items[uploads["Plain"]])["stamp"]["title"] == "Plain"


# ---------------------------------------------------------------- the commands
def test_the_commands_say_what_there_is_instead(shell, registry):
    """An owner who finds that a file is not theirs hears which earlier stamps claim it, and what takes them back."""
    assert shell["register"](typed=THEIRS)[0] == 0
    earlier = shell["last"][-1]
    done, out = shell["run"]("disclaim", "src/util.py")
    assert done == ("a stamp at this registry cannot let go of single files. `grantstamp withdraw <stamp>` takes a "
                    "whole stamp back")
    done, out = shell["register"]("--version", "2", typed=["src/util.py", "y"], last="y")
    assert done == 0 and "Earlier stamps of yours claim files that you now say are not yours." in out
    assert "`grantstamp withdraw <stamp>` takes a whole stamp back, with all of its files:" in out
    assert f"({earlier})" in out and "src/util.py" in out and "disclaim" not in out and "et go of" not in out
    assert {p for _m, p in shell["asked"]}.isdisjoint({"/v1/questions", "/v1/claiming"})
    assert last_stamp(shell, registry)["files"] == 2 and own_client(shell, registry).stamp(earlier)["disclaimed"] == 0
    # a build job says it too, and leaves the file out without another word
    done, out = shell["register"]("--version", "3")
    assert done == 0 and "disclaim" not in out and last_stamp(shell, registry)["files"] == 2


def test_a_registration_asks_nothing_about_what_others_list(shell, registry):
    lists = own(registry, "Ships It")
    lists.register({"files": [made(70)], "shipped": [entry_of(shell, "src/util.py")["sha256"]]}, title="Other")
    a_week_passes(registry)
    done, out = shell["register"](typed=THEIRS)
    assert done == 0 and "say that" not in out.split("NOT REGISTERED")[0] and last_stamp(shell, registry)["files"] == 3
    assert {p for _m, p in shell["asked"]}.isdisjoint({"/v1/questions", "/v1/claiming"})
