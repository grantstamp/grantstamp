"""0.7.10: rules of letting go of files that no other test holds to. Each was found by taking one rule out of the code
and seeing that every test still passed."""

import json
from pathlib import Path

import httpx
import pytest

from conftest import make_client
from grantstamp import claims, letgo, mirror, report as R
from grantstamp.client import HIDDEN, Client, RegistryError
from grantstamp.crypto import generate_key, public_jwk, thumbprint
from grantstamp.fingerprint import REF_CAP, Options, fingerprint
from grantstamp.fingerprint.bundle import entry_from_bytes
from grantstamp.util import sha256_hex
from test_disclaim import (ALIKE, THEIRS, a_week_passes, case, code, entry_of, lister, made, own, problems, project,
                           sha, shell, stamped, zipped)
from test_mirror import policy_of, source
from test_origin import ca, game, new_owner, reg, studio
from test_portability import _made, cosign, owner_at, pair, portable
from test_report import MINE, NOT_MINE, entry, paths, release

try:
    from grantstamp_server import store as store_module
except ImportError:  # pragma: no cover
    pytest.skip("grantstamp-server not installed", allow_module_level=True)

assert all((shell, pair, ca, reg, studio))   # the fixtures
SMALL = entry_from_bytes(b"int small(void) { return 42; }\n" * 4, "small.c", Options(cap=REF_CAP))


# ---------------------------------------------------------------- who is asked about what
def test_a_statement_holds_after_its_stamp_is_withdrawn(registry):
    """The owner signed that the file is not theirs. Once the stamp was withdrawn, the next release claimed it again
    without a word (0.7.10, the last look). Another stamp lists the file too, and goes on doing so."""
    c, store = own(registry), registry["app"].state.store
    sid = stamped(c, 1, 2)
    stamped(c, 3, shipped=[1], title="Another")
    c.disclaim(sid, [sha(1)])
    said = c.log()[-1]["seq"]
    assert store.disowned(c.oid, [sha(1)]) == {sha(1): said}
    c.withdraw(sid)
    assert store.disowned(c.oid, [sha(1)]) == {sha(1): said}


def test_a_question_ends_when_nobody_lists_the_file_any_more(registry):
    c, other = own(registry, "First"), own(registry, "Ships It")
    stamped(c, 1, 2)
    listing = stamped(other, 10, shipped=[1])
    stamped(other, 11, shipped=[2])
    a_week_passes(registry)
    assert {f["sha256"] for f in c.questions()} == {sha(1), sha(2)}
    other.withdraw(listing)
    a_week_passes(registry)
    assert {f["sha256"] for f in c.questions()} == {sha(2)}


def test_a_file_too_small_to_be_a_copy_is_in_no_question(registry):
    """Neither where the owner's own stamps say two things of it, nor before a registration. A client leaves such files
    out of its list, but one could send them."""
    assert SMALL["size"] < 1024
    c, other, third = own(registry), own(registry, "Ships It"), own(registry, "Later")
    c.register({"files": [made(1), SMALL]}, title="Moonrise")
    c.register({"files": [made(2)], "shipped": sorted([SMALL["sha256"], sha(1)])}, title="Another")
    assert [f["sha256"] for f in c.questions()] == [sha(1)]
    other.register({"files": [made(3)], "shipped": sorted([SMALL["sha256"], sha(4)])}, title="Library")
    a_week_passes(registry)
    dry = third.register({"files": [SMALL, made(4)]}, title="Game", dry_run=True)
    assert dry["listed_by_others"] == {"1": 1}


def test_a_file_that_somebody_else_signed_is_not_named_as_listed(reg, tmp_path, ca, studio):
    """It carries no claim, so there is nothing to ask about it."""
    files = fingerprint(game(tmp_path, ca, studio, "build", "courier-engine"), Options(cap=REF_CAP, signatures=True))
    at = {e["path"]: i for i, e in enumerate(files["files"])}
    other, _ = new_owner(reg, "Ships It")
    other.register({"files": [made(3)], "shipped": sorted(e["sha256"] for e in files["files"])}, title="Library")
    a_week_passes(reg)
    dry = new_owner(reg, "Later")[0].register(files, title="Courier", dry_run=True)
    assert dry["third_party"] == 1 and dry["listed_by_others"] == {str(at["notes.txt"]): 1}


def test_a_case_holds_no_file_that_the_stamp_never_claimed(registry):
    c, store = own(registry), registry["app"].state.store
    sid = stamped(c, 3, 4)
    store.db.execute("UPDATE files SET third_party = 1 WHERE sha256 = ?", (sha(3),))   # as one that another signed
    case(store, sid)
    c.withdraw(sid)
    assert store.barred(c.oid, [sha(3), sha(4)]) == {sha(4): sid}


def test_a_moved_stamp_brings_up_what_other_stamps_say(pair):
    """What it lists is a question about the stamps that claim it there, and what others list is one about itself."""
    a, b, bundles, key = pair["a"], pair["b"], pair["tmp"] / "bundles", generate_key()
    for one in (a, b):
        one["settings"].limits.update(dict.fromkeys(one["settings"].limits, 100_000))
    at_a, oid = owner_at(a, key)
    at_b, _ = owner_at(b, key)
    other, _ = owner_at(b, generate_key(), "Ships It")

    def keep(sid, i, upload):
        (bundles / sid).mkdir(parents=True, exist_ok=True)
        (bundles / sid / f"{i}.json").write_text(json.dumps(upload))
    shas = {s: _made(s)["sha256"] for s in range(1, 9)}
    at_b.register({"files": [_made(1), _made(2)]}, title="Stays here")
    other.register({"files": [_made(7)], "shipped": [shas[3]]}, title="Library")
    b["store"].db.execute("UPDATE stamps SET created = created - ?", (store_module.WEEK,))
    b["store"].db.execute("DELETE FROM meta WHERE k = 'lists_shown'")
    b["store"].renew_lists()
    assert at_b.questions() == []
    sid = at_a.register({"files": [_made(3), _made(4)], "shipped": [shas[1]]}, title="Moves", keep=keep)["stamp"]["id"]
    cosign(pair, a)
    [item] = portable.build_export(at_a, oid, bundles=bundles)["stamps"]
    at_b.import_stamp(a["url"], at_a.move_ticket(oid, b["url"], [sid])["ticket"], item)
    assert {f["sha256"]: (f["own"], f["owners"]) for f in at_b.questions()} == {
        shas[1]: (True, 0), shas[3]: (False, 1)}


# ---------------------------------------------------------------- what a case holds
def test_what_a_case_suspended_is_free_again_when_it_ends_for_the_owner(registry):
    """The operator's own suspension holds until they say otherwise. One that came with a case ends with it."""
    c, store = own(registry), registry["app"].state.store
    sid = stamped(c, 1, 2)
    did = case(store, sid, "upheld")
    store.set_stamp_status(sid, "suspended", cause={"case": did})
    c.withdraw(sid)
    with pytest.raises(RegistryError):
        stamped(c, 1, title="Again")
    store.db.execute("UPDATE disputes SET status = 'rejected' WHERE id = ?", (did,))
    stamped(c, 1, title="Again")


def test_a_stamp_that_claims_a_held_file_can_change_its_policy(registry):
    """The owner took the file out of one stamp while a case held that. Another stamp of theirs claimed it before, and
    so did one of another owner, who has to agree to the change."""
    c, store, together = own(registry), registry["app"].state.store, {"policy": ALIKE, "exclusive": False}
    noticed, other = stamped(c, 1, 2, **together), stamped(c, 1, 3, title="Another", **together)
    stamped(own(registry, "Both Of Us"), 1, 4, title="Library", **together)
    case(store, noticed)
    c.disclaim(noticed, [sha(1)])
    assert store.barred(c.oid, [sha(1)]) == {sha(1): noticed}
    assert c.set_policy(other, {"preset": "open"})["pending"] is True


# ---------------------------------------------------------------- what the registry keeps
def test_a_statement_is_worked_out_again_after_another_about_the_same_upload(registry):
    """Both write what stays of the upload's files. The later one would lose what the first had written."""
    c, store = own(registry), registry["app"].state.store
    sid = stamped(c, 1, 2, 3)
    ready = store.closing(sid, [sha(1)])
    assert store.as_read(sid, [sha(1)], ready)
    c.disclaim(sid, [sha(2)])
    assert not store.as_read(sid, [sha(1)], ready)
    c.disclaim(sid, [sha(1)])
    assert problems(c, sid) == []


def test_a_withdrawn_stamp_keeps_what_it_let_go_of_and_not_the_salt(registry):
    """With the salt, whoever guesses the file could see in the public statement that it was this one. Which files the
    stamp let go of stays known to the registry alone, so that the owner's later stamps go by it (0.7.10)."""
    c, store = own(registry), registry["app"].state.store
    sid = stamped(c, 1, 2, 3, shipped=[9])
    c.disclaim(sid, [sha(1)])
    assert [len(r["salt"]) for r in store.db.query("SELECT salt FROM disclaimers")] == [32]
    c.withdraw(sid)
    assert [r["salt"] for r in store.db.query("SELECT salt FROM disclaimers")] == [""]
    assert [r["sha256"] for r in store.db.query("SELECT sha256 FROM shipped")] == [sha(1)]   # and not what it listed


def test_only_what_a_stamp_let_go_of_makes_its_marker_void(registry):
    c, store = own(registry), registry["app"].state.store
    sid = stamped(c, 1, 2, shipped=[9])
    c.disclaim(sid, [sha(1)])
    assert store.void_markers({(sid, sha(s)) for s in (1, 2, 9)}) == {(sid, sha(1))}


def test_the_page_of_a_stamp_counts_no_file_that_it_let_go_of_as_signed_by_another(registry):
    c = own(registry)
    sid = stamped(c, 1, 2, 3)
    before = c.stamp(sid)
    c.disclaim(sid, [sha(1)])
    after = c.stamp(sid)
    changed = {k for k in after if after[k] != before.get(k)}
    assert after["disclaimed"] == 1 and changed <= {"disclaimed", "updated", "bytes"}, changed


# ---------------------------------------------------------------- what an audit sees
def test_an_audit_names_a_key_of_the_registrys_own_that_signed_a_statement(registry, monkeypatch):
    """A registry gives the owner another key, and signs with it that a file is not theirs. Its log has that statement.
    What gives it away is that the log has no such key of theirs."""
    c, store = own(registry), registry["app"].state.store
    sid = stamped(c, 1, 2, 3)
    key, salt = generate_key(), "0" * 32
    kid = thumbprint(public_jwk(key))
    jws = claims.sign(key, "disclaim", stamp=sid, n=1, files=claims.disclaimed_digest([sha(1)], salt))
    store.keep_disclaimers(sid, c.oid, [([sha(1)], kid, jws, salt)])
    real = Client.proof

    def proof(self, s, **kw):
        out = real(self, s, **kw)
        out["owner"]["keys"].append({"kid": kid, "jwk": public_jwk(key)})
        return out
    monkeypatch.setattr(Client, "proof", proof)
    got = c.audit([sid], witness=None, check_dns=False)["stamps"][0]
    assert got["let_go"] == 1 and any(
        f"key {kid[:12]} is not the key logged when the owner was created" in n for n in got["notes"]), got


@pytest.mark.parametrize("n", [0, -1, True, "1", None])
def test_an_audit_takes_no_statement_without_a_number_of_files(registry, monkeypatch, n):
    """It would count for nothing, or take from what the others count."""
    c, salt, real = own(registry), "0" * 32, Client.proof
    sid = stamped(c, 1, 2)
    jws = claims.sign(c.key, "disclaim", stamp=sid, n=n, files=claims.disclaimed_digest([], salt))
    monkeypatch.setattr(Client, "proof", lambda self, s, **kw: {**real(self, s, **kw), "disclaimers": [{"jws": jws}]})
    assert any("a statement about files that are not the owner's belongs to a different" in p or "does not verify" in p
               for p in problems(c, sid)), problems(c, sid)


@pytest.mark.parametrize("cache", ["for a minute", "for good"])
def test_a_mirror_keeps_a_stamp_whose_record_came_from_a_cache_at_first(registry, tmp_path, monkeypatch, cache):
    """The first answer is from before a statement. A mirror that looked once dropped the stamp. Then it took what it
    read past caches, and said nothing of what everybody else was shown. That has to be right too, once a cache can
    have no copy from before (0.7.10, the last look)."""
    c = own(registry)
    sid = stamped(c, 1, 2, 3)
    old = c.proof(sid)
    c.disclaim(sid, [sha(2)])
    src, real, seen, paused = source(registry), registry["http"], [], []
    monkeypatch.setattr(mirror, "_pause", paused.append)
    monkeypatch.setattr("grantstamp.client.READ_AGAIN", (0.0, 5.0, 60.0))

    def answer(request):
        path = request.url.raw_path.decode()
        if path == f"/v1/stamps/{sid}/proof" and (cache == "for good" or not paused):
            seen.append(path)
            return httpx.Response(200, json=old)
        got = real.request(request.method, path, content=request.content)
        return httpx.Response(got.status_code, content=got.content, headers={
            "content-type": got.headers.get("content-type", "application/json")})
    src.http = httpx.Client(transport=httpx.MockTransport(answer))
    rep = mirror.pull(src, tmp_path / "mirror", policy_of(registry), registry="http://testserver",
                      audit_record=mirror.record_problems)
    assert seen and paused == [60.0] and rep["records"] == 1
    if cache == "for good":   # it shows the statement only to who asks past caches
        assert len(rep["problems"]) == 1 and rep["problems"][0].startswith(sid) and HIDDEN in rep["problems"][0]
    else:
        assert rep["problems"] == []


def test_a_stamp_moves_with_so_many_statements_at_most(monkeypatch):
    monkeypatch.setattr(portable, "MAX_LATER", 2)
    with pytest.raises(portable.MoveError, match="disclaimers must list"):
        portable._let_go([{}] * 3, "stamp_x", lambda kid: None, set())
    assert portable._let_go([], "stamp_x", lambda kid: None, set()) == []


# ---------------------------------------------------------------- the command
def test_a_title_narrows_the_questions(shell, registry):
    project(shell, "Alpha", tool=code(950), main=code(951))
    project(shell, "Beta", tool=code(952), main=code(953))
    own(registry, "Ships It").register({"files": [made(70)], "shipped": sorted([sha(950), sha(952)])}, title="Library")
    a_week_passes(registry)
    for argv, some in (((), {sha(950), sha(952)}), (("--title", "Alpha"), {sha(950)}),
                       (("--title", "Beta"), {sha(952)})):
        assert {f["sha256"] for f in json.loads(shell["run"]("disclaim", *argv, "--json")[1])["files"]} == some


def test_older_contents_that_nothing_claims_any_more_are_not_told_of(shell, registry):
    """An earlier version of the file went before. So there is nothing left to say of it, and nothing to add --older
    for."""
    project(shell, "Alpha", util=code(50), main=code(51))
    assert shell["run"]("disclaim", sha256_hex(code(50)), "--yes")[0] == 0
    project(shell, "Alpha", util=code(52), main=code(51))
    done, out = shell["run"]("disclaim", "src/util.py", "--yes")
    assert done == 0 and "let go of 1 file" in out and "other contents" not in out


def test_a_project_that_claims_nothing_of_that_name_any_more_is_still_one_that_it_names(shell, registry):
    """Both had a src/util.py of their own, and one of them let go of it. The word can still mean the file on the disk
    of that one. So the command does not choose. When it did, the other project lost its own file (0.7.10, the last
    look)."""
    alpha, beta = project(shell, "Alpha", util=code(91), main=code(92)), project(shell, "Beta", util=code(93),
                                                                                 app=code(94))
    assert shell["run"]("disclaim", "src/util.py", "--title", "Beta", "--yes")[0] == 0
    done, out = shell["run"]("disclaim", "src/util.py", "--yes")
    assert str(done).startswith('nothing was signed: "src/util.py" names different files in 2 of your projects')
    assert [make_client(registry).stamp(s)["disclaimed"] for s in (alpha, beta)] == [0, 1]
    done, out = shell["run"]("disclaim", "src/util.py", "--title", "Alpha", "--yes")
    assert done == 0 and f"Alpha ({alpha}) let go of 1 file" in out


def test_an_archive_that_others_list_is_no_question(shell, registry):
    """What is in it is, as an archive is what is in it."""
    zipped(shell["game"] / "src" / "pack.zip", inside=code(41), more=code(42))
    other = own(registry, "Ships It")
    other.register({"files": [made(70)], "shipped": [entry_of(shell, "src/pack.zip")["sha256"]]}, title="Other")
    a_week_passes(registry)
    done, out = shell["register"](typed=THEIRS)
    assert done == 0 and "If you made it, keep it" not in out
    other.register({"files": [made(71)], "shipped": [sha256_hex(code(42))]}, title="More")
    a_week_passes(registry)
    done, out = shell["register"]("--version", "2", typed=["m"])
    assert done == 0 and "Other owners ship 1 file of these too" in out and "src/pack.zip!/more.py\n" in out


def test_what_another_stamp_of_the_owners_disowns_is_not_counted_as_others(shell, registry):
    """src/c.py is listed by others, and by another stamp of the owner's own. The question about it says both. But the
    sentence before the questions counts what others alone say."""
    lister(registry, shell, "src/util.py", "src/c.py")
    done, out = shell["register"](typed=[*THEIRS, "o", "n", "m"])
    assert done == 0 and "Other owners ship 2 files of these too" in out
    shell["answers"].unlink()   # as where another computer builds the next one
    (shell["home"] / "mine.json").unlink()
    done, out = shell["register"]("--version", "2", typed=[*THEIRS, "n", "m"])
    assert done == 0 and "Other owners ship 1 file of these too" in out, out


def test_a_project_that_is_one_archive_is_known_by_the_paths_in_it(shell, registry):
    """The archive has another name at each release. A file in it that is not the owner's had other contents before."""
    base = shell["game"].parent
    zipped(base / "one-1.0.zip", util=code(61), main=code(62), more=code(63))
    zipped(base / "one-1.1.zip", util=code(64), main=code(62), more=code(63))
    done, out = shell["run"]("register", str(base / "one-1.0.zip"), "--title", "One", "--yes")
    assert done == 0, out
    done, out = shell["run"]("register", str(base / "one-1.1.zip"), "--title", "One", "--version", "1.1",
                             typed=["util.py", "y", "", ""])
    assert done == 0 and "Earlier stamps of this project claim 1 file with other contents, at the same path" in out, out


@pytest.mark.parametrize("word, of", [
    ("art[1].py", {"src/art[1].py"}), ("art[12].py", {"src/art1.py", "src/art2.py"}), ("art?.py", {
        "src/art1.py", "src/art2.py"})])
def test_a_name_can_hold_what_a_pattern_does(word, of):
    files = [("src/art[1].py", "a"), ("src/art1.py", "b"), ("src/art2.py", "c")]
    assert letgo.meant(word, files, Path(".")) == (of, [])


# ---------------------------------------------------------------- what the owner said themself
def test_what_somebody_else_signed_is_no_word_of_the_owners(tmp_path):
    files = [entry("a.c"), entry("lib/signed.dll", kind="binary"), entry("x.c", "Bo Chen")]
    rep, _ = release(files, tmp_path, {"Bo Chen": NOT_MINE}, signed={"Studio": [1]})
    assert paths(rep, R.settled(rep).theirs) == ["lib/signed.dll", "x.c"]
    assert paths(rep, sorted(R.said_not_mine(rep))) == ["x.c"]


def test_a_copy_of_what_the_owner_refused_is_refused_and_an_archive_with_all_that_is_in_it(tmp_path):
    """Whatever an archive holds beside, it is no word about the archive. And what only came to a folder later was
    never spoken of."""
    lib = [entry("lib/bar/a.c", "Bo Chen"), entry("lib/bar/b.c", "Bo Chen")]
    own_ = [entry(f"src/{n}.c") for n in "abc"]
    release([*lib, *own_], tmp_path, {"lib/bar": NOT_MINE})
    came = entry("lib/bar/new.c")
    files = [*lib, came, entry("copy.c", "Bo Chen", sha=lib[0]["sha256"]), *own_,
             entry("all.zip", kind="zip"), entry("all.zip!/a.c", "Bo Chen", sha=lib[0]["sha256"]),
             entry("part.zip", kind="zip"), entry("part.zip!/b.c", "Bo Chen", sha=lib[1]["sha256"]),
             entry("part.zip!/new.c", sha=came["sha256"])]
    a = R.Answers.load(tmp_path / "answers.json")
    rep = R.make(files, a.ours)
    a.apply(rep)
    [names] = rep.open
    assert paths(rep, names.at) == ["copy.c", "all.zip!/a.c", "part.zip!/b.c"]
    names.answer = NOT_MINE
    while more := a.more(rep):   # they keep the copy of the one that only came there
        for x in more:
            x.answer = x.answer or MINE
        rep.lines = [*more, *rep.lines]
    assert set(paths(rep, sorted(R.said_not_mine(rep)))) == {
        "lib/bar/a.c", "lib/bar/b.c", "copy.c", "all.zip!/a.c", "all.zip", "part.zip!/b.c"}


def test_what_only_came_to_a_refused_folder_is_no_word_of_the_owners(tmp_path):
    """They were told that it is left out, and it can be their own. But a file there with the bytes of a refused one is
    refused, as they spoke of those."""
    lib = [entry("lib/bar/a.c", "Bo Chen"), entry("lib/bar/b.c", "Bo Chen")]
    own_ = [entry(f"src/{n}.c") for n in "abc"]
    release([*lib, *own_], tmp_path, {"lib/bar": NOT_MINE})
    files = [*lib, *own_, entry("lib/bar/again.c", sha=lib[0]["sha256"]), entry("lib/bar/new.c"),
             entry("lib/bar/new.c.meta", size=200), entry("lib/bar/later.zip", kind="zip"),
             entry("lib/bar/later.zip!/b.c", sha=lib[1]["sha256"]), entry("lib/bar/later.zip!/x.c")]
    rep, _ = release(files, tmp_path)
    assert rep.open == [] and all(p.startswith("lib/bar/") for p in paths(rep, R.settled(rep).theirs))
    assert set(paths(rep, sorted(R.said_not_mine(rep)))) == {
        "lib/bar/a.c", "lib/bar/b.c", "lib/bar/again.c", "lib/bar/later.zip!/b.c"}


@pytest.mark.parametrize("refused", [True, False])
def test_what_a_tool_made_is_refused_with_its_file_alone(tmp_path, refused):
    """A source map goes with its bundle. Unity's file for a folder goes with that, where all of it is refused."""
    files = [entry("web/app.js", "Bo Chen" if refused else "Ann Bolt"), entry("web/app.js.map"),
             entry("art/a.png", "Bo Chen"), *([] if refused else [entry("art/b.png"), entry("art/c.png")]),
             entry("art.meta", size=200), *(entry(f"src/{n}.c") for n in "abcd")]
    rep, _ = release(files, tmp_path, {"Bo Chen": NOT_MINE, "Ann Bolt": MINE})
    said = set(paths(rep, sorted(R.said_not_mine(rep))))
    assert said == ({"web/app.js", "web/app.js.map", "art/a.png", "art.meta"} if refused else {"art/a.png"})
