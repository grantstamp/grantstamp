"""0.7.10: an answer is about what a file holds, and not only about its place. The fourth independent review found that
a place which holds another file by now took the answer along, and that the answer about the old one was gone."""

import json
import random
import re

import pytest

import test_report
from grantstamp import report as R
from grantstamp import settle as S
from test_answers import OWN, about, edit, job, listing, said_of, terminal, write
from test_last_word import BO, OPEN, SRC, by_file, plain, put, said_of_shell
from test_report import MINE, NOT_MINE, NOT_SURE, Killed, claimed, code, entry, paths, release

shell = test_report.shell   # a terminal and a project
MOON = "# Copyright (c) 2026 Moon Harbor Games\n"
ANN = "# Copyright (c) 2019 Ann Bolt\n"


def at(path, other, *names, **kw):
    """The bytes of another file, at this path."""
    return entry(path, *names, sha=other["sha256"], **kw)


def looked(files, tmp_path, typed=("y",)):
    """A release at a terminal, which the owner signed."""
    rep, a, shown = terminal(files, tmp_path, list(typed))
    a.path = tmp_path / "answers.json"
    a.look(rep, R.settled(rep).ours)
    a.save()
    return rep


def asked(rep):
    return [paths(rep, x.at) for x in rep.open]


def says(rep):
    [line] = rep.open
    return R.describe(rep, line)[1]


# ---------------------------------------------------------------- what the owner refused, at another place
OLD, NEW = entry("util/hash.c"), entry("src/own_hash.c")   # somebody else's, and a file of the owner's


def refused(tmp_path, *more, names=()):
    """util/hash.c is not the owner's. The rest is, and they looked through it."""
    (tmp_path / "answers.json").unlink(missing_ok=True)
    files = [entry("util/hash.c", *names), NEW, *more, *OWN]
    release([entry("util/hash.c", "Bo Chen"), *files[1:]], tmp_path, {"Bo Chen": NOT_MINE})
    a = R.Answers.load(tmp_path / "answers.json")
    rep = R.make(files, a.ours)
    a.apply(rep, unsure=True)
    assert a.more(rep) == [] and "util/hash.c" not in claimed(rep)
    a.keep(rep)
    a.look(rep, R.settled(rep).ours)
    a.told(rep)


@pytest.mark.parametrize("stop", ["q", None, "^C"])
@pytest.mark.parametrize("copied", [True, False])
def test_a_stop_forgets_no_answer_about_what_lay_at_the_place(tmp_path, stop, copied):
    """util/hash.c was refused, and lies elsewhere now. A file of the owner's took its place, and they said "mine" of
    that one. At the next question they stopped. Then the refusal of the old one was gone, and a build job signed for
    it. So it was with a copy that had been left out with it."""
    refused(tmp_path, *[at("src/old.c", OLD)] * copied)
    files = [at("util/hash.c", NEW), at("src/old.c", OLD), entry("zlib.c", "Mark Adler"), *OWN]
    a, typed = R.Answers.load(tmp_path / "answers.json"), ["", "y", "m", stop]

    def ask(_):
        if (key := typed.pop(0)) == "^C":
            raise KeyboardInterrupt
        return key
    rep = R.make(files, a.ours)
    a.apply(rep)
    with pytest.raises(S.Stopped):
        S.settle(rep, a, lambda _: None, ask)
    assert not typed and ("not in this version: an earlier util/hash.c", NOT_MINE) in about(tmp_path)
    rep, _ = job(files, tmp_path)
    assert claimed(rep) == ["util/hash.c", *SRC] and asked(rep) == [["zlib.c"]]
    assert paths(rep, rep.follow) == ["src/old.c"] * (not copied)   # which a run that is new to it names
    # and so it stays, through any number of releases
    write(tmp_path, lambda doc: [q.update(answer=NOT_MINE) for q in doc["questions"] if not q["answer"]])
    for _ in range(2):
        rep, _ = job(files, tmp_path, looks=True)
        assert claimed(rep) == ["util/hash.c", *SRC] and not rep.open


@pytest.mark.parametrize("where", ["src/old.c", "util/old.c"])
def test_an_answer_that_is_changed_in_the_file_is_about_what_lies_there_now(tmp_path, where):
    """The owner moved the refused util/hash.c away, wrote one of their own, and put "mine" at its entry. That was taken
    for the file which the entry was written about. So a build job signed for that one, wherever it lay."""
    refused(tmp_path)
    write(tmp_path, lambda doc: [q.update(answer=MINE) for q in doc["questions"] if q["about"] == "util/hash.c"])
    files = [entry("util/hash.c", sha="5" * 64), at(where, OLD), NEW, *OWN]
    for _ in range(3):
        rep, _ = job(files, tmp_path)
        assert where not in claimed(rep) and "util/hash.c" in claimed(rep) and not rep.open
    assert said_of(tmp_path) == {"util/hash.c": MINE, where: NOT_MINE}
    # the same words about the file itself are a correction, and hold for its copies too
    refused(tmp_path)
    write(tmp_path, lambda doc: [q.update(answer=MINE) for q in doc["questions"] if q["about"] == "util/hash.c"])
    rep, _ = job([OLD, at(where, OLD), NEW, *OWN], tmp_path)
    assert {where, "util/hash.c"} < set(claimed(rep)) and not rep.open


def test_a_changed_answer_is_about_its_bytes_at_any_of_its_places(tmp_path):
    """Three files had the same bytes and one entry, "not mine". One of the three places holds another file by now. The
    owner wrote "open" there, and said "mine" at the terminal. The old word went on for the third place, though the
    same bytes lie at the two others. So the next build job stopped: "but you said that they are yours"."""
    three = [entry(f"lib/{n}.c", "Bo Chen", sha="a" * 64) for n in "xyz"]
    release([*three, *OWN], tmp_path, {"lib": NOT_MINE})
    write(tmp_path, lambda doc: [q.update(answer=OPEN) for q in doc["questions"] if q["answer"] == NOT_MINE])
    files = [*three[:2], entry("lib/z.c", "Bo Chen", sha="b" * 64), *OWN]
    rep, a, _ = terminal(files, tmp_path, ["", "y", "m", "m", "n"])
    a.path = tmp_path / "answers.json"
    a.save()
    assert claimed(rep) == ["lib/x.c", "lib/y.c", *SRC]
    for _ in range(2):
        rep, _ = job(files, tmp_path)
        assert claimed(rep) == ["lib/x.c", "lib/y.c", *SRC] and not rep.open
    assert said_of(tmp_path) == {"lib/x.c": MINE, "lib/y.c": MINE, "lib/z.c": NOT_MINE}


@pytest.mark.parametrize("comes", ["the same file", "another file of theirs"])
def test_a_changed_answer_is_not_about_what_the_entry_called_away(tmp_path, comes):
    """Two equal files of the owner's in one entry, and the last version held one of them. Then somebody else's took the
    place of that one, and something came to the other place. They wrote "not mine" at the entry, which says that the
    other file is not in this version. But it counted for that one too, and a file of the owner's dropped out."""
    own, seen, other = entry("src/a.py", "Bo Chen"), entry("src/seen.py"), entry("x/theirs.py", "Bo Chen")
    one = [own, at("src/b.py", own, "Bo Chen"), seen, *OWN]
    looked(one, tmp_path, ["", "y", "m"])
    looked([own, seen, *OWN], tmp_path, [])
    assert (("src/a.py, and 1 that is not in this version", MINE)) in about(tmp_path)
    write(tmp_path, lambda doc: [q.update(answer=NOT_MINE) for q in doc["questions"]])
    back = at("src/b.py", own, "Bo Chen") if comes == "the same file" else at("src/b.py", seen)
    files = [at("src/a.py", other, "Bo Chen"), back, *OWN]
    for _ in range(2):
        rep, _ = job(files, tmp_path)
        assert asked(rep) == [["src/b.py"]] and "src/a.py" not in claimed(rep)
    write(tmp_path, lambda doc: [q.update(answer=MINE) for q in doc["questions"] if not q["answer"]])
    for _ in range(2):
        rep, _ = job(files, tmp_path)
        assert not rep.open and "src/b.py" in claimed(rep) and "src/a.py" not in claimed(rep)


def test_what_was_theirs_until_the_answer_changed_is_asked_about_when_it_is_back(tmp_path):
    """Somebody else's file took the place of one of the owner's, and they changed its answer in the file. The one of
    theirs lay nowhere then, so the question about it was forgotten. When it was back, it counted as not theirs."""
    own, other = entry("src/a.py", "Bo Chen"), entry("x/theirs.py", "Bo Chen")
    looked([own, *OWN], tmp_path, ["", "y", "m"])
    write(tmp_path, lambda doc: [q.update(answer=NOT_MINE) for q in doc["questions"]])
    for _ in range(2):
        rep, _ = job([at("src/a.py", other, "Bo Chen"), *OWN], tmp_path)
        assert not rep.open and claimed(rep) == SRC
        assert about(tmp_path) == [("src/a.py", NOT_MINE), ("not in this version: an earlier src/a.py", "")]
    for _ in range(2):
        rep, _ = job([own, *OWN], tmp_path)
        assert asked(rep) == [["src/a.py"]] and claimed(rep) == SRC
    write(tmp_path, lambda doc: [q.update(answer=MINE) for q in doc["questions"] if not q["answer"]])
    rep, _ = job([own, *OWN], tmp_path)
    assert not rep.open and "src/a.py" in claimed(rep)


def test_not_mine_for_a_folder_covers_what_was_away_when_it_was_said(tmp_path):
    """The owner was not sure of third_party/z, and the last version was without two of its files. "Not mine" for the
    folder covers what comes there later, so these are no question when they are back. One was a copy of a file that
    has another version by then."""
    a, b, c = (entry(f"third_party/z/{n}.c") for n in "abc")
    d = at("third_party/z/d.c", a)
    looked([a, b, c, d, *OWN], tmp_path, ["u"])
    job([a, b, *OWN], tmp_path)
    assert ("third_party/z/ (2 files), and 2 that are not in this version", NOT_SURE) in about(tmp_path)
    write(tmp_path, lambda doc: [q.update(answer=NOT_MINE) for q in doc["questions"]])
    for _ in range(2):   # at a terminal, where "not sure" is asked about again
        rep, *_ = terminal([at("third_party/z/a.c", entry("x")), b, c, d, *OWN], tmp_path, [])
        assert claimed(rep) == SRC


def test_what_nobody_said_does_not_become_a_word_of_the_owner(tmp_path):
    """Two refused files have later versions, and copies of these were left out with them: the file says "not mine"
    there, and that nobody was asked. Then the places of the copies held other files, and the owner wrote "mine" at that
    entry. The old word went on for the old bytes, as if they had said it themselves. So the next stamp would have told
    the registry so."""
    own = [*OWN, *[entry(f"util/{n}.c") for n in "abcdefgh"]]
    release([*[entry(f"util/{n}.c", "Bo Chen") for n in "xy"], *own], tmp_path, {"Bo Chen": NOT_MINE})
    x, y = (entry(f"util/{n}.c", sha=sha * 64) for n, sha in ("x5", "y6"))
    rep, _ = job([x, y, at("src/k.c", x), at("src/e.c", y), *own], tmp_path)
    assert claimed(rep) == [e["path"] for e in own] and not rep.open and R.said_not_mine(rep) == set()
    write(tmp_path, lambda doc: [q.update(answer=MINE) for q in doc["questions"] if q.get("unasked")])
    text = (tmp_path / "answers.json").read_text()
    now = [entry("src/k.c", sha="7" * 64), entry("src/e.c", sha="8" * 64)]
    rep, _ = job([x, y, *now, *own], tmp_path)
    assert claimed(rep) == [e["path"] for e in [*now, *own]] and not rep.open
    assert about(tmp_path) == [("2 files, such as util/x.c", NOT_MINE), ("2 files, such as src/k.c", MINE)]
    rep, _ = job([at("lib/x.c", x), y, *now, *own], tmp_path)
    assert "lib/x.c" not in claimed(rep) and not rep.open and R.said_not_mine(rep) == set()
    # also where they stand in an answer that the owner gave for other files, with the mark that nobody was asked
    for said, k in ((MINE, now[0]), (NOT_SURE, at("src/k.c", x))):
        (tmp_path / "answers.json").unlink()
        a = R.Answers(path=tmp_path / "answers.json", kept=[R.Kept("names", "Bo Chen", NOT_MINE, done=True, files={
            "src/k.c": ("5" * 16, frozenset(["names: bo chen", "nobody was asked"])),
            "src/l.c": ("4" * 16, frozenset(["names: bo chen"]))})])
        a.save()
        write(tmp_path, lambda doc: [q.update(answer=said) for q in doc["questions"]])
        rep, a = job([k, *OWN], tmp_path)
        assert a.refused == {} and a.owned == ({"7" * 16: "src/k.c", "4" * 16: "src/l.c"} if said == MINE else {})
        assert a.doubted.get("5" * 16) == (None if said == MINE else "unsure")   # what they wrote is their word
    # nor for one of them that was away when they wrote it
    (tmp_path / "answers.json").write_text(text.replace('"src/k.c": "', '"src/k.c": "-'))
    assert [(x.answer, x.unasked, list(x.files)) for x in R.Answers.load(tmp_path / "answers.json").kept[1:]] == [
        (MINE, False, ["src/e.c"]), (NOT_MINE, True, ["src/k.c"])]


def test_what_was_refused_elsewhere_is_told_of_at_once(tmp_path):
    """The file says "not mine" of a folder that is gone, and has a question without an answer about the same bytes in
    src/. The owner said "mine" at that one, and nobody told them of the other word. A build job stopped for it."""
    lib, x = entry("third_party/six/a.c", "Bo Chen"), at("src/x.c", entry("third_party/six/a.c"), "Bo Chen")
    word, sha = frozenset(["names: bo chen"]), lib["sha256"][:16]
    a = R.Answers(names={"Bo Chen": NOT_MINE}, path=tmp_path / "answers.json", kept=[
        R.Kept("names", "Bo Chen", "", files={x["path"]: (sha, word)}),
        R.Kept("folder", "third_party/six", NOT_MINE, wide=True, files={lib["path"]: (sha, word)}, done=True,
               away={lib["path"]})])
    a.save()
    for said in (MINE, NOT_MINE):
        a.path.write_bytes(a.text)
        rep, b, shown = terminal([x, *OWN], tmp_path, ["m", said])
        assert "It is the same, byte for byte, as third_party/six/a.c, which is not yours." in shown
        b.path = a.path
        b.save()
        for _ in range(2):
            rep, _ = job([x, *OWN], tmp_path)
            assert claimed(rep) == ["src/x.c"] * (said == MINE) + SRC and not rep.open


@pytest.mark.parametrize("names", [("Bo Chen",), ()])
def test_an_answer_that_claims_less_leaves_a_question_about_what_lay_there(tmp_path, names):
    """The other way round: the entry said "mine", and the owner writes "not mine". The old file lies elsewhere now.
    They can have meant what lies there now, or both. So it is neither claimed nor left out without a word."""
    release([entry("src/x.c", "Bo Chen"), *OWN], tmp_path, {"Bo Chen": MINE})
    write(tmp_path, lambda doc: [q.update(answer=NOT_MINE) for q in doc["questions"]])
    files = [entry("src/x.c", "Bo Chen", sha="5" * 64), at("src/x1.c", entry("src/x.c"), *names), *OWN]
    for _ in range(2):
        rep, _ = job(files, tmp_path)
        assert claimed(rep) == SRC and asked(rep) == [["src/x1.c"]]
        assert ("It names Bo Chen." if names else
                "It is the same, byte for byte, as an earlier src/x.c, which is not yours.") in says(rep)
    for said in (MINE, NOT_MINE):
        first = (tmp_path / "answers.json").read_bytes()
        write(tmp_path, lambda doc: [q.update(answer=said) for q in doc["questions"] if not q["answer"]])
        for _ in range(2):   # it is asked once
            rep, _ = job(files, tmp_path)
            assert not rep.open and claimed(rep) == ["src/x1.c"] * (said == MINE) + SRC
        (tmp_path / "answers.json").write_bytes(first)


def test_an_answer_about_a_file_that_is_not_here_leaves_a_question(shell, registry):
    """The refused file lies elsewhere now, and one of the owner's at its place. They wrote "mine" there. The next
    command left that folder out with --exclude, so nobody could see which file they spoke of."""
    plain(shell)
    put(shell, {"util/hash.py": code(50, BO), "lib/x.py": code(51)})
    assert by_file(shell, ["src", "lib"])[0] == 0
    (shell["game"] / "util" / "hash.py").replace(shell["game"] / "lib" / "x.py")
    put(shell, {"util/hash.py": code(52)})
    edit(shell, lambda doc: [q.update(answer=MINE) for q in doc["questions"] if q["about"] == "util/hash.py"])
    done, out = shell["register"]("--version", "2", "--exclude", "util")
    assert done == 3 and "\nlib/x.py\n    It names Bo Chen.\n" in out and said_of_shell(shell)["lib/x.py"] == ""


def test_a_stop_at_the_first_prompt_forgets_no_answer_from_before(shell, registry):
    """The owner changed an entry in the file, and pressed Ctrl-C when they were asked about the well-known parts."""
    plain(shell)
    put(shell, {"util/hash.py": code(50, BO)})
    assert by_file(shell, ["src"])[0] == 0
    (shell["game"] / "util" / "hash.py").rename(shell["game"] / "src" / "old.py")
    put(shell, {"util/hash.py": code(52), "SDL2.dll": code(53)})
    edit(shell, lambda doc: [q.update(answer=MINE) for q in doc["questions"] if q["about"] == "util/hash.py"])
    assert "Stopped" in shell["register"]("--version", "2", typed=["^C"])[0]
    done, out, _ = by_file(shell, ["util", "src/main", "src/util", "src/c."], "--version", "2")
    assert done == 0 and "src/old.py" not in listing(shell) and "util/hash.py" in listing(shell)
    assert said_of_shell(shell)["src/old.py"] == NOT_MINE


def test_what_was_refused_is_known_when_it_comes_back(tmp_path):
    """The library got a new version, and the owner's own file took its place after that. Then the first version came
    back under another name. It had been refused in so many words."""
    refused(tmp_path)
    for sha in ("5" * 64, "6" * 64):   # the next versions, which the answer covers by their path
        rep, _ = job([entry("util/hash.c", sha=sha), NEW, *OWN], tmp_path)
        assert claimed(rep) == [NEW["path"], *SRC] and not rep.open
    [value] = [v for q in json.loads((tmp_path / "answers.json").read_text())["files"].values() for v in q.values()]
    assert value.split(" ")[0] == "6" * 16 + "~" + OLD["sha256"][:16]
    rep, _ = job([entry("util/hash.c", sha="6" * 64), at("src/new_name.c", OLD), NEW, *OWN], tmp_path)
    assert claimed(rep) == [NEW["path"], *SRC] and paths(rep, rep.follow) == ["src/new_name.c"] and not rep.open


def test_a_copy_is_free_with_its_bytes_and_not_with_the_place(tmp_path):
    """The next version of the refused file lies there, and its old copy elsewhere. Then the owner put a file of their
    own at the place. The copy went with that one."""
    refused(tmp_path, at("src/old.c", OLD))
    job([entry("util/hash.c", sha="5" * 64), at("src/old.c", OLD), NEW, *OWN], tmp_path)
    write(tmp_path, lambda doc: [q.update(answer=MINE) for q in doc["questions"] if q["about"] == "util/hash.c"])
    rep, _ = job([entry("util/hash.c", sha="6" * 64), at("src/old.c", OLD), NEW, *OWN], tmp_path)
    assert claimed(rep) == ["util/hash.c", NEW["path"], *SRC] and not rep.open
    assert said_of(tmp_path)["src/old.c"] == NOT_MINE


@pytest.mark.parametrize("value", ["12~", "~12", "12~x", "12~34~56", "-~12", "12 ~34"])
def test_the_file_is_refused_when_a_hash_is_no_hash(tmp_path, value):
    refused(tmp_path)

    def harm(doc):
        [files] = doc["files"].values()
        files["util/hash.c"] = value
    write(tmp_path, harm)
    with pytest.raises(R.AnswersError, match="as they were written"):
        R.Answers.load(tmp_path / "answers.json")


# ---------------------------------------------------------------- what the owner kept, at another place
@pytest.mark.parametrize("looks", [False, True])
def test_a_copy_of_the_owners_own_at_a_refused_place_says_nothing_of_it(tmp_path, looks):
    """static/icon.svg came from others, and was refused. The owner put a copy of their own art/icon.svg there. Then a
    build job stopped and asked about their own one: "the same as static/icon.svg, which is not yours"."""
    stock, art = entry("static/icon.svg", "Bo Chen"), entry("art/icon.svg")
    rep, a, _ = terminal([stock, art, *OWN], tmp_path, ["", "y", "n"])
    a.path = tmp_path / "answers.json"
    a.look(rep, R.settled(rep).ours)
    a.save()
    rep, _ = job([at("static/icon.svg", art), art, *OWN], tmp_path, looks=looks)
    assert claimed(rep) == ["art/icon.svg", *SRC] and not rep.open and not rep.follow
    # the other one has a new version, or is gone. Then the owner's bytes lie there alone, and would drop out
    kept = (tmp_path / "answers.json").read_bytes()
    for other in ([], [entry("art/icon.svg", sha="7" * 64)]):
        (tmp_path / "answers.json").write_bytes(kept)
        rep, _ = job([at("static/icon.svg", art), *other, *OWN], tmp_path)
        assert asked(rep) == [["static/icon.svg"]] and says(rep)[0] == (
            "You registered it before, as art/icon.svg. Now it lies where another file lay, which you had left out.")
        write(tmp_path, lambda doc: [q.update(answer=MINE) for q in doc["questions"] if not q["answer"]])
        for _ in range(2):
            rep, _ = job([at("static/icon.svg", art), *other, *OWN], tmp_path)
            assert "static/icon.svg" in claimed(rep) and not rep.open


@pytest.mark.parametrize("name", [(), ("Bo Chen",)])   # known by a look alone, or by an answer
def test_not_sure_reaches_the_later_version_of_a_kept_file(tmp_path, name):
    """src/net/c.py is the owner's, and then it got other bytes. Later the same bytes lay in a folder for others' code,
    and the owner was not sure of them. The file of theirs went on without a question where an answer had kept its first
    version, though nobody had spoken of the second."""
    looked([entry("src/net/c.py", *name), *OWN], tmp_path, ["", "y", "m"] if name else [])
    new = entry("lib/x.py")
    two = [at("src/net/c.py", new, *name), *OWN]
    looked(two, tmp_path, [])
    three = [*two, at("third_party/z/x.py", new), entry("third_party/z/y.py")]
    rep, _ = job(three, tmp_path)   # nobody has said anything of these bytes yet but that they are theirs
    assert asked(rep) == [["third_party/z/x.py", "third_party/z/y.py"]] and "src/net/c.py" in claimed(rep)
    write(tmp_path, lambda doc: [q.update(answer=NOT_SURE) for q in doc["questions"] if not q["answer"]])
    rep, _ = job(three, tmp_path)
    assert asked(rep) == [["src/net/c.py"]] and claimed(rep) == SRC
    write(tmp_path, lambda doc: [q.update(answer=NOT_SURE) for q in doc["questions"] if not q["answer"]])
    rep, _ = job(three, tmp_path)
    assert not rep.open and claimed(rep) == SRC
    write(tmp_path, lambda doc: [q.update(answer=MINE) for q in doc["questions"] if q["about"] == "src/net/c.py"])
    for _ in range(2):
        rep, _ = job(three, tmp_path)
        assert not rep.open and sorted(claimed(rep)) == sorted(["src/net/c.py", *SRC])


def test_the_next_version_of_a_kept_file_stays_beside_what_is_in_doubt(tmp_path):
    """The owner was not sure of two files in lib/ogg, and kept a third one there. Its next version was left out at a
    terminal, as it lies beside the two, and registered by the build job after that."""
    lib = [entry("lib/ogg/f.c", "Di Evans"), entry("lib/ogg/g.c", "Di Evans")]
    looked([*lib, entry("lib/ogg/d.c", "Cy Diaz"), *OWN], tmp_path, ["", "y", "o", "u", "m"])
    assert said_of(tmp_path) == {"lib/ogg/f.c": NOT_SURE, "lib/ogg/g.c": NOT_SURE, "lib/ogg/d.c": MINE}
    files = [*lib, entry("lib/ogg/d.c", "Cy Diaz", sha="7" * 64), *OWN]
    rep, *_ = terminal(files, tmp_path, ["u"])
    assert claimed(rep) == ["lib/ogg/d.c", *SRC]
    rep, _ = job(files, tmp_path)
    assert claimed(rep) == ["lib/ogg/d.c", *SRC]


def test_a_copy_of_what_came_to_a_kept_place_is_no_copy_of_the_owners_file(tmp_path):
    """The owner was not sure of out/a.py. Then its bytes came to src/net/c.py too, which is theirs, and to a new file.
    The new one was registered in a build job, as a copy of what the owner had said is theirs."""
    old, own = entry("out/a.py"), entry("src/net/c.py")
    R.Answers(path=tmp_path / "answers.json", kept=[
        R.Kept("files", e["path"], said, files={e["path"]: (e["sha256"][:R.SHORT], frozenset())}, done=True)
        for e, said in ((old, NOT_SURE), (own, MINE))]).save()
    files = [old, at("src/net/c.py", old), at("src/n.js", old), *OWN]
    for _ in range(2):
        rep, _ = job(files, tmp_path)
        assert asked(rep) == [["src/net/c.py"]] and not {"src/net/c.py", "src/n.js"} & set(claimed(rep))
    write(tmp_path, lambda doc: [q.update(answer=NOT_SURE) for q in doc["questions"] if q["about"] == "src/net/c.py"])
    for _ in range(2):
        rep, _ = job(files, tmp_path)
        assert not rep.open and claimed(rep) == SRC


def test_what_the_owner_gives_up_is_theirs_nowhere(tmp_path):
    """Their own file lay at a refused place too. Then the first one moved to a folder of others, and they said "not
    mine" of it, though they read that they had registered it. The next build job stopped, and asked whether the other
    one is theirs, as it had been before."""
    own, lib = entry("src/own.c", "Ann Bolt"), [entry(f"lib/bar/{n}.c", "Bo Chen") for n in "abc"]
    release([*lib, own, *OWN], tmp_path, {"lib/bar": NOT_MINE, "Ann Bolt": MINE})
    lib[0] = at("lib/bar/a.c", own, "Ann Bolt")
    rep, _ = job([*lib, own, *OWN], tmp_path)
    assert claimed(rep) == ["src/own.c", *SRC] and not rep.open
    files = [*lib, at("third_party/six/h.c", own, "Ann Bolt"), *OWN]
    rep, a, shown = terminal(files, tmp_path, ["", "y", "n"])
    assert claimed(rep) == SRC and "\nthird_party/six/h.c\n" in shown and "\nlib/bar/a.c\n" not in shown
    assert "You registered it before, as src/own.c." in shown
    a.path = tmp_path / "answers.json"
    a.save()
    for _ in range(2):
        rep, _ = job(files, tmp_path)
        assert claimed(rep) == SRC and not rep.open


@pytest.mark.parametrize("answer", [NOT_MINE, NOT_SURE])
def test_the_owners_own_at_the_place_of_a_left_out_file_is_asked_about_until_they_answer(tmp_path, answer):
    """Where the other file had been "not sure", the owner's own one dropped out as "not sure" too. Or it was asked
    about once, and the file said "not sure" of it before anybody had answered."""
    release([entry("src/x.c", "Bo Chen"), entry("src/own.c", "Ann Bolt"), *OWN], tmp_path,
            {"Bo Chen": answer, "Ann Bolt": MINE})
    files = [entry("src/x.c", sha=entry("src/own.c")["sha256"]), *OWN]
    for _ in range(3):
        rep, _ = job(files, tmp_path)
        assert asked(rep) == [["src/x.c"]] and "You registered it before, as src/own.c." in " ".join(says(rep))
        assert said_of(tmp_path)["src/x.c"] == ""
    write(tmp_path, lambda doc: [q.update(answer=MINE) for q in doc["questions"] if not q["answer"]])
    rep, _ = job(files, tmp_path)
    assert claimed(rep) == ["src/x.c", *SRC] and not rep.open


def test_the_owners_own_at_the_place_of_a_copy_is_asked_about(shell, registry):
    """static/qr.js was refused, and its copy public/qr.js stayed out with it. Then a file of the owner's own, which
    they had signed for, moved to public/qr.js. It dropped out, and nothing named it."""
    plain(shell)
    put(shell, {"static/qr.js": code(50), "public/qr.js": code(50), "src/own.js": code(51)})
    done, out = shell["register"](typed=["static/qr.js"])
    assert done == 0 and "src/own.js" in listing(shell) and "public/qr.js" not in listing(shell)
    (shell["game"] / "src" / "own.js").replace(shell["game"] / "public" / "qr.js")
    for _ in range(2):
        done, out = shell["register"]("--version", "2")
        assert done == 3 and "\npublic/qr.js\n    You registered it before, as src/own.js. Now it lies where another " \
            "file lay, which you had left out.\n" in out
    edit(shell, lambda doc: [q.update(answer=MINE) for q in doc["questions"] if not q["answer"]])
    assert shell["register"]("--version", "2")[0] == 0 and "public/qr.js" in listing(shell)
    # the copy of the refused one is known when it comes back
    put(shell, {"public/qr.js": code(50)})
    assert shell["register"]("--version", "3")[0] == 0 and "public/qr.js" not in listing(shell)


def test_a_kept_copy_that_moved_when_the_refused_one_was_gone_is_asked_about(tmp_path):
    """The owner kept src/util.c, though it is the same as one in lib/bar/, which they had refused. The next release has
    no lib/bar/, and src/util.c lies in src/core/. It dropped out, as "what is not yours covers it"."""
    lib = [entry(f"lib/bar/{n}.c", "Bo Chen") for n in "abc"]
    util = at("src/util.c", lib[0])
    files = [*lib, util, *OWN]
    rep, a, _ = terminal(files, tmp_path, ["", "y", "n", "m"])
    a.path = tmp_path / "answers.json"
    a.save()
    assert claimed(rep) == ["src/util.c", *SRC]
    moved = [at("src/core/util.c", lib[0]), *OWN]
    first = (tmp_path / "answers.json").read_bytes()
    rep, _ = job([*lib, *moved], tmp_path)                 # only it moved, so it is the one that was kept
    assert claimed(rep) == ["src/core/util.c", *SRC] and not rep.open
    (tmp_path / "answers.json").write_bytes(first)
    rep, _ = job(moved, tmp_path)
    assert asked(rep) == [["src/core/util.c"]] and not rep.follow
    assert says(rep)[0] == "It is the same, byte for byte, as lib/bar/a.c, which is not yours."
    write(tmp_path, lambda doc: [q.update(answer=MINE) for q in doc["questions"] if not q["answer"]])
    for _ in range(2):
        rep, _ = job(moved, tmp_path)
        assert claimed(rep) == ["src/core/util.c", *SRC] and not rep.open


def test_a_kept_copy_with_the_bytes_of_another_refused_file_has_one_answer(tmp_path):
    """src/u.c was kept as a copy of a file in lib/bar/. Then it held what the owner had refused elsewhere. The first
    build job left it out. The file said "mine" and "not mine" of it then, and the second job signed for it."""
    lib = [entry(f"lib/bar/{n}.c", "Bo Chen") for n in "abc"]
    other = entry("qr.c", "Ann Bolt")
    files = [*lib, at("src/u.c", lib[0]), other, *OWN]
    rep, a, _ = terminal(files, tmp_path, ["", "y", "n", "n", "m"])
    a.path = tmp_path / "answers.json"
    a.save()
    assert "src/u.c" in claimed(rep) and "qr.c" not in claimed(rep)
    files[3] = at("src/u.c", other)
    for _ in range(3):
        rep, _ = job(files, tmp_path)
        assert claimed(rep) == SRC and not rep.open
        doc = json.loads((tmp_path / "answers.json").read_text())
        held = [(q["answer"], v[0] == "-") for q in doc["questions"] for p, v in doc["files"][q["id"]].items()
                if p == "src/u.c"]
        assert sorted(held) == [(MINE, True), (NOT_MINE, False)]   # what lies there, and what lay there
    files[3] = at("src/u.c", lib[0])                               # and that one is known when it comes back
    rep, _ = job(files, tmp_path)
    assert claimed(rep) == ["src/u.c", *SRC] and not rep.open


def test_a_kept_copy_does_not_go_on_with_what_was_refused_by_itself(tmp_path):
    """src/u.c was kept as a copy of lib/bar/a.c. Then both held what the owner had refused elsewhere, and the "mine"
    for the pair was taken for the next version of both."""
    lib, other = [entry(f"lib/bar/{n}.c", "Bo Chen") for n in "abc"], entry("qr.c", "Ann Bolt")
    rep, a, _ = terminal([*lib, at("src/u.c", lib[0]), other, *OWN], tmp_path, ["", "y", "n", "n", "m"])
    a.path = tmp_path / "answers.json"
    a.save()
    assert "src/u.c" in claimed(rep) and "qr.c" not in claimed(rep)
    first = (tmp_path / "answers.json").read_bytes()
    new = entry("lib/bar/a.c", sha="5" * 64)   # where both have a new version, of which nobody said anything, it holds
    rep, _ = job([new, *lib[1:], at("src/u.c", new), other, *OWN], tmp_path)
    assert claimed(rep) == ["src/u.c", *SRC] and not rep.open
    (tmp_path / "answers.json").write_bytes(first)
    for _ in range(2):
        rep, _ = job([at("lib/bar/a.c", other), *lib[1:], at("src/u.c", other), other, *OWN], tmp_path)
        assert claimed(rep) == SRC and asked(rep) == [["src/u.c"]]
        assert says(rep)[0] == "It is the same, byte for byte, as lib/bar/a.c, which is not yours."


def test_an_answer_about_what_came_to_a_refused_place_is_about_its_bytes(tmp_path):
    """Two files of the owner's had one new version. Then one of them was gone, and its bytes lay where a refused file
    had been. They were asked about that, and said "not mine". The other one stayed "mine" all the same, and nobody
    told them that these are the same."""
    first = [entry("util/hash.c", "Bo Chen"), *[entry(p, "Ann Bolt", sha="1" * 64) for p in ("src/x.c", "lib/y.c")]]
    release([*first, *OWN], tmp_path, {"Bo Chen": NOT_MINE, "Ann Bolt": MINE})
    rep, _ = job([first[0], *[entry(p, "Ann Bolt", sha="2" * 64) for p in ("src/x.c", "lib/y.c")], *OWN], tmp_path)
    assert claimed(rep) == ["src/x.c", "lib/y.c", *SRC] and not rep.open
    files = [entry(p, "Ann Bolt", sha="2" * 64) for p in ("util/hash.c", "src/x.c")] + OWN
    kept = (tmp_path / "answers.json").read_bytes()
    for said in ("m", "n"):
        (tmp_path / "answers.json").write_bytes(kept)
        rep, a, shown = terminal(files, tmp_path, ["", "y", "n", said])
        assert "You registered it before, as lib/y.c. Now it lies where another file lay" in shown
        assert "It is the same, byte for byte, as util/hash.c, which is not yours." in shown
        a.path = tmp_path / "answers.json"
        a.save()
        for _ in range(2):
            assert claimed(rep) == ["src/x.c"] * (said == "m") + SRC and not rep.open
            rep, _ = job(files, tmp_path)


def test_what_the_owner_says_now_counts_over_a_refused_place(tmp_path):
    """The place of a refused file and two places of the owner's hold the same new file. They were asked about their
    two, said "mine", and read "Kept as yours". Then both were left out as copies of what lay at the refused place, of
    which nobody had asked, and no word was said."""
    first = [entry("lib/x.c", "Bo Chen"), entry("ui/w.c"), entry("ui/c.c"), *OWN]
    rep, a, _ = terminal(first, tmp_path, ["", "y", "n"])
    a.look(rep, R.settled(rep).ours)
    a.save()
    files = [*[entry(p, sha="5" * 64) for p in ("lib/x.c", "ui/w.c", "ui/c.c")], *OWN]
    rep, a, shown = terminal(files, tmp_path, ["m"])
    assert claimed(rep) == ["ui/w.c", "ui/c.c", *SRC] and "Left out too" not in shown
    assert "copies of files that are not yours, such as lib/x.c." in shown
    for _ in range(2):
        rep, _ = job(files, tmp_path)
        assert claimed(rep) == ["ui/w.c", "ui/c.c", *SRC] and not rep.open


def test_an_answer_for_many_that_a_refused_file_overrules_is_told_of(tmp_path):
    """One "mine" for a folder says less of a copy in it than "not mine" of the other file by itself. So the copy goes,
    also when the owner had seen it before, and it is named."""
    lib, some = entry("qr.c", "Bo Chen"), [entry(f"kit/{k}.c", "Ann Bolt") for k in range(3)]
    files = [lib, *some, at("kit/qr.c", lib, "Ann Bolt"), *OWN]
    release(files[1:], tmp_path, {"kit": NOT_SURE})
    rep, a, shown = terminal(files, tmp_path, ["", "y", "m", "n"])
    assert "kit/qr.c" not in claimed(rep) and len(claimed(rep)) == 6
    assert "Left out too, as it holds the same bytes as what is not yours: kit/qr.c" in shown


# ---------------------------------------------------------------- what nobody has answered, or was not sure of
def test_what_was_shown_and_got_no_yes_waits_wherever_it_moves(shell, registry):
    """The owner was shown src/qr.py at the last question, and did not say yes. Then it lay in a folder that they had
    looked through, and a build job signed for it."""
    plain(shell)
    put(shell, {"src/net/a.py": code(40), "src/net/b.py": code(41)})
    assert shell["register"](typed=[])[0] == 0
    put(shell, {"src/qr.py": code(50)})
    assert shell["register"]("--version", "2", typed=[], last="")[0] == "nothing was registered"
    (shell["game"] / "src" / "qr.py").rename(shell["game"] / "src" / "net" / "qr.py")
    for _ in range(2):
        done, out = shell["register"]("--version", "2")
        assert done == 3 and "\nsrc/net/qr.py\n" in out and "nobody has said yes" in out or "looked through" in out
    # also over a file that they had signed for, which would be the next version of that one
    (shell["game"] / "src" / "net" / "qr.py").replace(shell["game"] / "src" / "net" / "a.py")
    done, out = shell["register"]("--version", "2")
    assert done == 3 and "\nsrc/net/a.py\n" in out
    edit(shell, lambda doc: [q.update(answer=MINE) for q in doc["questions"] if not q["answer"]])
    assert shell["register"]("--version", "2")[0] == 0 and "src/net/a.py" in listing(shell)
    # a yes ends it, for its copies too
    put(shell, {"src/net/again.py": code(50)})
    assert shell["register"]("--version", "3")[0] == 0 and "src/net/again.py" in listing(shell)


def test_a_yes_at_the_last_question_ends_the_wait_for_the_same_bytes(shell, registry):
    plain(shell)
    assert shell["register"](typed=[])[0] == 0
    put(shell, {"src/qr.py": code(50)})
    assert shell["register"]("--version", "2", typed=[], last="")[0] == "nothing was registered"
    (shell["game"] / "src" / "qr.py").rename(shell["game"] / "src" / "code.py")
    done, out = shell["register"]("--version", "2", typed=[])
    assert done == 0 and "New since you last looked" in out and "    src/code.py\n" in out
    assert "rest" not in {q["kind"] for q in json.loads(shell["answers"].read_text())["questions"]}
    put(shell, {"src/third.py": code(50)})
    assert shell["register"]("--version", "3")[0] == 0


def test_not_sure_about_the_rest_reaches_its_copies(shell, registry):
    """"Not sure" at the question about files in which nobody is named held for those files, and not for a copy that
    came later. A build job signed for that one."""
    plain(shell)
    assert shell["register"](typed=[])[0] == 0
    put(shell, {"gen/g.py": code(50)})
    assert shell["register"]("--version", "2")[0] == 3
    edit(shell, lambda doc: [q.update(answer=NOT_SURE) for q in doc["questions"] if not q["answer"]])
    assert shell["register"]("--version", "2")[0] == 0 and "gen/g.py" not in listing(shell)
    put(shell, {"src/copy.py": code(50)})
    done, out = shell["register"]("--version", "3")
    assert done == 0 and listing(shell) == ["src/c.py", "src/main.py", "src/util.py"]
    assert "1 file is left out for now with those, as it holds the same bytes." in out


def test_an_answer_ends_the_doubt_about_the_same_bytes(tmp_path):
    """A question about a package had no answer yet. At the next run the owner said "mine" of a file in it. Then they
    were asked about their own copy of it, "asked about before", which had waited for that answer alone."""
    box = [entry("third_party/six/a.c", "Moon Harbor"), entry("third_party/six/b.c", "Bo Chen")]
    files = [*box, at("src/x.c", box[0], "Moon Harbor"), *OWN]

    def run(typed):
        a = R.Answers.load(tmp_path / "answers.json")
        a.known, shown = ["Moon Harbor"], []
        rep = R.make(files, a.ours)
        a.apply(rep)
        left = list(typed)
        try:
            rep = S.settle(rep, a, shown.append, lambda q: left.pop(0) if left else None)
        except S.Stopped:
            return None, "\n".join(shown)
        assert not left, left
        return rep, "\n".join(shown)
    assert run(["", "y"])[0] is None and said_of(tmp_path)["third_party/six/a.c"] == ""
    rep, shown = run(["o", "n", "m"])
    assert claimed(rep) == ["third_party/six/a.c", "src/x.c", *SRC] and "asked about before" not in shown


def test_a_doubt_is_not_ended_by_the_place_that_a_file_comes_to(shell, registry):
    """The owner had signed for docs/f.py, and was not sure of it later. Then it lay where a refused file had been, and
    was left out there. With that, the file forgot the doubt, as if somebody had said whose it is. So the second build
    job after that stopped: "You registered it before"."""
    plain(shell)
    put(shell, {"src/lib.py": code(50, BO), "docs/f.py": code(60)})
    assert shell["register"](typed=["", "y", "n"])[0] == 0 and "docs/f.py" in listing(shell)
    assert shell["register"]("--version", "2", typed=["docs/f.py"])[0] == 0 and "docs/f.py" not in listing(shell)
    edit(shell, lambda doc: [q.update(answer=NOT_SURE) for q in doc["questions"] if q["about"] == "docs/f.py"])
    assert shell["register"]("--version", "3")[0] == 0 and "docs/f.py" not in listing(shell)
    (shell["game"] / "docs" / "f.py").replace(shell["game"] / "src" / "lib.py")
    for v in "456":
        done, out = shell["register"]("--version", v)
        assert done == 0 and "src/lib.py" not in listing(shell), out
    assert said_of_shell(shell)["docs/f.py"] == NOT_SURE


def test_a_doubt_is_not_ended_where_nobody_was_asked(shell, registry):
    """The owner was not sure of docs/f.py. Then steam_api64.dll, which is not theirs, held the same bytes, and a copy
    of it under another name was left out with it, unasked. With that, the doubt was forgotten. So when the bytes came
    to the place of a file of the owner's, a build job registered them."""
    plain(shell)
    put(shell, {"steam_api64.dll": code(7), "docs/f.py": code(60)})
    assert shell["register"](typed=["", "y"])[0] == 0 and "docs/f.py" in listing(shell)
    assert shell["register"]("--version", "2", typed=["docs/f.py"])[0] == 0
    edit(shell, lambda doc: [q.update(answer=NOT_SURE) for q in doc["questions"] if q["about"] == "docs/f.py"])
    assert shell["register"]("--version", "3")[0] == 0 and "docs/f.py" not in listing(shell)
    (shell["game"] / "docs" / "f.py").unlink()
    put(shell, {"steam_api64.dll": code(60), "src/copy.py": code(60)})
    for v in "45":
        assert shell["register"]("--version", v)[0] == 0 and "src/copy.py" not in listing(shell)
        assert said_of_shell(shell)["docs/f.py"] == NOT_SURE
    (shell["game"] / "src" / "copy.py").unlink()
    put(shell, {"steam_api64.dll": code(7), "src/c.py": code(60)})
    done, out = shell["register"]("--version", "6")
    assert done == 3 and "\nsrc/c.py\n" in out and "1 question" in out


def test_an_answer_ends_the_doubt_about_what_lay_elsewhere(tmp_path):
    """The owner was not sure of out/a.c. Then another file lay there, and they said of the first one, which lay in lib/
    by now, that it is theirs. The file kept the doubt as well. So out/a.c was left out when it came back, "as you were
    not sure"."""
    mine, other = entry("out/a.c", "Ann Bolt"), entry("out/a.c", "Bo Chen", sha="5" * 64)
    release([mine, *OWN], tmp_path, {"Ann Bolt": NOT_SURE})
    release([other, at("lib/v.c", mine, "Ann Bolt"), *OWN], tmp_path, {"Ann Bolt": MINE, "Bo Chen": NOT_MINE})
    assert [x for x in about(tmp_path) if x[1] == NOT_SURE] == []
    for _ in range(2):   # another word about that place stays, so it is a question
        rep, _ = job([mine, *OWN], tmp_path)
        assert asked(rep) == [["out/a.c"]] and "You registered it before, as lib/v.c." in " ".join(says(rep))


def test_a_small_file_that_was_signed_is_no_question_by_itself(tmp_path):
    """A tool had made a.c.meta for a file that the owner kept, and is gone. Beside it lies a copy of a refused file.
    The two were one question, and the copy left it, as it needs none. So the small one was asked about alone, by a
    build job only: at a terminal it had been signed for once more."""
    own, meta = entry("third_party/a.c"), entry("third_party/a.c.meta", size=60)
    release([entry("util/hash.c", "Bo Chen"), own, meta, *OWN], tmp_path, {"Bo Chen": NOT_MINE, "third_party": MINE})
    rep, a = job([OLD, own, meta, *OWN], tmp_path)
    assert claimed(rep) == ["third_party/a.c", "third_party/a.c.meta", *SRC]
    a.look(rep, R.settled(rep).ours)
    a.save()
    files = [OLD, at("third_party/h.c", OLD), meta, *OWN]
    for _ in range(2):
        rep, _ = job(files, tmp_path)
        assert claimed(rep) == ["third_party/a.c.meta", *SRC] and not rep.open


def test_a_doubt_reaches_the_place_of_a_kept_file(tmp_path):
    """src/x.c was kept. Now it holds the same bytes as a file that the owner was not sure of."""
    doubt = entry("web/z.c", "Cy Diaz")
    release([entry("src/x.c", "Bo Chen"), doubt, *OWN], tmp_path, {"Bo Chen": MINE, "Cy Diaz": NOT_SURE})
    files = [at("src/x.c", doubt), doubt, *OWN]
    rep, _ = job(files, tmp_path)
    assert claimed(rep) == SRC and asked(rep) == [["src/x.c"]]
    assert says(rep)[0] == "It is what you said is yours, and the same, byte for byte, as web/z.c, which waits for " \
                           "an answer."


# ---------------------------------------------------------------- the next build, and a folder that is typed
@pytest.mark.parametrize("first", [MINE, NOT_SURE, ""])
def test_an_earlier_build_that_was_gone_by_then_is_no_reason_to_ask(tmp_path, first):
    """The first build of vendor.js had another answer, or none. The second one was refused. Each build after that was
    a question, for good, since the first one was called so too."""
    def build(name):
        return [entry(f"web/vendor-{name}.js", "Evan You"), *OWN]
    release(build("3f2a1b9c"), tmp_path, {"Evan You": first or None})
    release(build("7c1d2e3f"), tmp_path, {"Evan You": NOT_MINE})
    for name in ("9a8b7c6d", "1f2e3d4c"):
        rep, _ = job(build(name), tmp_path)
        assert claimed(rep) == SRC and not rep.open and paths(rep, rep.follow) == [f"web/vendor-{name}.js"]


def test_a_build_that_can_come_from_either_is_asked_about(tmp_path):
    """Both were there at the last release, and are gone now. So nobody can say which of them this one is."""
    pair, web = [entry("web/index-3f2a1b9c.js", "Evan You"), entry("web/index-7c1d2e3f.js", "Ann Bolt")], [
        entry(f"web/{k}.js") for k in range(4)]
    release([*pair, *web, *OWN], tmp_path, {"Evan You": NOT_MINE, "Ann Bolt": MINE})
    release([*web, *OWN], tmp_path)   # and one release has none of them
    rep, _ = job([entry("web/index-9a8b7c6d.js"), *web, *OWN], tmp_path)
    assert asked(rep) == [["web/index-9a8b7c6d.js"]] and "is called as web/index-3f2a1b9c.js is" in says(rep)[0]


@pytest.mark.parametrize("stop", ["q", "^K"])
def test_a_folder_that_is_typed_goes_whole_though_the_owner_stops_then(shell, registry, stop):
    """"Left out as not yours: 2 files, in lib/foo/, and 1 that is not in this version", it said. The next question was
    about a copy, and there the window was closed. The file that was away was still "mine", and was signed for later."""
    plain(shell)
    lib = {f"lib/foo/{n}.py": code(k) for k, n in enumerate("bc", 60)}
    put(shell, {**lib, "lib/foo/a.py": code(59, BO), "other/b2.py": code(60)})
    assert shell["register"](typed=["", "y", "m"])[0] == 0 and "lib/foo/a.py" in listing(shell)
    (shell["game"] / "lib" / "foo" / "a.py").unlink()
    if stop == "^K":
        with pytest.raises(Killed):
            shell["register"]("--version", "2", typed=["lib/foo", stop])
    else:
        assert "Stopped" in shell["register"]("--version", "2", typed=["lib/foo", stop])[0]
    put(shell, {"lib/foo/a.py": code(59, BO)})
    for version in "23":
        done, out, _ = by_file(shell, ["src"], "--version", version)
        assert done == 0 and listing(shell) == ["src/c.py", "src/main.py", "src/util.py"]
    assert MINE not in {a for p, a in said_of_shell(shell).items() if p.startswith("lib/")}


# ---------------------------------------------------------------- which of two answers counts
def test_of_two_answers_at_one_path_the_one_about_what_lies_there_counts(tmp_path):
    """A file of 0.7.9 can hold two answers for one path, and does not say which was about what lay there last."""
    refused(tmp_path)
    doc = json.loads((tmp_path / "answers.json").read_text())
    [q] = doc["questions"]
    why = {"names": "Ann Bolt"}
    second = R.Kept("names", "ann bolt", MINE)
    doc["questions"].append({**q, "id": f"{second.mark}-1", "what": "ann bolt", "answer": MINE, "done": True, "why": [
        f"{k}: {v.lower()}" for k, v in why.items()]})
    doc["files"][f"{second.mark}-1"] = {"util/hash.c": "5" * 16 + " 0"}
    for order in (1, -1):
        doc["questions"].reverse()
        for sha, ours in (("5" * 64, True), (OLD["sha256"], False), ("6" * 64, False)):   # it claims least for others
            (tmp_path / "answers.json").write_text(json.dumps(doc))
            rep, _ = job([entry("util/hash.c", "Ann Bolt", sha=sha), NEW, *OWN], tmp_path)
            assert ("util/hash.c" in claimed(rep), rep.open) == (ours, []), (order, sha[:4])


def test_a_kept_copy_is_not_asked_about_again_when_the_refused_one_moves(tmp_path):
    lib = [entry(f"lib/bar/{n}.c", "Bo Chen") for n in "abc"]
    util = at("src/util.c", lib[0])
    rep, a, _ = terminal([*lib, util, *OWN], tmp_path, ["", "y", "n", "m"])
    a.path = tmp_path / "answers.json"
    a.save()
    moved = [{**e, "path": e["path"].replace("lib/bar", "lib/new")} for e in lib]
    for _ in range(2):
        rep, _ = job([*moved, util, *OWN], tmp_path)
        assert claimed(rep) == ["src/util.c", *SRC] and not rep.open


def test_who_kept_one_file_of_a_person_and_gives_it_up_covers_what_comes_later(tmp_path):
    """What was said of the old files goes on for those. It is no reason to ask about each new one with that name."""
    some = [entry(f"src/{n}.c", "Bo Chen") for n in "xz"]
    release([*some, *OWN], tmp_path, {"Bo Chen": MINE})
    write(tmp_path, lambda doc: [q.update(answer=NOT_MINE) for q in doc["questions"]])
    later = [{**e, "sha256": str(k) * 64} for k, e in enumerate(some, 5)]
    rep, _ = job([*later, entry("src/y.c", "Bo Chen"), *OWN], tmp_path)
    assert claimed(rep) == SRC and not rep.open and paths(rep, rep.follow) == ["src/y.c"]


@pytest.mark.parametrize("how", ["file", "terminal"])
def test_what_comes_back_to_a_place_that_was_given_up_is_asked_about(tmp_path, how):
    """The owner kept a library by mistake, and put that right when its next version lay there. Then the project went
    back to the version before. It was theirs in so many words, and so it was registered again."""
    one, two = entry("lib/x.c", "Bo Chen"), entry("lib/x.c", "Bo Chen", "Ann Bolt", sha="5" * 64)
    release([one, *OWN], tmp_path, {"Bo Chen": MINE})
    if how == "file":
        write(tmp_path, lambda doc: [q.update(answer=NOT_MINE) for q in doc["questions"]])
        rep, _ = job([two, *OWN], tmp_path)
    else:
        rep, _, _ = terminal([two, *OWN], tmp_path, ["", "y", "n"])
    assert claimed(rep) == SRC and not rep.open
    for _ in range(2):   # until somebody answers. What they said last was about another file at the same place
        rep, _ = job([one, *OWN], tmp_path)
        assert claimed(rep) == SRC and asked(rep) == [["lib/x.c"]]
    write(tmp_path, lambda doc: [q.update(answer=NOT_MINE) for q in doc["questions"] if not q["answer"]])
    for lib in (one, two, one):
        rep, _ = job([lib, *OWN], tmp_path)
        assert claimed(rep) == SRC and not rep.open


def test_what_the_owner_kept_is_no_copy_when_it_is_back(tmp_path):
    """lib/v.py is the owner's, as they said. A copy of a refused file lay at its place for one release. When it was
    back, the file called it a copy of itself, about which nobody was asked. So their word was forgotten as soon as
    something else lay there again."""
    own, other = entry("lib/v.py", "Bo Chen"), entry("x/r.py", "Ann Bolt")
    looked([own, other, *OWN], tmp_path, ["", "y", "n", "m"])
    assert said_of(tmp_path) == {"lib/v.py": MINE, "x/r.py": NOT_MINE}
    rep, _ = job([at("lib/v.py", other, "Ann Bolt"), other, *OWN], tmp_path)
    assert not rep.open and claimed(rep) == SRC
    rep, _ = job([own, other, *OWN], tmp_path)
    assert not rep.open and claimed(rep) == ["lib/v.py", *SRC]
    assert R.TWIN not in json.loads((tmp_path / "answers.json").read_text())["questions"][0]["why"]
    third = entry("lib/v.py", "Cy Diaz", sha="7" * 64)
    looked([third, other, *OWN], tmp_path, ["", "y", "n"])
    for _ in range(2):
        rep, _ = job([own, other, *OWN], tmp_path)
        assert asked(rep) == [["lib/v.py"]] and claimed(rep) == SRC


def test_what_comes_back_to_a_place_of_the_owners_is_left_out_and_told_of(tmp_path):
    """The other way round. The owner's own file took the place of a refused one, and that one is back."""
    refused(tmp_path)
    write(tmp_path, lambda doc: [q.update(answer=MINE) for q in doc["questions"]])
    rep, _ = job([entry("util/hash.c", sha="5" * 64), NEW, *OWN], tmp_path)
    assert "util/hash.c" in claimed(rep)
    rep, _ = job([OLD, NEW, *OWN], tmp_path)
    assert claimed(rep) == [NEW["path"], *SRC] and not rep.open and paths(rep, rep.follow) == ["util/hash.c"]


def test_what_was_kept_and_is_away_is_asked_about_when_the_answer_changed_meanwhile(tmp_path):
    """The entry spoke of files that this version does not hold. The owner wrote "not mine" there, for those that are
    here. The others were theirs until then."""
    kit = [entry(f"kit/{n}.c", "Bo Chen") for n in "abc"]
    files = [*kit, *OWN]
    for gone_first in (True, False):   # gone when the file was written, or only since
        (tmp_path / "answers.json").unlink(missing_ok=True)
        release(files, tmp_path, {"kit": MINE})
        if gone_first:
            job(files[1:], tmp_path)
        write(tmp_path, lambda doc: [q.update(answer=NOT_MINE) for q in doc["questions"]])
        rep, _ = job(files[1:], tmp_path)
        assert not {"kit/b.c", "kit/c.c"} & set(claimed(rep)) and not rep.open
        for _ in range(2):
            rep, _ = job(files, tmp_path)
            assert asked(rep) == [["kit/a.c"]], gone_first


def as_0_7_9_wrote_it(tmp_path):
    """Give the answers file the form that it had there: it says of a "mine" alone that it was taken over."""
    def change(doc):
        doc["format"] = "grantstamp.answers/1"
        for q in doc["questions"]:
            if q.get("done") is not True:
                q.pop("done", None)
        for some in doc["files"].values():   # no word of what is away, nor of which version was spoken of
            some.update({p: re.sub(r"~[0-9a-f]+", "", v.removeprefix("-")) for p, v in some.items()})
    write(tmp_path, change)


@pytest.mark.parametrize("answer", [NOT_MINE, NOT_SURE])
def test_an_answers_file_of_0_7_9_speaks_of_what_lay_there_then(tmp_path, answer):
    """It did not say which of its answers were new. All of them were taken for new ones, and so for answers about what
    lies at these paths now. The first release after the update left a file of the owner's out for good, and signed for
    the one that they had refused."""
    files = [entry("util/hash.c", "Bo Chen"), NEW, *OWN]
    refused_one = files[0]
    release(files, tmp_path, {"Bo Chen": answer})
    job(files, tmp_path, looks=True)
    write(tmp_path, lambda doc: [q.update(answer=MINE) for q in doc["questions"] if q["kind"] == R.REST])
    rep, _ = job(files, tmp_path)
    assert {*claimed(rep)} == {*SRC, "src/own_hash.c"} and rep.open == []
    as_0_7_9_wrote_it(tmp_path)
    after = [at("util/hash.c", NEW), at("src/old_hash.c", refused_one, "Bo Chen"), *OWN]
    for _ in range(2):   # the owner's is asked about or registered, and the other one is neither
        rep, _ = job(after, tmp_path)
        assert "src/old_hash.c" not in claimed(rep) and "util/hash.c" in {*claimed(rep), *sum(asked(rep), [])}
    assert said_of(tmp_path)["src/old_hash.c"] == answer


def test_whoever_took_a_mine_back_in_a_file_of_0_7_9_speaks_of_what_is_there_now(tmp_path):
    """A "mine" that was taken over is marked there, so another answer with that mark is a new one."""
    files = [entry("src/x.c", "Bo Chen"), *OWN]
    release(files, tmp_path, {"Bo Chen": MINE})
    as_0_7_9_wrote_it(tmp_path)
    write(tmp_path, lambda doc: [q.update(answer=NOT_MINE) for q in doc["questions"]])
    now = [entry("src/x.c", "Bo Chen", sha="7" * 64), at("src/y.c", files[0], "Bo Chen"), *OWN]
    rep, _ = job(now, tmp_path)
    assert claimed(rep) == SRC and asked(rep) == [["src/y.c"]]   # which was theirs until then


# ---------------------------------------------------------------- a place of which something else was said since
def now_theirs(tmp_path):
    """src/x.c was refused. The owner wrote their own since, and says so in the file."""
    (tmp_path / "answers.json").unlink(missing_ok=True)
    release([entry("src/x.c", "Bo Chen"), *OWN], tmp_path, {"Bo Chen": NOT_MINE})
    mine = entry("src/x.c", sha="2" * 64)
    rep, _ = job([mine, *OWN], tmp_path)
    assert claimed(rep) == SRC and rep.open == []   # it counts as the next version of the old one
    write(tmp_path, lambda doc: [q.update(answer=MINE) for q in doc["questions"]])
    rep, _ = job([mine, *OWN], tmp_path)
    assert {*claimed(rep)} == {*SRC, "src/x.c"} and rep.open == []


@pytest.mark.parametrize("away", [0, 1, 2])
def test_an_older_answer_does_not_come_back_with_the_file(tmp_path, away):
    """The old one goes on for the bytes that were refused there. It counted for the place too, once the owner's own
    file was missing from one release, as from a build of another kind. So their next version was left out."""
    now_theirs(tmp_path)
    for _ in range(away):
        assert claimed(job(OWN, tmp_path)[0]) == SRC
    for sha in "34":
        rep, _ = job([entry("src/x.c", sha=sha * 64), *OWN], tmp_path)
        assert {*claimed(rep)} == {*SRC, "src/x.c"} and rep.open == [] and paths(rep, rep.follow) == []
    # and the refused one stays out, at its old place too
    for path in ("src/old.c", "src/x.c"):
        rep, _ = job([entry(path, "Bo Chen", sha=entry("src/x.c")["sha256"]), *OWN], tmp_path)
        assert claimed(rep) == SRC and rep.open == [], path


@pytest.mark.parametrize("version", "45")
def test_what_the_owner_looked_through_is_the_last_word_about_its_place(tmp_path, version):
    """They had refused a file there, and then kept one that names them and somebody else. The next one names nobody,
    and they signed for it. A build job after it left that out, or its next version, by the oldest of the three
    answers."""
    you = {"known": ["Moon Harbor Games"]}
    release([entry("src/x.c", "Bo Chen"), *OWN], tmp_path, {"Bo Chen": NOT_MINE})
    second = [entry("src/x.c", "Bo Chen", "Moon Harbor Games", sha="2" * 64), *OWN]
    assert claimed(job(second, tmp_path, **you)[0]) == SRC   # as the next version of the old one
    write(tmp_path, lambda doc: [q.update(answer=OPEN) for q in doc["questions"]])
    assert asked(job(second, tmp_path, **you)[0]) == [["src/x.c"]]
    write(tmp_path, lambda doc: [q.update(answer=MINE) for q in doc["questions"] if not q["answer"] or q[
        "answer"] == OPEN])
    assert "src/x.c" in claimed(job(second, tmp_path, **you)[0])
    rep = looked([entry("src/x.c", sha="4" * 64), *OWN], tmp_path, [])
    assert "src/x.c" in claimed(rep)
    assert about(tmp_path) == [("not in this version: an earlier src/x.c", x) for x in (MINE, NOT_MINE)]
    rep, _ = job([entry("src/x.c", sha=version * 64), *OWN], tmp_path, **you)
    assert {*claimed(rep)} == {*SRC, "src/x.c"} and rep.open == [] and rep.follow == []


def test_a_new_answer_about_an_earlier_file_is_about_that_one(tmp_path):
    """Its entry is called "an earlier src/x.c". What lies there now has an answer of its own."""
    now_theirs(tmp_path)
    old = entry("src/old.c", "Bo Chen", sha=entry("src/x.c")["sha256"])

    def change(doc):
        [q] = [q for q in doc["questions"] if q["about"] == "not in this version: an earlier src/x.c"]
        assert doc["files"][q["id"]]["src/x.c"].startswith("--") and q["answer"] == NOT_MINE
        q["answer"] = MINE
    write(tmp_path, change)
    for _ in range(2):   # they were wrong about it
        rep, _ = job([entry("src/x.c", sha="2" * 64), old, *OWN], tmp_path)
        assert {*claimed(rep)} == {*SRC, "src/x.c", "src/old.c"} and rep.open == []


def test_what_was_refused_at_the_last_question_and_opened_since_is_a_question_of_its_own(tmp_path):
    """The owner refused two nameless files at the last question, and wrote "open" there later, when one of them had
    moved. That one went back to the files that nobody had looked at, which --yes registers without a look."""
    two = [entry("gui/f.c"), entry("gui/g.c")]
    job([*two, *OWN], tmp_path, looks=True)
    write(tmp_path, lambda doc: [q.update(answer=MINE) for q in doc["questions"]])
    job([*two, *OWN], tmp_path)
    new = [entry("ui/x.c"), entry("ui/y.c")]
    assert asked(job([*new, *two, *OWN], tmp_path, looks=True)[0]) == [["ui/x.c", "ui/y.c"]]
    write(tmp_path, lambda doc: [q.update(answer=NOT_MINE) for q in doc["questions"] if q["kind"] == R.REST])
    assert "ui/x.c" not in claimed(job([*new, *two, *OWN], tmp_path)[0])
    write(tmp_path, lambda doc: [q.update(answer=OPEN) for q in doc["questions"]])
    moved = [at("net/x.c", new[0]), new[1], *two, *OWN]
    for _ in range(2):   # as with --yes
        rep, _ = job(moved, tmp_path)
        assert not {"net/x.c", "ui/y.c"} & {*claimed(rep)} and sorted(sum(asked(rep), [])) == ["net/x.c", "ui/y.c"]


def test_what_a_tool_made_has_no_answer_by_the_bytes_of_another_file(tmp_path):
    """It goes with its file. That the owner kept the same bytes elsewhere took it from there in the next build job."""
    lib, main = entry("src/lib.c", "Bo Chen"), entry("src/b.c", "Ann Bolt")
    files = [lib, main, at("src/b.c.meta", lib), *OWN]
    rep, _ = release(files, tmp_path, {"Bo Chen": MINE, "Ann Bolt": NOT_SURE})
    first = claimed(rep)
    assert "src/lib.c" in first and not {"src/b.c", "src/b.c.meta"} & {*first}
    assert claimed(job(files, tmp_path)[0]) == first


# ---------------------------------------------------------------- what went with others, and lies elsewhere now
def went_along(tmp_path, answer=NOT_MINE):
    """lib/kit is not the owner's. A file of theirs came there later, and went out with the others."""
    (tmp_path / "answers.json").unlink(missing_ok=True)
    kit = [entry(f"lib/kit/{n}.c", "Bo Chen") for n in "abc"]
    release([*kit, *OWN], tmp_path, {"lib/kit": answer})
    mine = entry("lib/kit/mine.c")
    rep, _ = job([*kit, mine, *OWN], tmp_path)
    assert claimed(rep) == SRC and rep.open == [] and paths(rep, sorted(rep.never)) == ["lib/kit/mine.c"]
    return kit, mine


@pytest.mark.parametrize("said", [MINE, NOT_MINE])
def test_a_file_that_only_went_with_others_is_asked_about_where_it_lies_without_them(tmp_path, said):
    """Nobody ever spoke of it. The answer about the folder went along with the file when it left that, so a file of
    the owner's that was made in the wrong folder stayed left out for good, with one line at one release."""
    kit, mine = went_along(tmp_path)
    files = [*kit, at("src/mine.c", mine), *OWN]
    for _ in range(2):
        rep, _ = job(files, tmp_path)
        assert asked(rep) == [["src/mine.c"]] and claimed(rep) == SRC
        assert says(rep) == ["It lay in lib/kit before, and was left out there with what is not yours.",
                             "No copyright holder was found in it."]
    write(tmp_path, lambda doc: [q.update(answer=said) for q in doc["questions"] if not q["answer"]])
    for files in (files, files, [*kit, at("src/net/mine.c", mine), *OWN]):   # and that is an answer about the file
        rep, _ = job(files, tmp_path)
        assert rep.open == [] and {*claimed(rep)} == {*SRC, *[files[3]["path"]] * (said == MINE)}


def test_a_file_that_went_with_others_and_names_the_owner_needs_no_question(tmp_path):
    kit, mine = went_along(tmp_path)
    rep, _ = job([*kit, at("src/mine.c", mine, "Moon Harbor Games"), *OWN], tmp_path, known=["Moon Harbor Games"])
    assert rep.open == [] and {*claimed(rep)} == {*SRC, "src/mine.c"}


def test_a_folder_that_is_renamed_is_one_question_about_what_came_there_unasked(tmp_path):
    """What the owner refused stays out wherever it lies. The rest went with it, and still lies beside it."""
    kit, _ = went_along(tmp_path)
    more = [entry(f"lib/kit/{d}/{n}.c") for d in ("in", "out") for n in "xyz"]
    rep, _ = job([*kit, *more, *OWN], tmp_path)
    assert claimed(rep) == SRC and rep.open == []
    there = [{**e, "path": e["path"].replace("lib/kit", "vendored/kit")} for e in (*kit, *more)]
    rep, _ = job([*there, *OWN], tmp_path)
    [line] = rep.open
    assert (line.kind, line.what, len(line.at)) == ("folder", "vendored/kit", 6) and claimed(rep) == SRC


# ---------------------------------------------------------------- a new library on a shelf that is not the owner's
def shelf(tmp_path, *more):
    """Two add-ons of others, refused with one answer."""
    (tmp_path / "answers.json").unlink(missing_ok=True)
    two = [entry(f"addons/{d}/{n}.gd", who) for d, who in (("talk", "Bo Chen"), ("cam", "Ann Bolt")) for n in "ab"]
    rep, _ = release([*two, *OWN, *more], tmp_path, {"addons": NOT_MINE})
    assert claimed(rep) == SRC and rep.open == []
    return two


@pytest.mark.parametrize("said", [MINE, NOT_MINE])
def test_a_new_folder_on_a_shelf_that_was_refused_is_asked_about_once(tmp_path, said):
    """An owner had said "not mine" of a folder with two add-ons of others, and put one of their own beside them. It was
    left out without a question, and from the next release on without a word."""
    two = shelf(tmp_path)
    moon = [entry(f"addons/moon/{n}.gd") for n in "ab"]
    for _ in range(2):   # until somebody answers
        rep, _ = job([*two, *moon, *OWN], tmp_path)
        assert asked(rep) == [["addons/moon/a.gd", "addons/moon/b.gd"]] and claimed(rep) == SRC
        [line] = rep.open
        assert R.describe(rep, line)[0] == "addons/moon/ (2 files)"
        assert says(rep)[0] == "They lie in addons with files that you said are not yours."
    write(tmp_path, lambda doc: [q.update(answer=said) for q in doc["questions"] if not q["answer"]])
    ours = {*SRC, *(paths(rep, line.at) if said == MINE else ())}
    for _ in range(2):
        rep, _ = job([*two, *moon, *OWN], tmp_path)
        assert rep.open == [] and {*claimed(rep)} == ours
    if said == NOT_MINE:   # and what comes to that one later is covered, as in the others
        more = [entry("addons/moon/c.gd"), entry("addons/talk/c.gd"), entry("addons/talk/in/d.gd")]
        rep, _ = job([*two, *moon, *more, *OWN], tmp_path)
        assert rep.open == [] and claimed(rep) == SRC and len(rep.never) == 3


def test_a_new_folder_in_a_refused_library_is_part_of_that(tmp_path):
    """A library has files of its own beside its folders. Its next version can bring another folder."""
    lib = [entry("game/zlib/zlib.h", "Mark Adler"), entry("game/zlib/src/a.c", "Mark Adler")]
    release([*lib, *OWN], tmp_path, {"game/zlib": NOT_MINE})
    rep, _ = job([*lib, entry("game/zlib/contrib/x.c"), *OWN], tmp_path)
    assert rep.open == [] and claimed(rep) == SRC and paths(rep, rep.follow) == ["game/zlib/contrib/x.c"]


def test_a_new_file_that_names_the_owner_alone_does_not_go_with_a_refused_library(tmp_path):
    """As a patch of theirs does. Where they refused files that name them there, it goes with those."""
    you = "Moon Harbor Games"
    for before, open_ in ((["Mark Adler"], True), (["Mark Adler", you], False)):
        (tmp_path / "answers.json").unlink(missing_ok=True)
        lib = [entry("third_party/zlib/zlib.h", *before), entry("third_party/zlib/b.c", "Mark Adler")]
        a = R.Answers.load(tmp_path / "answers.json")
        a.known = [you]
        rep = R.make([*lib, *OWN], a.ours)
        a.apply(rep)
        for x in rep.lines:
            x.answer = NOT_MINE
        rep.lines += a.more(rep)
        a.keep(rep)
        a.save()
        rep, _ = job([*lib, entry("third_party/zlib/moon.c", you), *OWN], tmp_path, known=[you])
        assert asked(rep) == ([["third_party/zlib/moon.c"]] if open_ else []) and claimed(rep) == SRC


def test_what_got_no_yes_gets_none_at_the_place_of_a_kept_file(tmp_path):
    """A new file was shown at the last question, and the owner did not say yes. Then the same bytes lay where a file
    lies that they keep. A build job signed for them as for its next version, and did not name them."""
    kept, new = entry("src/tool.c", "Bo Chen"), entry("src/found.c")
    looked([kept, *OWN], tmp_path, ["", "y", "m"])
    rep, a, _ = terminal([kept, new, *OWN], tmp_path, [])
    a.path = tmp_path / "answers.json"
    assert a.ask_later(rep, R.settled(rep).ours)   # they press Enter, which is no yes
    a.keep(rep)
    a.save()
    assert asked(job([kept, new, *OWN], tmp_path, looks=True)[0]) == [["src/found.c"]]
    for _ in range(2):
        rep, _ = job([at("src/tool.c", new), *OWN], tmp_path, looks=True)
        assert asked(rep) == [["src/tool.c"]] and claimed(rep) == SRC
    write(tmp_path, lambda doc: [q.update(answer=MINE) for q in doc["questions"] if not q["answer"]])
    rep, _ = job([at("src/tool.c", new), *OWN], tmp_path, looks=True)
    assert rep.open == [] and {*claimed(rep)} == {*SRC, "src/tool.c"}


def test_what_got_no_yes_twice_waits_on_at_the_place_of_a_kept_file(tmp_path):
    """The second time it lay at that place already."""
    kept, new = entry("src/tool.c", "Bo Chen"), entry("src/found.c")
    looked([kept, *OWN], tmp_path, ["", "y", "m"])
    for files in ([kept, new, *OWN], [at("src/tool.c", new), *OWN]):
        rep, a, _ = terminal(files, tmp_path, [])
        a.path = tmp_path / "answers.json"
        assert a.ask_later(rep, R.settled(rep).ours)
        a.keep(rep)
        a.save()
    rep, _ = job(files, tmp_path, looks=True)
    assert asked(rep) == [["src/tool.c"]] and claimed(rep) == SRC


def test_a_package_that_names_the_owner_can_hold_others_files():
    """A copy of a library can name anybody, also the one who packed it."""
    e = entry("six-1.0.whl!/six.py", "Moon Harbor", "Bo Chen")
    assert R.why_of(e, R.Ours(["Moon Harbor"]), frozenset(["six-1.0.whl"])) == (
        ("names", "Bo Chen"), ("package", "six-1.0.whl"))
    assert R.why_of({**e, "path": "src/six.py"}, R.Ours(["Moon Harbor"])) == (("names", "Bo Chen"),)


def test_answers_that_another_owner_gave_do_not_count_in_a_build_job(shell, registry):
    """Whoever builds a copy of somebody else's project has their answers beside it."""
    plain(shell)
    put(shell, {"kit/a.py": code(50, BO)})
    assert by_file(shell, ["src", "kit"])[0] == 0 and "kit/a.py" in listing(shell)
    shell["owner"]("other", "Sun Dock Games")
    n = len(shell["last"])
    done, out = shell["register"]("--version", "2")
    assert done == 3 and "NOT REGISTERED: The answers in" in out and "were given with another owner's key" in out
    assert len(shell["last"]) == n and "Nothing about the project was sent." in out


# ---------------------------------------------------------------- what goes to the registry
def test_what_only_lies_at_a_refused_place_is_not_called_refused(tmp_path):
    """The list of a stamp holds what its owner said is not theirs. What lies at the place of a refused file by now and
    holds something else can be its next version, or any other file, also one of the owner's own. They said no word of
    it, whomever it names."""
    release([entry("src/x.c", "Bo Chen"), entry("src/y.c", "Bo Chen"), *OWN], tmp_path, {"Bo Chen": NOT_MINE})
    files = [entry("src/x.c", "Bo Chen", sha="5" * 64), entry("src/y.c", sha="6" * 64), *OWN]
    for _ in range(2):
        rep, _ = job(files, tmp_path)
        assert claimed(rep) == SRC and R.said_not_mine(rep) == set()


# ---------------------------------------------------------------- a small world, where each file is known by its bytes
WORLD = {"m0": MINE, "m1": MINE, "m2": MINE, "t0": NOT_MINE, "t1": NOT_MINE, "t2": NOT_MINE}
NAMES = {"m2": ("Bo Chen",), "t1": ("Bo Chen",), "t2": ("Ann Bolt",)}
PLACES = ["a.c", "src/a.c", "src/b.c", "src/net/c.c", "lib/x.c", "lib/y.c", "third_party/q/k.c", "out/m.c"]


class Owner:
    """An owner who knows each file by its bytes, and never says two things of the same. They answer at a terminal or in
    the file, stop anywhere, and correct what the file says of a place by what lies there now."""

    def __init__(self, seed, tmp_path):
        self.r, self.path = random.Random(seed), tmp_path / "answers.json"
        self.here, self.said = {}, {}

    def files(self):
        return [entry(p, *NAMES.get(c, ()), sha=R.sha256_hex(c.encode())) for p, c in sorted(self.here.items())]

    def next_release(self):
        old, pool = self.here, sorted(WORLD)
        known = {c for c in old.values()}
        self.here = {p: old[p] if p in old and self.r.random() < .6 else self.r.choice(pool)
                     for p in PLACES if self.r.random() < .75} or {"a.c": "m0"}
        if len(self.here) > 1 and self.r.random() < .4:   # two change places
            a, b = self.r.sample(sorted(self.here), 2)
            self.here[a], self.here[b] = self.here[b], self.here[a]
        self.said = {c: x for c, x in self.said.items() if c in known}   # an older version may be forgotten

    def of(self, rep, some):
        return {self.here[rep.files[i]["path"]] for i in some}

    def terminal(self, stops):
        """Gives whether the owner came to the end, and the report."""
        a = R.Answers.load(self.path)
        left = [self.r.randint(1, 5) if stops else 99]
        line = []

        def ask(text):
            left[0] -= 1
            if not left[0]:
                return self.r.choice(["q", None])
            if "Type their numbers" in text:
                return ""
            if "[y/n]" in text:
                return "y"
            some = line[-1]
            whose = {WORLD[c] for c in self.of(rep_[0], some.at)}
            key = {MINE: "m", NOT_MINE: "n"}[whose.pop()] if len(whose) == 1 else "o"
            if key != "o":
                apart = set(R.apart(rep_[0], some)) if key == "m" else set()
                for c in self.of(rep_[0], set(some.at) - apart):
                    self.said[c] = WORLD[c]
            return key
        rep_ = [R.make(self.files(), a.ours)]
        a.apply(rep_[0])
        real, S.show_line = S.show_line, lambda rep, x, say: (rep_.__setitem__(0, rep), line.append(x))
        try:
            rep = S.settle(rep_[0], a, lambda _: None, ask)
        except S.Stopped:
            return False, None
        finally:
            S.show_line = real
        return True, rep

    def in_the_file(self):
        """Build jobs, and the owner who answers in the file what they ask. Gives the last report."""
        for _ in range(12):
            rep, _ = job(self.files(), self.path.parent)
            if not rep.open:
                return rep
            doc = json.loads(self.path.read_text())
            for q in doc["questions"]:
                there = [self.here[p] for p in doc["files"][q["id"]] if p in self.here]
                if not q["answer"] and there and not q.get("waits_with_others"):
                    whose = {WORLD[c] for c in there}
                    q["answer"] = whose.pop() if len(whose) == 1 else OPEN
            self.path.write_text(json.dumps(doc))
        raise AssertionError("it never ends")

    def corrects(self):
        """Whoever finds an answer in the file that does not fit what lies there changes it."""
        doc = json.loads(self.path.read_text())
        for q in doc["questions"]:
            there = {WORLD[self.here[p]] for p in doc["files"][q["id"]] if p in self.here}
            if q["answer"] and len(there) == 1 and self.r.random() < .4:
                q["answer"] = there.pop()
        self.path.write_text(json.dumps(doc))


@pytest.mark.parametrize("seed", range(120))
def test_in_a_small_world_the_bytes_decide(tmp_path, seed):
    """Few places and few files, so that all of them change, move and come back at once. Whatever happens, what the
    owner refused is not claimed. And what they kept is claimed at one place at least, or they are asked."""
    o = Owner(seed, tmp_path)
    for release_ in range(6):
        o.next_release()
        if release_ and o.path.exists() and o.r.random() < .3:
            o.corrects()
        done, rep = o.terminal(stops=o.r.random() < .5) if o.r.random() < .5 else (False, None)
        if not done or o.r.random() < .5:
            rep = o.in_the_file()
        ours = {o.here[p] for p in claimed(rep)}
        story = seed, release_, o.here, claimed(rep), o.said
        assert not {c for c in ours if WORLD[c] == NOT_MINE and o.said.get(c) == NOT_MINE}, story
        kept = {c for c in o.here.values() if o.said.get(c) == MINE}
        assert kept <= ours, story
        o.said.update({c: MINE for c in ours if NAMES.get(c) and WORLD[c] == MINE})
