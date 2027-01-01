"""0.7.10: an owner's answers from one release to the next, as the first independent review of them found them wanting.
No answer is lost or overruled, and nothing is registered that the owner refused or never saw."""

import json
import os
import zipfile

import pytest

import test_report
from grantstamp import letgo
from grantstamp import report as R
from grantstamp import settle as S
from grantstamp.fingerprint import Options, fingerprint
from grantstamp.fingerprint import bundle as B
from test_report import (MINE, NOT_MINE, NOT_SURE, THEIRS, answer, claimed, code, entry, lines, paths, release, talk)

shell = test_report.shell   # a terminal and a project
OWN = [entry("src/a.c"), entry("src/b.c"), entry("src/c.c")]
JQ = entry("web/jquery.min.js")                          # called as a part of jQuery is
COPY = entry("src/x.js", sha=JQ["sha256"])               # the same bytes, under another name
GUI = [entry(f"gui/{n}.c", "Bo Chen") for n in "abcd"]


def edit(shell, fn):
    """Change the answers file as an owner does in an editor."""
    doc = json.loads(shell["answers"].read_text())
    fn(doc)
    shell["answers"].write_text(json.dumps(doc))


def write(tmp_path, fn):
    path = tmp_path / "answers.json"
    doc = json.loads(path.read_text())
    fn(doc)
    path.write_text(json.dumps(doc))


def said_of(tmp_path):
    """What the file says of each file that it holds."""
    doc = json.loads((tmp_path / "answers.json").read_text())
    return {p: q["answer"] for q in doc["questions"] for p in doc["files"][q["id"]]}


def about(tmp_path):
    return [(q["about"], q["answer"]) for q in json.loads((tmp_path / "answers.json").read_text())["questions"]]


def listing(shell):
    """The files of the last stamp, by their paths."""
    doc = json.loads((shell["home"] / "reports" / f"{shell['last'][-1]}.files.json").read_text())
    return sorted(p for p, _ in doc["files"].values())


def job(files, tmp_path, looks=False, parts=(), known=(), **kw):
    """A release in a build job, by the answers file alone: the report with all that is asked, and the answers."""
    a = R.Answers.load(tmp_path / "answers.json")
    a.known = list(known)
    rep = R.make(files, a.ours, parts=parts)
    a.apply(rep, unsure=True)
    while more := a.more(rep):
        rep.lines = [*more, *rep.lines]
    if looks:
        rep.lines = [*a.unseen(rep), *rep.lines]
    a.keep(rep)
    a.save()
    return rep, a


def terminal(files, tmp_path, typed, **kw):
    a = R.Answers.load(tmp_path / "answers.json")
    return talk(files, typed, a, **kw)


# ---------------------------------------------------------------- an answer about files, and one about a name
def test_what_is_said_of_files_counts_over_the_name_in_them(shell, registry):
    """"not mine" and "open" were passed over once the name in the files was the owner's, also in the same edit."""
    assert shell["register"]()[0] == 3

    def both(said):
        def change(doc):
            doc["names"]["Lior Halphon"] = "mine"
            for q in doc["questions"]:
                q["answer"] = "not mine" if q["kind"] == "folder" else said
        return change
    edit(shell, both("not mine"))
    done, out = shell["register"]("--yes")
    assert done == 0 and "src/shade.py" not in listing(shell), out
    # the other way round it was the owner's, and they learn better a release later
    edit(shell, both("mine"))
    assert shell["register"]("--yes", "--version", "2")[0] == 0 and "src/shade.py" in listing(shell)
    edit(shell, lambda doc: [q.update(answer="not mine") for q in doc["questions"] if q["kind"] == "names"])
    assert shell["register"]("--yes", "--version", "3")[0] == 0 and "src/shade.py" not in listing(shell)
    # and "open" is asked about, in pieces
    edit(shell, lambda doc: [q.update(answer="open") for q in doc["questions"] if q["kind"] == "names"])
    done, out = shell["register"]("--yes", "--version", "4")
    assert done == 3 and "\nsrc/shade.py\n    It was asked about before, and has no answer yet.\n" in out


@pytest.mark.parametrize("said", ["open", NOT_SURE])
def test_a_folder_is_asked_about_again_though_its_name_is_the_owners(tmp_path, said):
    """gui/ was theirs whole, and so was the name in it. "open" there asked nothing, and all of it was claimed."""
    files = [*GUI, entry("gui/slider.c"), *OWN]
    release(files, tmp_path, {"gui": MINE})
    write(tmp_path, lambda doc: doc["names"].update({"Bo Chen": "mine"}))
    assert len(claimed(job(files, tmp_path)[0])) == 8
    write(tmp_path, lambda doc: [q.update(answer=said) for q in doc["questions"]])
    rep, a = job(files, tmp_path)
    assert claimed(rep) == [e["path"] for e in OWN]
    assert len(rep.open) == (5 if said == "open" else 0)
    # an owner who writes the same word for all answers at once changes nothing that the tool keeps for itself
    text = (tmp_path / "answers.json").read_text().replace(f'"{said}"', '"mine"')
    (tmp_path / "answers.json").write_text(text)
    assert not any(x.done for x in R.Answers.load(tmp_path / "answers.json").kept if x.answer == MINE)


def test_a_name_that_is_chosen_later_ends_an_answer_and_the_file_says_so(tmp_path):
    """The files were claimed, and the file went on saying "not mine" of them."""
    files = [entry("x.c", "Ann Bolt"), entry("y.c", "Ann Bolt"), *OWN]
    rep, _ = release(files, tmp_path, {"Ann Bolt": NOT_MINE})
    assert claimed(rep) == paths(rep, [2, 3, 4]) and about(tmp_path) == [("2 files, such as x.c", NOT_MINE)]
    write(tmp_path, lambda doc: doc["names"].update({"Ann Bolt": "mine"}))
    rep, _ = job(files, tmp_path)
    assert len(claimed(rep)) == 5 and not rep.open
    assert about(tmp_path) == [("settled by a name: Ann Bolt: x.c, y.c", "")]
    # when the owner takes the name back, the files are asked about, also one that says nothing in its next version
    write(tmp_path, lambda doc: doc["names"].update({"Ann Bolt": "not mine"}))
    rep, _ = job([entry("x.c", sha="1" * 64), *files[1:]], tmp_path)
    assert sorted(p for x in rep.open for p in paths(rep, x.at)) == ["x.c", "y.c"]
    # and one that is chosen at a terminal comes after what was written into the file before
    (tmp_path / "answers.json").unlink()
    release(files, tmp_path)
    write(tmp_path, lambda doc: [q.update(answer="not mine") for q in doc["questions"]])
    rep, _, _ = terminal([*files, entry("z.c", "Ann Bolt", "Bo Chen")], tmp_path, ["1", "y", "n"])
    assert claimed(rep) == ["x.c", "y.c", *(e["path"] for e in OWN)]
    # "not mine" for a folder is about the folder, so no name ends it
    (tmp_path / "answers.json").unlink()
    release([*GUI, *OWN], tmp_path, {"gui": NOT_MINE})
    write(tmp_path, lambda doc: doc["names"].update({"Bo Chen": "mine"}))
    rep, _ = job([*GUI, *OWN], tmp_path)
    assert claimed(rep) == [e["path"] for e in OWN]


# ---------------------------------------------------------------- copies that were left out without a question
def test_a_terminal_and_a_stop_forget_no_copy(shell, registry):
    """A build job went on leaving out the next version of a copy, and a terminal claimed it. One look with the same
    command, stopped at any question, and the next build job claimed it as well."""
    game = shell["game"]
    lib, own = code(40), "# Copyright (c) 2026 Moon Harbor Games\n"
    for path in ("src/shade.py", "third_party/zlib.c", "third_party/README.txt", "steam_api64.dll"):
        (game / path).unlink()
    (game / "web").mkdir()
    (game / "web" / "jquery.min.js").write_bytes(lib)
    (game / "src" / "own.py").write_bytes(lib)
    done, out = shell["register"](typed=["n"])
    assert done == 0 and "Left out too, as it holds the same bytes as what is not yours: src/own.py" in out
    mine = ["src/c.py", "src/main.py", "src/util.py"]
    assert listing(shell) == mine
    (game / "src" / "own.py").write_bytes(code(41))                    # the next version of that copy
    before = shell["answers"].read_bytes()
    for typed, last in (([], "y"), ([], "q")):                       # registered at a terminal, or only looked at
        shell["answers"].write_bytes(before)
        done, out = shell["register"]("--version", f"2{last}", typed=typed, last=last)
        assert done in (0, "nothing was registered") and listing(shell) == mine, out
        assert shell["register"]("--version", f"3{last}")[0] == 0 and listing(shell) == mine
    # nor is it forgotten when a question comes, and the window is closed there
    (game / "src" / "new.py").write_bytes(code(42, "# Copyright (c) 2019 Bo Chen\n"))
    a = R.Answers.load(shell["answers"])
    a.known = ["Moon Harbor Games"]
    rep = R.make(fingerprint(game, Options(hints=True))["files"], a.ours)
    a.apply(rep)
    names = "\nType their numbers, such as 1 3, or press Enter if none is: "
    with pytest.raises(KeyError):
        S.settle(rep, a, lambda text: None, {names: ""}.__getitem__)
    (game / "src" / "new.py").write_text(own + "x = 1\n" * 100)
    assert shell["register"]("--version", "4")[0] == 0 and "src/own.py" not in listing(shell)
    # nor by a release without it
    (game / "src" / "own.py").unlink()
    assert shell["register"]("--version", "5")[0] == 0
    (game / "src" / "own.py").write_bytes(code(43))
    assert shell["register"]("--version", "6")[0] == 0 and "src/own.py" not in listing(shell)


def refused(tmp_path, *more):
    """A release in which jQuery is refused, and its copy goes with it."""
    a = R.Answers.load(tmp_path / "answers.json")
    rep, a, shown = talk([JQ, COPY, *OWN], ["n"], a)
    assert claimed(rep) == [e["path"] for e in OWN] and "Left out too" in shown


def test_what_becomes_of_a_copy_that_was_left_out(tmp_path):
    path = tmp_path / "answers.json"
    refused(tmp_path)
    kept, own = path.read_bytes(), [e["path"] for e in OWN]
    changed = {**COPY, "sha256": "7" * 64}

    def then(*files, edit=None):
        path.write_bytes(kept)
        if edit:
            write(tmp_path, edit)
        rep, _ = job([*files, *OWN], tmp_path)
        return claimed(rep), [paths(rep, x.at) for x in rep.open]
    assert then(JQ, changed) == (own, [])                                       # its next version
    assert then(changed) == (own, [])                                           # though the refused file is gone
    assert then(JQ, changed, entry("src/y.js", sha="7" * 64)) == (own, [])      # and a copy of that one
    assert then(JQ, {**COPY, "path": "src/z.js"}) == (own, [])                  # moved
    # when the refused file is the owner's after all, so is its copy. While it is asked about again, the copy is too
    engine = [q for q in json.loads(kept)["questions"] if q["kind"] == "engine"]
    assert len(engine) == 1

    def say(answer):
        return lambda doc: [q.update(answer=answer) for q in doc["questions"] if q["kind"] == "engine"]
    for one in (COPY, changed):
        assert then(JQ, one, edit=say("mine")) == ([JQ["path"], COPY["path"], *own], [])
        assert NOT_MINE not in said_of(tmp_path).values()   # and the file says nothing else
    assert then(JQ, changed, edit=say(""))[1] == [["src/x.js"], ["web/jquery.min.js"]]
    # who keeps the copy then, and refuses the other, is not asked again: not as they are, nor when both change alike
    write(tmp_path, lambda doc: [q.update(answer="mine" if "src/x.js" in doc["files"][q["id"]] else "not mine")
                                 for q in doc["questions"]])
    for sha in (JQ["sha256"], "6" * 64):
        rep, _ = job([{**JQ, "sha256": sha}, {**COPY, "sha256": sha}, *OWN], tmp_path)
        assert claimed(rep) == [COPY["path"], *own] and not rep.open
    # a copy that changed, and then moved
    path.write_bytes(kept)
    job([JQ, changed, *OWN], tmp_path)
    rep, _ = job([JQ, {**changed, "path": "src/z.js"}, *OWN], tmp_path)
    assert claimed(rep) == own and not rep.open


def test_an_answer_about_a_copy_ends_what_was_done_with_it(tmp_path):
    refused(tmp_path)
    write(tmp_path, lambda doc: [q.update(answer="mine") for q in doc["questions"] if q["kind"] == "copy"])
    rep, _ = job([JQ, COPY, *OWN], tmp_path)
    assert claimed(rep) == ["src/x.js", *(e["path"] for e in OWN)] and not rep.open
    assert said_of(tmp_path) == {"web/jquery.min.js": NOT_MINE, "src/x.js": MINE}
    # and it is not asked about again in their next versions, as long as both are the same
    rep, _ = job([{**JQ, "sha256": "9" * 64}, {**COPY, "sha256": "9" * 64}, *OWN], tmp_path)
    assert "src/x.js" in claimed(rep) and not rep.open


def test_the_same_bytes_kept_and_refused_by_themselves_are_asked_about(tmp_path):
    """"m" for one of two became "not mine" with the answer about the other, and only a line on the screen said so."""
    lib = entry("vendor/x.c", "Bo Chen")
    files = [entry("src/x.c", "Bo Chen", sha=lib["sha256"]), lib, *OWN]
    rep, a, shown = terminal(files, tmp_path, ["", "y", "o", "m", "n", "m"])
    assert "\n1 of 1\nsrc/x.c\n    It is the same, byte for byte, as vendor/x.c, which is not yours.\n    But you " \
        "said that it is yours.\n" in shown
    assert claimed(rep) == ["src/x.c", *(e["path"] for e in OWN)]
    a.path = tmp_path / "answers.json"
    a.save()
    rep, _ = job(files, tmp_path)
    assert not rep.open and "src/x.c" in claimed(rep)          # it is asked once
    # one that was asked about as a copy, and kept by itself, is not asked about again. Nor when both change alike
    (tmp_path / "answers.json").unlink()
    lib = [entry("vendor/a.c"), entry("vendor/b.c")]
    files = [*(entry(f"src/{n}2.c", sha=e["sha256"]) for n, e in zip("ab", lib)), *lib, *OWN]
    rep, a, _ = terminal(files, tmp_path, ["n", "o", "m", "n"])
    assert claimed(rep) == ["src/a2.c", *(e["path"] for e in OWN)]
    a.keep(rep)
    a.save()
    for sha in (lib[0]["sha256"], "8" * 64):
        files[0], files[2] = entry("src/a2.c", sha=sha), entry("vendor/a.c", sha=sha)
        rep, _ = job(files, tmp_path)
        assert not rep.open and claimed(rep) == ["src/a2.c", *(e["path"] for e in OWN)]


# ---------------------------------------------------------------- copies of what the owner kept
def test_a_copy_of_a_kept_file_is_named_and_theirs_as_long_as_it_is_the_same(tmp_path):
    """It was taken for the owner's without a word. Its path stayed "mine", also for another file of that person."""
    lib = entry("lib/a.c", "Bo Chen")
    release([lib, *OWN], tmp_path, {"Bo Chen": MINE})
    twin = entry("lib/new.c", "Bo Chen", sha=lib["sha256"])
    rep, a = job([lib, twin, *OWN], tmp_path)
    assert claimed(rep) == ["lib/a.c", "lib/new.c", *(e["path"] for e in OWN)] and not rep.open
    assert S.new_files(rep, a, set(R.settled(rep).ours))[:2] == [
        "New, and taken for yours too, as it holds the same bytes as what you said is yours:", "    lib/new.c"]
    # once, but not before a release with it was signed: this one could have stopped at a question
    rep, a = job([lib, twin, *OWN], tmp_path)
    assert S.new_files(rep, a, set(R.settled(rep).ours))[1:2] == ["    lib/new.c"]
    a.told(rep)
    rep, a = job([lib, twin, *OWN], tmp_path)
    assert not S.new_files(rep, a, set(R.settled(rep).ours))
    kept = (tmp_path / "answers.json").read_bytes()
    # both in a next version, which is the same in both
    next_ = [entry(p, "Bo Chen", sha="2" * 64) for p in ("lib/a.c", "lib/new.c")]
    rep, _ = job([*next_, *OWN], tmp_path)
    assert "lib/new.c" in claimed(rep) and not rep.open
    # the first alone: the other still holds what the owner kept
    (tmp_path / "answers.json").write_bytes(kept)
    rep, _ = job([entry("lib/a.c", "Bo Chen", sha="2" * 64), twin, *OWN], tmp_path)
    assert "lib/new.c" in claimed(rep) and not rep.open
    # and the copy alone: it is another file, that nobody said anything about
    (tmp_path / "answers.json").write_bytes(kept)
    rep, _ = job([lib, entry("lib/new.c", "Bo Chen", sha="3" * 64), *OWN], tmp_path)
    assert [paths(rep, x.at) for x in rep.open] == [["lib/new.c"]] and "lib/a.c" in claimed(rep)
    # one that moved is no copy, and keeps its answer whatever its next version holds
    release([lib, *OWN], tmp_path, {"Bo Chen": MINE})
    job([{**lib, "path": "gfx/a.c"}, *OWN], tmp_path)
    rep, a = job([entry("gfx/a.c", "Bo Chen", sha="4" * 64), *OWN], tmp_path)
    assert "gfx/a.c" in claimed(rep) and not rep.open and not rep.twins


def test_a_new_copy_of_a_file_that_says_nothing_is_named_too():
    files = [*OWN]
    a, rep = R.Answers(), R.make(files)
    a.look(rep, range(3))
    rep = R.make([*files, entry("dist/a.c", sha=OWN[0]["sha256"])])
    assert S.new_files(rep, a, set(range(4)))[1:] == ["    dist/a.c"]
    assert a.unseen(rep) == []           # though a build job does not stop for bytes that the owner looked through
    # one that moved is not new
    rep = R.make([*files[1:], entry("dist/a.c", sha=OWN[0]["sha256"])])
    assert S.new_files(rep, a, set(range(3))) == []


def test_a_refused_file_that_moves_over_a_kept_one_stays_refused(shell, registry):
    """The bytes that the owner refused, at the path of one that they kept, were theirs as they had said."""
    game = shell["game"]
    assert shell["register"](typed=["", "", "n", "m"])[0] == 0 and "src/shade.py" in listing(shell)
    lib = (game / "third_party" / "README.txt").read_bytes()
    (game / "third_party" / "README.txt").unlink()
    (game / "src" / "shade.py").write_bytes(lib)
    kept = shell["answers"].read_bytes()
    done, out = shell["register"]("--version", "2")
    assert done == 0 and "src/shade.py" not in listing(shell), out
    assert "1 file that you were not asked about, as what you said was not yours covers it: src/shade.py" in out
    shell["answers"].write_bytes(kept)
    done, out = shell["register"]("--version", "2t", typed=[])
    assert "src/shade.py" not in listing(shell) and "covers it: src/shade.py" in out


# ---------------------------------------------------------------- what somebody looked through
def test_an_answer_about_one_folder_is_no_look_at_the_others(shell, registry):
    """"mine" for a folder with one file in it that names nobody, and the files in the folders above it were registered
    without a word."""
    game = shell["game"]
    for path in ("src/shade.py", "third_party/zlib.c", "third_party/README.txt", "steam_api64.dll"):
        (game / path).unlink()
    (game / "src" / "gui").mkdir()
    for k, name in enumerate("abcd"):
        (game / "src" / "gui" / f"{name}.py").write_bytes(code(50 + k, "# Copyright (c) 2019 Bo Chen\n"))
    (game / "src" / "gui" / "plain.py").write_bytes(code(55))
    for more in ((), ("--leave-out-open",)):
        shell["answers"].unlink(missing_ok=True)
        assert shell["register"](*more)[0] == 3
        answer(shell, folder="mine")
        done, out = shell["register"](*more)
        assert done == 3 and "nobody has looked through these files yet" in out
        assert "\n    src/c.py\n    src/util.py\n" in out and "New since you last looked" not in out
    answer(shell, rest="mine")
    assert shell["register"]()[0] == 0 and len(listing(shell)) == 8
    # from then on, a new file in one of these folders is named, and one in a new folder is asked about
    (game / "src" / "more.py").write_bytes(code(60))
    done, out = shell["register"]("--version", "2")
    assert done == 0 and "New since you last looked, and no copyright holder was found in it:\n    src/more.py" in out
    (game / "docs").mkdir()
    (game / "docs" / "x.py").write_bytes(code(61))
    done, out = shell["register"]("--version", "3")
    assert done == 3 and "nobody has looked through what is new" in out and "\ndocs/x.py\n" in out


def test_a_look_at_one_folder_is_kept_apart_from_one_at_all(tmp_path):
    a = R.Answers(path=tmp_path / "a.json", looked={"src": {"*": "", "ab12cd": "01234567"}, "lib/x": {"0f0f0f": "0"}})
    a.save()
    assert json.loads(a.path.read_text())["looked_at"] == {"lib/x": "0f0f0f0", "src": "* ab12cd01234567"}
    b = R.Answers.load(a.path)
    assert b.looked == a.looked and b.looked_through
    rep = R.make([entry("n.c"), entry("src/n.c"), entry("lib/n.c"), entry("lib/x/n.c")])
    assert [paths(rep, x.at) for x in b.unseen(rep)] == [["lib/n.c"]]    # the top folder was seen with src
    del b.looked["src"]
    assert not b.looked_through and [paths(rep, x.at) for x in b.unseen(rep)] == [["n.c", "src/n.c", "lib/n.c"]]
    # who looked at one folder is not told that these came since they looked
    head = "{} since you last looked, and no copyright holder was found in them:"
    assert S.new_files(rep, a, {0, 1, 2, 3})[0] == head.format("New")
    assert S.new_files(rep, b, {0, 1, 2, 3})[0] == head.replace("{} since you last looked", "You have not looked at "
                                                                "these files yet")


def test_open_at_the_question_about_the_rest_asks_about_it(shell, registry):
    """The owner had answered "not mine" there, and wrote "open" later, as the docs say of an answer that is wrong for a
    part of its files. Nothing was asked, and all of them were registered."""
    game = shell["game"]
    assert shell["register"]()[0] == 3
    answer(shell, folder="not mine", names="mine")
    assert shell["register"]()[0] == 3
    answer(shell, rest="not mine")
    assert shell["register"]()[0] == 0 and listing(shell) == ["src/main.py", "src/shade.py"]
    (game / "docs").mkdir()
    (game / "docs" / "x.py").write_bytes(code(61))
    assert shell["register"]("--version", "2")[0] == 3
    edit(shell, lambda doc: [q.update(answer=q["answer"] or "mine") for q in doc["questions"]])
    assert shell["register"]("--version", "2")[0] == 0 and "docs/x.py" in listing(shell)
    answer(shell, rest="open")
    kept = shell["answers"].read_bytes()
    done, out = shell["register"]("--version", "3")
    assert done == 3 and "\nsrc/c.py\n" in out and "\nsrc/util.py\n" in out
    edit(shell, lambda doc: [q.update(answer="mine") for q in doc["questions"] if q["about"] == "src/c.py"])
    edit(shell, lambda doc: [q.update(answer="not mine") for q in doc["questions"] if q["about"] == "src/util.py"])
    assert shell["register"]("--version", "3")[0] == 0
    assert listing(shell) == ["docs/x.py", "src/c.py", "src/main.py", "src/shade.py"]
    # and at a terminal
    shell["answers"].write_bytes(kept)
    done, out = shell["register"]("--version", "4", typed=["", "n", "m"])
    assert done == 0 and "src/c.py" not in listing(shell) and "src/util.py" in listing(shell), out


# ---------------------------------------------------------------- parts, exclusions, and files registered first
def test_a_part_that_was_the_owners_is_asked_about_once_its_bytes_are_others(shell, registry):
    """The tool kept no hash of a part that was taken back, so another file at its place was theirs for good."""
    dll = shell["game"] / "steam_api64.dll"
    done, out = shell["register"](typed=["1", "", "n", "n"])
    assert done == 0 and "steam_api64.dll" in listing(shell)
    assert list(json.loads(shell["answers"].read_text())["part_files"]) == ["steam_api64.dll"]
    assert shell["register"]("--version", "2")[0] == 0 and "steam_api64.dll" in listing(shell)
    dll.write_bytes(code(70, "/* Copyright (c) 2008 Valve Corporation */\n"))
    done, out = shell["register"]("--version", "3")
    assert done == 3 and "\nsteam_api64.dll\n    It names Valve Corporation.\n    It has the name of a well" in out
    done, out = shell["register"]("--version", "3", "--leave-out-open")
    assert done == 0 and "steam_api64.dll" not in listing(shell)
    assert "1 file with the name of a well-known part: steam_api64.dll" in out
    # at a terminal it is asked about, and what it says is told before anything is signed
    done, out = shell["register"]("--version", "4", typed=["1"])
    assert done == 0 and "it names Valve Corporation" in out and "steam_api64.dll" in listing(shell)
    assert "1 names somebody else" in out
    assert "\n  steam_api64.dll, with the name of Valve Corporation. You said that you made it.\n" in out
    doc = json.loads((shell["home"] / "reports" / f"{shell['last'][-1]}.json").read_text())
    assert doc["well_known_parts"] == {"steam_api64.dll": "mine"}


def test_a_part_that_the_owner_made_is_none_of_the_new_files():
    a = R.Answers(parts={"bin/SDL2.dll": MINE})
    a.look(R.make(OWN), range(3))
    rep = R.make([entry("bin/SDL2.dll"), *OWN])
    a.apply(rep)
    assert claimed(rep)[0] == "bin/SDL2.dll" and S.new_files(rep, a, {0, 1, 2, 3}) == [] and not a.unseen(rep)


def test_what_a_tool_made_and_names_others_is_told_of(shell, registry):
    """A source map names whose code is in it. The last question said that no copyright holder was found there."""
    game = shell["game"]
    (game / "src" / "main.py.map").write_bytes(code(71, "// Copyright (c) 2019 Bo Chen\n"))
    done, out = shell["register"](typed=[*THEIRS, "s"])
    assert done == 0 and "4 files will be registered as yours, with your signature: 1 names you, 1 names somebody " \
        "else and in 2 no copyright holder was found." in out
    assert "\nThis one names somebody else:\n  src/main.py.map, with the name of Bo Chen. A tool made it from " \
        "src/main.py, so it goes with that.\n" in out
    assert "\n1 file that names somebody else:\n    src/main.py.map\n" in out


def test_what_exclude_leaves_out_is_kept_though_there_is_nothing_else_to_keep(shell, registry):
    """With --yes, a build job kept no answers file, so the next release claimed the files."""
    game = shell["game"]
    for path in ("src/shade.py", "third_party/zlib.c", "third_party/README.txt", "steam_api64.dll"):
        (game / path).unlink()
    done, out = shell["register"]("--yes", "--exclude", "c.py")
    assert done == 0 and "Keep that file with the project" in out
    assert json.loads(shell["answers"].read_text())["excluded"] == ["c.py"]
    done, out = shell["register"]("--yes", "--version", "2")
    assert done == 3 and "src/c.py\n    It fits --exclude c.py, which left files out before." in out


def test_what_is_excluded_after_a_mine_is_asked_about(tmp_path):
    """The tool itself advises to leave out with --exclude what is someone else's. An older "mine" counted over that."""
    def then(files, *out):
        a = R.Answers.load(tmp_path / "answers.json")
        rep = R.make(files, a.ours)
        for what in out:
            rep.was_out |= {i: what for i, e in enumerate(files) if e["path"].startswith(what)}
        a.apply(rep, unsure=True)
        return rep, a
    files = [*GUI, entry("gui/plain.c"), entry("gui/me.c", "Moon Harbor"), *OWN]
    release(files, tmp_path, {"gui": MINE}, ours=["Moon Harbor"])
    rep, a = then(files, "gui")
    assert [x[:3] for x in lines(rep)] == [("folder", "gui", [e["path"] for e in files[:5]])]
    assert R.describe(rep, rep.lines[0]) == ("gui/ (5 of its 6 files)", [
        "4 of them name Bo Chen (4).", "They fit --exclude gui, which left files out before.",
        "One of them names nobody, and only lies beside the others. Open the question to answer about it by itself."])
    rep.lines[0].answer = MINE
    a.keep(rep)
    a.save()
    rep, _ = then(files, "gui")
    assert not rep.open and len(claimed(rep)) == 9          # it is asked once
    # so too where it was asked about for something else as well: it is a copy of what is not theirs
    (tmp_path / "answers.json").unlink()
    lib = [entry("vendor/x.c"), entry("vendor/y.c")]
    files = [entry("src/copy.c", sha=lib[0]["sha256"]), *lib, *OWN]
    release([*lib, *OWN], tmp_path, {"vendor": NOT_MINE})
    asked = []
    for _ in range(2):
        rep, a = then(files, "src/copy")
        while some := [x for x in rep.lines if x.answer is None] or a.more(rep):
            rep.lines += [x for x in some if x not in rep.lines]
            asked += [x.kind for x in some]
            for x in some:
                x.answer = MINE
        a.keep(rep)
        a.save()
        assert claimed(rep) == ["src/copy.c", *(e["path"] for e in OWN)]
    assert asked == ["excluded", "copy"]


@pytest.mark.parametrize("workers", [1, 2])
def test_exclude_leaves_out_what_a_tool_made_too(tmp_path, workers):
    """"--exclude fancy.js" left "fancy.js.map" claimed, which holds the library's source."""
    root = tmp_path / "p"
    for path in ("src/fancy.js", "src/fancy.js.map", "src/fancy.js.map.sha256", "src/own.js", "src/own.js.map",
                 "Art/x.png", "Art/x.png.meta", "Art.meta", "maps/dm1.map", "maps/dm1/x.txt", "gone.js.map"):
        (root / path).parent.mkdir(parents=True, exist_ok=True)
        (root / path).write_bytes(path.encode() * 100)
    with zipfile.ZipFile(root / "a.zip", "w") as z:
        for name in ("fancy.js", "fancy.js.map", "z.js", "z.js.map"):
            z.writestr(name, name * 100)
    opts = Options(exclude=("fancy.js", "Art", "dm1"), hints=True, workers=workers)
    got = fingerprint(root, opts)
    assert [e["path"] for e in got["files"]] == [
        "a.zip", "a.zip!/z.js", "a.zip!/z.js.map", "gone.js.map", "maps/dm1.map", "src/own.js", "src/own.js.map"]
    assert got["stats"]["typed"] == got["stats"]["excluded"] == 9 and got["stats"]["files"] == 7
    # a check is asked about what is typed, and nothing else
    plain = fingerprint(root, Options(exclude=("fancy.js", "Art", "dm1"), workers=workers))
    assert "src/fancy.js.map" in [e["path"] for e in plain["files"]]


def test_a_path_that_begins_as_a_home_folder_is_no_error(tmp_path):
    (tmp_path / "~nobody-here").mkdir()
    (tmp_path / "~nobody-here" / "x.c").write_bytes(b"x" * 200)
    assert B.called("~nobody-here/x.c", ["~nobody-here/x.c", "y.c"], tmp_path) == [0]
    assert fingerprint(tmp_path, Options(exclude=("~nobody-here/x.c",), hints=True))["files"] == []
    assert letgo.find(["~nobody-here/x.c", "~nobody-here/y.c"], {}, [], tmp_path)[:2] == ({}, [
        "~nobody-here/x.c", "~nobody-here/y.c"])       # they are named by a path in the project, or not at all


def test_what_somebody_registered_first_and_is_not_theirs_is_not_kept_as_theirs(shell, registry):
    """The owner had just said "mine" of it. That came back when anything was left out at the last question, and the
    file's next version was claimed."""
    game = shell["game"]
    shell["owner"]("rival", "Rival Works")
    other = shell["game"].parent / "rival-lib"
    other.mkdir()
    (other / "shade.py").write_bytes((game / "src" / "shade.py").read_bytes())
    assert shell["run"]("register", str(other), "--title", "Shades", typed=["1", "y", "y"])[0] == 0
    os.environ["GRANTSTAMP_HOME"] = str(shell["home"])
    done, out = shell["register"](typed=["", "", "n", "m", "n", "util.py"])
    assert done == 0 and "Someone registered this file before you" in out, out
    assert listing(shell) == ["src/c.py", "src/main.py"]
    doc = json.loads(shell["answers"].read_text())
    said = {p: q["answer"] for q in doc["questions"] for p in doc["files"][q["id"]]}
    assert said["src/shade.py"] == NOT_MINE
    (game / "src" / "shade.py").write_bytes(code(80, "# Copyright (c) 2019 Lior Halphon\n"))
    done, out = shell["register"]("--version", "2")
    assert done == 0 and "src/shade.py" not in listing(shell)


def test_what_follows_from_a_file_that_somebody_registered_first_is_asked(shell, registry):
    """Two files of a library turned out to be somebody else's, and the rest of it was claimed without a word."""
    game, rival = shell["game"], shell["game"].parent / "rival-lib"
    shell["owner"]("rival", "Rival Works")
    for folder in (rival, game / "ext" / "zlib"):
        folder.mkdir(parents=True)
        for n in "ab":
            (folder / f"{n}.py").write_bytes(code(200 + ord(n), "# Copyright (c) 2019 Rival Works\n"))
    (game / "ext" / "zlib" / "c.py").write_bytes(code(300))
    assert shell["run"]("register", str(rival), "--title", "Shades", typed=["y"])[0] == 0
    os.environ["GRANTSTAMP_HOME"] = str(shell["home"])
    done, out = shell["register"](typed=["", "", "n", "m", "n", "n", "n"])
    assert done == 0 and "Someone registered these files before you" in out, out
    assert "\n1 of 1\next/zlib/c.py\n    It lies in ext/zlib with files that you said are not yours.\n" in out
    assert listing(shell) == ["src/c.py", "src/main.py", "src/util.py"]


# ---------------------------------------------------------------- where the answers are
def test_answers_are_found_after_a_folder_becomes_a_checkout(shell, registry):
    """After "git init" they were looked for in the folder alone, so everything was asked again, or claimed."""
    game, beside = shell["game"], shell["answers"]
    done, out = shell["register"](typed=[*THEIRS, "util.py"])
    assert done == 0 and "note: your answers" not in out
    (game / ".git").mkdir()
    done, out = shell["register"]("--version", "2")
    inside = game / ".grantstamp-answers.json"
    assert done == 0 and listing(shell) == ["src/c.py", "src/main.py"] and not inside.exists()
    assert f"note: your answers are read from {beside}, where they were kept before. To keep them with the source, " \
        f"move that file to {inside}\n" in out
    # moved there, it is used, and says nothing. Two of them are told of
    beside.rename(inside)
    done, out = shell["register"]("--version", "3")
    assert done == 0 and "note: your answers" not in out and not beside.exists()
    beside.write_bytes(inside.read_bytes())
    done, out = shell["run"]("report", str(game), "--json")
    assert f"note: there are answers in {beside} too, and they are not read, as those in {inside} count." in out
    # a copy of the source that is no checkout has them too
    beside.unlink()
    (game / ".git").rmdir()
    assert R.answers_places(game) == (inside, beside, []) and R.answers_path(game) == inside
    inside.unlink()
    assert R.answers_places(game) == (beside, None, [])
    done, out = shell["run"]("report", str(game), "--answers", str(game / "x.json"))
    assert "note: your answers" not in out


def test_an_answers_file_that_could_not_be_read_again_is_not_written(tmp_path, monkeypatch):
    lib = R.Kept("folder", "lib", NOT_MINE, files={"lib/x.c": ("0", frozenset())})
    a = R.Answers(path=tmp_path / "a.json", kept=[lib])
    monkeypatch.setattr(R, "MAX_ANSWERS", 200)
    with pytest.raises(R.AnswersError, match="more than the 0 MiB that are read again. Leave out what others made"):
        a.save()
    assert not a.path.exists()


# ---------------------------------------------------------------- what the questions and the file say
def test_an_entry_says_where_its_files_lie(tmp_path):
    """It went on calling them by the folder that they had moved out of."""
    release([*GUI, *OWN], tmp_path, {"gui": MINE})
    job([*GUI[:3], {**GUI[3], "path": "src/d.c"}, *OWN], tmp_path)
    assert about(tmp_path) == [("gui/ (3 files), and elsewhere src/d.c, and 1 that is not in this version", MINE)]
    job([{**e, "path": "src/" + e["path"][4:].replace("a", "e").replace("b", "f")} for e in GUI], tmp_path)
    assert about(tmp_path)[0][0].startswith("src/e.c, src/f.c, src/c.c and 1 more, from gui/")


def test_a_question_that_only_waited_does_not_say_that_something_was_refused(tmp_path):
    lib = entry("vendor/x.js")
    files = [entry("dist/c.js", sha=lib["sha256"]), *OWN]
    terminal([*files, lib], tmp_path, ["x"])
    rep, a, shown = terminal(files, tmp_path, ["m"])
    assert "Of the files that are left, 1 file was left out before, with others that had no answer.\n" in shown
    assert "not yours." not in shown


def test_an_answer_that_was_taken_back_is_none(tmp_path):
    """"u", then "b", then "q" left "not sure" in the file, so a build job asked nothing about it."""
    files = [entry("a.c", "Ann Bolt"), entry("b.c", "Bo Chen"), *OWN]
    for key in "mnu":
        path = tmp_path / "answers.json"
        path.unlink(missing_ok=True)
        with pytest.raises(S.Stopped):
            terminal(files, tmp_path, ["", "y", key, "b", "q"])
        assert said_of(tmp_path) == {"a.c": "", "b.c": ""}
    # but who was not sure at an earlier release, and takes back what they say now, is still not sure
    path.unlink()
    release(files, tmp_path, {"Ann Bolt": NOT_SURE, "Bo Chen": NOT_SURE})
    with pytest.raises(S.Stopped):
        terminal(files, tmp_path, ["", "y", "m", "b", "q"])
    assert said_of(tmp_path)["a.c"] == NOT_SURE


def test_who_stops_keeps_what_was_asked(tmp_path):
    """Else the next build job says nothing of it."""
    files = [entry("a.c", "Ann Bolt"), entry("b.c", "Bo Chen"), *OWN]
    with pytest.raises(S.Stopped):      # at the names, where "q" is not "none of them"
        terminal(files, tmp_path, ["q", "y", "m", "m"])
    assert said_of(tmp_path) == {"a.c": "", "b.c": ""}
    assert json.loads((tmp_path / "answers.json").read_text())["names"] == {}
    (tmp_path / "answers.json").unlink()
    with pytest.raises(S.Stopped):      # and at the first question
        terminal(files, tmp_path, ["", "y", "q"])
    assert said_of(tmp_path) == {"a.c": "", "b.c": ""}


def test_the_keys_at_the_last_question(shell, registry):
    """"b" with nothing to take back, and something in the project that is called so, ended in an error."""
    game = shell["game"]
    (game / "b").mkdir()
    (game / "b" / "y.py").write_bytes(code(90))
    done, out = shell["register"](typed=[*THEIRS, "b", "b"])
    assert done == 0 and "Left out as not yours: 1 file, in b/" in out and "Taken back." in out
    assert "b/y.py" in listing(shell)
    # and "q" stops at a question for y or n too
    done, out = shell["register"]("--version", "2", typed=["src/util.py", "y"], last="q")
    assert done == 0 and out.rstrip().endswith("there too? [y/n]") and out.count("there too? [y/n]") == 1
    for many in (["a.c"], ["a.c", "b.c"]):
        for same in (True, False):
            with pytest.raises(S.Stopped):
                S.ask_yours(many, lambda text: None, lambda text: "Q", same)


# ---------------------------------------------------------------- what no test had noticed
def test_a_new_answer_is_none_about_files_that_are_away(tmp_path):
    """Nobody saw them when it was given."""
    release([*GUI, *OWN], tmp_path)
    assert said_of(tmp_path) == {e["path"]: "" for e in GUI}
    release([*GUI[:3], *OWN], tmp_path, {"gui": MINE})
    assert said_of(tmp_path) == {**{e["path"]: MINE for e in GUI[:3]}, "gui/d.c": ""}
    rep, _ = job([*GUI, *OWN], tmp_path)
    assert [paths(rep, x.at) for x in rep.open] == [["gui/d.c"]] and "gui/d.c" not in claimed(rep)
    # nor one about a piece of a question, whose entry goes on
    (tmp_path / "answers.json").unlink()
    kit = [*(entry(f"kit/{n}.c", "Bo Chen") for n in "abc"), entry("kit/d.c", "Cy Diaz")]
    release([*kit, *OWN], tmp_path)
    write(tmp_path, lambda doc: doc["questions"][0].update(answer="open"))
    release([*kit, *OWN], tmp_path)
    release([*kit[:2], kit[3], *OWN], tmp_path, {"Bo Chen": MINE, "Cy Diaz": NOT_MINE})
    rep, _ = job([*kit, *OWN], tmp_path)
    assert [paths(rep, x.at) for x in rep.open] == [["kit/c.c"]]


def test_each_answer_is_written_as_it_is_given(tmp_path):
    """A window that is closed gives no key to stop, so what was not written then is lost."""
    files = [entry("a.c", "Ann Bolt"), entry("b.c", "Bo Chen"), *OWN]
    a = R.Answers.load(tmp_path / "answers.json")
    rep, keys = R.make(files), ["", "y", "n"]
    a.apply(rep)

    def ask(text):
        if len(keys) == 0:
            assert said_of(tmp_path) == {"a.c": NOT_MINE, "b.c": ""}
            raise SystemExit
        return keys.pop(0)
    with pytest.raises(SystemExit):
        S.settle(rep, a, lambda text: None, ask)


def test_pieces_of_a_question_stay_pieces_whatever_is_said_of_them(tmp_path):
    files = [*(entry(f"kit/{d}/{n}.c", "Bo Chen") for d in "abc" for n in "xy"), *OWN]
    three = [["kit/a/x.c", "kit/a/y.c"], ["kit/b/x.c", "kit/b/y.c"], ["kit/c/x.c", "kit/c/y.c"]]

    def asked():
        rep, _ = job(files, tmp_path)
        return sorted(paths(rep, x.at) for x in rep.open)
    release(files, tmp_path)
    write(tmp_path, lambda doc: doc["questions"][0].update(answer="open"))
    assert asked() == three and asked() == three                      # "open" gives pieces, and they stay so
    # one of which the owner is not sure is a piece too, when it is asked again
    write(tmp_path, lambda doc: doc["questions"][0].update(answer="not sure"))
    assert asked() == three[1:]
    rep, a = R.make(files), R.Answers.load(tmp_path / "answers.json")
    a.apply(rep)
    assert sorted(paths(rep, x.at) for x in rep.open) == three and all(x.opened for x in rep.open)
    # what a "mine" for the folder does not cover is a question of its own
    odd = [*(entry(f"ui/{n}.c") for n in "abcdef"), entry("ui/f.ttf", "Bo Chen"), entry("ui/g.ttf", "Bo Chen"), *OWN]
    odd = test_report.under("ui", "Ann Bolt", files=odd[:8]) + odd[8:]
    release(odd, tmp_path)
    write(tmp_path, lambda doc: [q.update(answer="mine") for q in doc["questions"] if q["what"] == "ui"])
    rep, _ = job(odd, tmp_path)
    assert [paths(rep, x.at) for x in rep.open] == [["ui/f.ttf", "ui/g.ttf"]]
    (tmp_path / "answers.json").unlink()
    with pytest.raises(S.Stopped):
        terminal(odd, tmp_path, ["", "y", "m", "q"])
    for _ in range(2):
        rep, _ = job(odd, tmp_path)
        assert [(x.kind, x.what, len(x.at)) for x in rep.open] == [("names", "Bo Chen", 2)]


def test_what_is_new_goes_with_the_piece_about_its_folder(tmp_path):
    files = [entry(f"kit/{d}/{n}.c", "Bo Chen") for d in "ab" for n in "xy"] + OWN
    release(files, tmp_path)
    write(tmp_path, lambda doc: doc["questions"][0].update(answer="open"))
    job(files, tmp_path)
    more = [*files, entry("kit/a/new.c", "Bo Chen"), entry("kit/b/tiny.h", size=60)]
    rep, _ = job(more, tmp_path)
    assert sorted(sorted(paths(rep, x.at)) for x in rep.open) == [
        ["kit/a/new.c", "kit/a/x.c", "kit/a/y.c"], ["kit/b/tiny.h", "kit/b/x.c", "kit/b/y.c"]]
    # and one that is too small to be asked about goes with a piece that is about no folder
    (tmp_path / "answers.json").unlink()
    files = [*(entry(f"kit/{n}.c", "Bo Chen") for n in "abc"), entry("kit/d.c", "Cy Diaz"), *OWN]
    release(files, tmp_path)
    write(tmp_path, lambda doc: doc["questions"][0].update(answer="open"))
    job(files, tmp_path)
    rep, _ = job([*files, entry("kit/tiny.h", size=60)], tmp_path)
    assert claimed(rep) == [e["path"] for e in OWN]
    assert sorted(len(x.at) for x in rep.open) == [1, 4]


def test_a_copy_that_was_asked_about_is_asked_about_again_as_one(tmp_path):
    folder = [entry("vendor/a.c", "Bo Chen"), entry("vendor/b.c", "Bo Chen")]
    files = [*(entry(f"src/{n}2.c", "Bo Chen", sha=e["sha256"]) for n, e in zip("ab", folder)), *folder, *OWN]
    release(files, tmp_path, {"vendor": NOT_MINE, "Bo Chen": MINE})
    for _ in range(3):          # and stays that question, though its files name somebody too
        rep, _ = job(files, tmp_path)
        assert [(x.kind, paths(rep, x.at)) for x in rep.open] == [("copy", ["src/a2.c", "src/b2.c"])]
        assert claimed(rep) == [e["path"] for e in OWN]


def test_not_mine_for_a_folder_ends_at_one_in_it_that_was_kept(tmp_path):
    lib = [entry("lib/fat/1.c", "Bo Chen"), entry("lib/fat/2.c", "Bo Chen")]
    mine = [entry("lib/fat/in/1.c", "Cy Diaz"), entry("lib/fat/in/2.c", "Cy Diaz")]

    def kept(what, said, files, who):
        return R.Kept("folder", what, said, True, {
            e["path"]: (e["sha256"][:16], frozenset([f"names: {who}"])) for e in files}, done=True)
    a = R.Answers(path=tmp_path / "answers.json", kept=[
        kept("lib/fat", NOT_MINE, lib, "bo chen"), kept("lib/fat/in", MINE, mine, "cy diaz")])
    a.save()
    rep, _ = job([*lib, *mine, entry("lib/fat/in/3.c"), entry("lib/fat/3.c"), *OWN], tmp_path)
    assert claimed(rep) == ["lib/fat/in/1.c", "lib/fat/in/2.c", "lib/fat/in/3.c", *(e["path"] for e in OWN)]
    assert paths(rep, rep.follow) == ["lib/fat/3.c"] and not rep.open
    # and not at one of which only a part was kept
    a.kept[1].wide, a.text = False, (tmp_path / "answers.json").read_bytes()
    a.save()
    rep, _ = job([*lib, *mine, entry("lib/fat/in/3.c"), *OWN], tmp_path)
    assert claimed(rep) == ["lib/fat/in/1.c", "lib/fat/in/2.c", *(e["path"] for e in OWN)]
    assert paths(rep, rep.follow) == ["lib/fat/in/3.c"]


def test_not_mine_for_a_folder_stays_though_no_file_of_it_is_left(tmp_path):
    a = R.Answers(path=tmp_path / "answers.json", kept=[R.Kept("folder", "lib/fat", NOT_MINE, True, done=True)])
    a.save()
    for _ in range(2):
        rep, _ = job(OWN, tmp_path)
        assert about(tmp_path) == [("lib/fat: what comes there later", NOT_MINE)]
    rep, _ = job([entry("lib/fat/3.c"), *OWN], tmp_path)
    assert claimed(rep) == [e["path"] for e in OWN] and paths(rep, rep.follow) == ["lib/fat/3.c"]


def test_what_is_kept_and_given_up_by_one_reason_says_nothing_of_a_new_file(tmp_path):
    tools = [entry("x/config.guess"), entry("y/config.sub"), entry("z/ltmain.sh")]
    release([tools[0], *OWN], tmp_path, {"the GNU build tools": MINE})
    release([*tools, *OWN], tmp_path, {"the GNU build tools": NOT_MINE})
    rep, _ = job([*tools, entry("w/depcomp"), *OWN], tmp_path)
    assert [paths(rep, x.at) for x in rep.open] == [["w/depcomp"]] and "x/config.guess" in claimed(rep)
    # so too when the one that was kept was away as the others were given up
    (tmp_path / "answers.json").unlink()
    release([tools[0], *OWN], tmp_path, {"the GNU build tools": MINE})
    release([*tools[1:], *OWN], tmp_path, {"the GNU build tools": NOT_MINE})
    rep, _ = job([*tools, entry("w/depcomp"), *OWN], tmp_path)
    assert [paths(rep, x.at) for x in rep.open] == [["w/depcomp"]] and "x/config.guess" in claimed(rep)


def test_what_is_new_goes_with_an_open_question_about_its_folder(tmp_path):
    """"Not mine" for a folder covers what comes there later, so whoever answers has to be told of it."""
    release([*GUI, *OWN], tmp_path)
    more = [entry("gui/new.c"), entry("gui/me.c", "Moon Harbor")]
    a = R.Answers.load(tmp_path / "answers.json")
    a.known = ["Moon Harbor"]
    rep = R.make([*GUI, *more, *OWN], a.ours)
    a.apply(rep)
    assert [(x.what, paths(rep, x.at)) for x in rep.open] == [("gui", [*(e["path"] for e in GUI), "gui/new.c"])]


def test_the_owners_own_file_stays_in_though_what_was_excluded_there_is_not_theirs(tmp_path):
    files = [entry("art/a.png"), entry("art/b.png"), *OWN]

    def then(*more):
        a = R.Answers.load(tmp_path / "answers.json")
        a.known = ["Moon Harbor"]
        rep = R.make([*files, *more], a.ours)
        rep.was_out = {i: "art" for i, e in enumerate(rep.files) if e["path"].startswith("art/")}
        a.apply(rep, unsure=True)
        return rep, a
    rep, a = then()
    assert [(x.kind, x.what) for x in rep.open] == [("excluded", "art")]
    rep.lines[0].answer = NOT_MINE
    a.keep(rep)
    a.save()
    rep, _ = then(entry("art/me.svg", "Moon Harbor"), entry("art/c.png"))
    assert claimed(rep) == [*(e["path"] for e in OWN), "art/me.svg"] and paths(rep, rep.follow) == ["art/c.png"]


def test_the_rest_of_a_library_stays_one_question(tmp_path):
    """It is a question that follows from answers, so what comes there meanwhile is a part of it."""
    lib = [entry("ext/zlib/a.c", "Mark Adler"), entry("ext/zlib/b.c", "Mark Adler"),
           *(entry(f"ext/zlib/{n}.c") for n in "cdefghij")]
    release([*lib, *OWN], tmp_path, {"Mark Adler": NOT_MINE})
    rep, _ = job([*lib, *OWN], tmp_path)
    assert [(x.kind, x.what, len(x.at)) for x in rep.open] == [("folder", "ext/zlib", 8)]
    rep, _ = job([*lib, entry("ext/zlib/new.c", "Jean Gailly"), entry("ext/zlib/more.c"), *OWN], tmp_path)
    assert [(x.kind, x.what, len(x.at)) for x in rep.open] == [("folder", "ext/zlib", 10)]


def test_an_archive_of_small_files_under_a_licence_is_asked_about(tmp_path):
    small = [entry("a.zip", kind="zip"), *(entry(f"a.zip!/{n}.txt", size=60) for n in "12")]
    small = [small[0], *test_report.under("a.zip!", "Bo Chen", files=small[1:])]
    rep, _ = job([*small, *OWN], tmp_path)
    assert [paths(rep, x.at) for x in rep.open] == [["a.zip!/1.txt", "a.zip!/2.txt"]]
    assert claimed(rep) == [e["path"] for e in OWN]


def test_the_last_question_counts_and_takes_out_what_is_in_an_archive():
    files = [entry("art.zip", kind="zip"), entry("art.zip!/a.c", "Moon Harbor"), entry("art.zip!/b.c", "Moon Harbor"),
             entry("own.c")]
    a, rep = R.Answers(known=["Moon Harbor"]), R.make(files, ["Moon Harbor"])
    a.apply(rep)
    assert S.about_to_claim(rep, {0, 1, 2, 3})[0] == (
        "4 files will be registered as yours, with your signature: 3 name you and in 1 no copyright holder was found.")
    S.take_out(rep, a, [0], "art.zip", set())
    assert claimed(rep) == ["own.c"]
    rep = R.make(files[:1] + files[3:] + [entry("art.zip!/a.c"), entry("art.zip!/b.c")])   # nothing there names anybody
    assert "in 4 no copyright" not in S.about_to_claim(rep, {0, 1, 2, 3})[0]


def test_what_was_looked_at_stays_known_while_a_file_beside_it_waits():
    files = [entry("lib/a.c"), entry("lib/b.c"), entry("own.c")]
    a, rep = R.Answers(), R.make(files)
    a.look(rep, range(3))
    rep = R.make([*files, entry("lib/new.c", "Bo Chen")])
    a.apply(rep)
    a.look(rep, R.settled(rep).ours)                      # registered without the one that waits
    rep = R.make(files)
    a.apply(rep)
    assert S.new_files(rep, a, {0, 1, 2}) == []


def test_what_only_waited_for_another_file_is_free_with_it(tmp_path):
    lib = entry("vendor/x.c")
    files = [entry("src/copy.c", sha=lib["sha256"]), lib, *OWN]
    rep, _ = job(files, tmp_path)
    assert claimed(rep) == [e["path"] for e in OWN]
    write(tmp_path, lambda doc: [q.update(answer="mine") for q in doc["questions"] if q["kind"] == "folder"])
    rep, _ = job(files, tmp_path)
    assert len(claimed(rep)) == 5 and not rep.open
    # and when the other is gone, it is asked about by itself
    (tmp_path / "answers.json").unlink()
    job(files, tmp_path)
    rep, _ = job([files[0], *OWN], tmp_path)
    assert [paths(rep, x.at) for x in rep.open] == [["src/copy.c"]]
    # which stays that question, whoever is named in its next version
    rep, _ = job([entry("src/copy.c", "Bo Chen"), entry("src/d.c", "Bo Chen"), *OWN], tmp_path)
    assert sorted((x.kind, paths(rep, x.at)) for x in rep.open) == [("files", ["src/copy.c"]), ("names", ["src/d.c"])]


def test_what_only_waited_goes_with_a_refused_folder_that_it_moves_into(tmp_path):
    lib = entry("vendor/x.c")
    release([*GUI, lib, entry("src/copy.c", sha=lib["sha256"]), *OWN], tmp_path, {"gui": NOT_MINE})
    write(tmp_path, lambda doc: [q.update(answer="mine") for q in doc["questions"] if q["what"] == "vendor"])
    rep, _ = job([*GUI, lib, entry("gui/copy.c", sha=lib["sha256"]), *OWN], tmp_path)
    assert claimed(rep) == [e["path"] for e in OWN] and paths(rep, rep.follow) == ["gui/copy.c"]
    assert [(x.kind, paths(rep, x.at)) for x in rep.open] == [("copy", ["vendor/x.c"])]   # said to be both


def test_an_answer_about_the_same_bytes_ends_an_older_doubt(tmp_path):
    release([entry("a/x.c", "Bo Chen"), *OWN], tmp_path, {"Bo Chen": NOT_SURE})
    moved = entry("b/x.c", "Bo Chen", sha=entry("a/x.c")["sha256"])
    release([moved, *OWN], tmp_path, {"Bo Chen": MINE})
    assert said_of(tmp_path) == {"b/x.c": MINE}
    rep, _ = job([entry("a/x.c", "Bo Chen"), *OWN], tmp_path)
    assert claimed(rep) == ["a/x.c", *(e["path"] for e in OWN)] and not rep.open


def test_the_oldest_answers_about_files_that_are_gone_go_first(tmp_path, monkeypatch):
    monkeypatch.setattr(R, "GONE_KEPT", 2)
    for name in "abc":
        release([entry(f"{name}.c", f"Holder {name.upper()}"), *OWN], tmp_path, {f"Holder {name.upper()}": MINE})
    release(OWN, tmp_path)
    assert said_of(tmp_path) == {"b.c": MINE, "c.c": MINE}


def test_the_rest_of_a_library_leaves_out_what_the_owner_kept_elsewhere(tmp_path):
    lib = [entry("ext/zlib/a.c", "Mark Adler"), entry("ext/zlib/b.c", "Mark Adler"), entry("ext/zlib/c.c"),
           entry("ext/zlib/d.c")]
    mine = entry("src/mine.c", "Bo Chen", sha=lib[2]["sha256"])
    rep, _ = release([*lib, mine, *OWN], tmp_path, {"Mark Adler": NOT_MINE, "Bo Chen": MINE})
    assert [paths(rep, x.at) for x in rep.open] == [["ext/zlib/d.c"]]


def test_what_was_kept_beside_refused_files_is_named_before_each_signature(tmp_path):
    kit = [entry("kit/a.c", "Bo Chen"), entry("kit/b.c")]
    release([*kit, *OWN], tmp_path)
    rep, a, _ = terminal([*kit, *OWN], tmp_path, ["", "y", "n"])
    a.kept.append(R.Kept("files", "kit/b.c", MINE, files={"kit/b.c": (kit[1]["sha256"][:16], frozenset())}, done=True))
    a.save()
    rep, _ = job([*kit, *OWN], tmp_path)
    said = S.about_to_claim(rep, set(R.settled(rep).ours))
    at = said.index("You said that these are yours, though something in them or around them points elsewhere:")
    assert said[at + 1] == "  kit/b.c"
    # and one that names somebody
    release([entry("x.c", "Cy Diaz"), *OWN], tmp_path, {"Cy Diaz": MINE})
    rep, _ = job([entry("x.c", "Cy Diaz"), *OWN], tmp_path)
    assert "  x.c, with the name of Cy Diaz" in S.about_to_claim(rep, set(R.settled(rep).ours))


def test_what_is_taken_back_leaves_no_word_behind(shell, registry):
    game = shell["game"]
    for name in "abcd":
        (game / "ext" / "zlib").mkdir(parents=True, exist_ok=True)
        (game / "ext" / "zlib" / f"{name}.py").write_bytes(code(100 + ord(name)))
    (game / "ext" / "twin.py").write_bytes(code(100 + ord("a")))
    done, out = shell["register"](typed=[*THEIRS, "ext/zlib/a.py", "b", "ext/twin.py, ext/zlib/a.py"])
    assert done == 0 and "Taken back." in out and "ext/zlib/b.py" in listing(shell)
    doc = json.loads(shell["answers"].read_text())
    assert [q["why"] for q in doc["questions"] if "ext/twin.py" in doc["files"][q["id"]]] == [[]]


def test_a_kept_file_does_not_wait_with_its_copy(tmp_path):
    lib = entry("src/a2.c", "Bo Chen")
    files = [lib, entry("vendor/x/a.c", "Bo Chen", sha=lib["sha256"]), entry("vendor/x/b.c", "Bo Chen"), *OWN]
    rep, _ = release(files, tmp_path, {"Bo Chen": MINE})
    assert [x.what for x in rep.open] == ["vendor/x"] and "src/a2.c" in claimed(rep)
    rep, _ = job(files, tmp_path)
    assert "src/a2.c" in claimed(rep) and "vendor/x/a.c" not in claimed(rep)


def test_a_folder_that_is_taken_out_takes_what_waits_in_it():
    lib = entry("vendor/x.c")
    files = [entry("kit/copy.c", sha=lib["sha256"]), entry("kit/own.c"), lib, *OWN]
    rep, a, _ = talk(files, ["u"])
    assert claimed(rep) == ["kit/own.c", *(e["path"] for e in OWN)]
    S.take_out(rep, a, [1], "kit", {"kit"})
    assert {p: x.answer for x in a.kept for p in x.files} == {
        "kit/copy.c": NOT_MINE, "kit/own.c": NOT_MINE, "vendor/x.c": NOT_SURE}


def test_what_is_taken_back_is_written_at_once(shell, registry):
    """Whoever stops after it, or closes the window, has said nothing of the file."""
    done, _ = shell["register"](typed=[*THEIRS, "util.py", "b"], last="q")
    doc = json.loads(shell["answers"].read_text())
    said = {p: q["answer"] for q in doc["questions"] for p in doc["files"][q["id"]]}
    assert done == "nothing was registered" and said["src/util.py"] == said["src/c.py"] == ""


def test_the_answers_of_0_7_9_are_read_and_written_anew(shell, registry):
    """What that release wrote has another format. Which folders somebody looked through is known, and not that this
    was so of the folders above them too."""
    assert shell["register"](typed=[*test_report.THEIRS, "y"])[0] == 0
    doc = json.loads(shell["answers"].read_text())
    assert doc["format"] == "grantstamp.answers/2" and all("*" in v.split() for v in doc["looked_at"].values())
    old = {**doc, "format": "grantstamp.answers/1", "questions": [
        {k: v for k, v in q.items() if k != "done" or v is True} for q in doc["questions"]],
        "looked_at": {d: v.replace("* ", "") for d, v in doc["looked_at"].items()}}
    shell["answers"].write_text(json.dumps(old))
    done, out = shell["register"]("--version", "2")
    assert done == 0 and listing(shell) == ["src/c.py", "src/main.py", "src/util.py"]
    after = json.loads(shell["answers"].read_text())
    assert after["format"] == "grantstamp.answers/2" and {
        p: q["answer"] for q in after["questions"] for p in after["files"][q["id"]] if q["answer"]} == {
        p: q["answer"] for q in doc["questions"] for p in doc["files"][q["id"]]}
    shell["answers"].write_text(json.dumps(old))
    (shell["game"] / "setup.py").write_bytes(test_report.code(80))
    done, out = shell["register"]("--version", "3")
    assert done == 3 and "nobody has looked through these files yet" in out and "\nsetup.py\n" in out
    # one from a later release is not read
    shell["answers"].write_text(json.dumps({**doc, "format": "grantstamp.answers/3"}))
    done, _ = shell["register"]("--version", "4")
    assert "A newer version of grantstamp may have written it" in str(done)
