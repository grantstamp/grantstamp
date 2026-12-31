"""0.7.10: what an owner last said of a file holds until they say something else, as the second independent review of
the answers found it wanting. And where the answers together come to something else, that is a question."""

import io
import json
import random
import zipfile

import pytest

import test_report
from grantstamp import hints
from grantstamp import report as R
from grantstamp import settle as S
from test_answers import GUI, OWN, about, edit, job, listing, said_of, terminal, write
from test_report import MINE, NOT_MINE, NOT_SURE, THEIRS, Killed, claimed, code, entry, last_stamp, paths, release, talk

shell = test_report.shell   # a terminal and a project
OPEN, SRC = R.OPEN_IT, [e["path"] for e in OWN]
BO = "# Copyright (c) 2024 Bo Chen\n"


def put(shell, files):
    for path, data in files.items():
        (shell["game"] / path).parent.mkdir(parents=True, exist_ok=True)
        (shell["game"] / path).write_bytes(data)


def by_file(shell, mine, *more):
    """Build jobs until one registers, and somebody who writes the answers into the file in between: what begins as one
    of ``mine`` is the owner's. Gives the last job's exit code and output, and what each job before it asked about."""
    asked = []
    for _ in range(12):
        done, out = shell["register"](*more)
        if done != 3:
            return done, out, asked

        def fill(doc):
            for q in doc["questions"]:
                if not q["answer"]:
                    asked.append(sorted(doc["files"][q["id"]]))
                    whose = {p.startswith(tuple(mine)) for p in doc["files"][q["id"]]}
                    q["answer"] = OPEN if len(whose) > 1 else MINE if whose.pop() else NOT_MINE
        edit(shell, fill)
    raise AssertionError("it never ends")


def plain(shell):
    """The project without the files of others: three of the owner's."""
    for path in ("src/shade.py", "third_party/zlib.c", "third_party/README.txt", "steam_api64.dll"):
        (shell["game"] / path).unlink()


# ---------------------------------------------------------------- an answer that was lost or turned around
def test_one_run_with_exclude_does_not_turn_a_mine_around(shell, registry):
    """"Mine" for gui/ ended with --exclude. Then "not mine" for other files that name the same person covered it."""
    plain(shell)
    put(shell, {**{f"gui/{n}.py": code(k, BO) for k, n in enumerate("abcde", 20)}, "src/tree.py": code(30, BO),
                "net/list.py": code(31, BO)})
    done, _, asked = by_file(shell, ["gui", "src/main", "src/util", "src/c."])
    assert done == 0 and len(listing(shell)) == 8 and said_of_shell(shell)["gui/a.py"] == MINE
    assert shell["register"]("--version", "2", "--exclude", "gui")[0] == 0 and len(listing(shell)) == 3
    done, out = shell["register"]("--version", "3")
    assert done == 3 and "gui/ (5 files)\n" in out and "They fit --exclude gui, which left files out before." in out
    done, _, asked = by_file(shell, ["gui", "src/main", "src/util", "src/c."], "--version", "3")
    assert done == 0 and len(listing(shell)) == 8 and asked == [[f"gui/{n}.py" for n in "abcde"]]
    # once all that it left out is the owner's, the pattern says no more, also not of what is new there
    assert "excluded" not in json.loads(shell["answers"].read_text())
    put(shell, {"gui/new.py": code(40)})
    done, out = shell["register"]("--version", "4")
    assert done == 3 and "\ngui/new.py\n    No copyright" in out and "fits --exclude" not in out


def said_of_shell(shell):
    doc = json.loads(shell["answers"].read_text())
    return {p: q["answer"] for q in doc["questions"] for p in doc["files"][q["id"]]}


def test_a_pattern_stays_known_while_some_of_what_it_left_out_is_not_the_owners(shell, registry):
    plain(shell)
    put(shell, {"tests/a.py": code(20), "tests/b.py": code(21)})
    assert shell["register"]("--exclude", "tests", typed=["y"])[0] == 0
    first = shell["answers"].read_bytes()
    done, _, asked = by_file(shell, ["src", "tests/a"], "--version", "2")
    assert done == 0 and asked[0] == ["tests/a.py", "tests/b.py"] and "tests/a.py" in listing(shell)
    assert json.loads(shell["answers"].read_text())["excluded"] == ["tests"]
    put(shell, {"tests/c.py": code(22)})
    done, out = shell["register"]("--version", "3")
    assert done == 3 and "\ntests/c.py\n    It fits --exclude tests, which left files out before." in out
    # with a "mine" for both, a new one there is looked at as any other
    (shell["game"] / "tests" / "c.py").unlink()
    shell["answers"].write_bytes(first)
    assert by_file(shell, ["src", "tests"], "--version", "3")[0] == 0
    assert "excluded" not in json.loads(shell["answers"].read_text())
    put(shell, {"tests/c.py": code(22)})
    done, out = shell["register"]("--version", "4", typed=["y"])
    assert done == 0 and "New since you last looked" in out and "tests/c.py" in listing(shell)


def test_a_job_that_stopped_asks_again_until_somebody_answers(shell, registry):
    """A kept folder was renamed and got a new file. The first job asked about it. The second one, with nothing
    answered, took the folder for looked through and signed."""
    plain(shell)
    put(shell, {f"gui/{n}.py": code(k, BO) for k, n in enumerate("abc", 20)})
    assert shell["register"](typed=["", "y", "m", "y"])[0] == 0 and len(listing(shell)) == 6
    (shell["game"] / "gui").rename(shell["game"] / "ui")
    put(shell, {"ui/web.py": code(40)})
    for _ in range(3):
        done, out = shell["register"]("--version", "2")
        assert done == 3 and "\nui/web.py\n" in out and len(shell["last"]) == 1
    # nor when another question comes in between
    put(shell, {"x/y.py": code(41, "# Copyright (c) 2019 Ann Bolt\n")})
    assert shell["register"]("--version", "2")[0] == 3
    assert said_of_shell(shell)["ui/web.py"] == said_of_shell(shell)["x/y.py"] == ""
    edit(shell, lambda doc: [q.update(answer=NOT_MINE) for q in doc["questions"] if "x/y.py" in doc["files"][q["id"]]])
    done, out = shell["register"]("--version", "2")
    assert done == 3 and "\nui/web.py\n" in out and "nobody has said yes to these files yet" in out
    done, _, _ = by_file(shell, ["src", "ui"], "--version", "2")
    assert done == 0 and "ui/web.py" in listing(shell) and "x/y.py" not in listing(shell)


@pytest.mark.parametrize("command", ["report", "register"])
def test_who_does_not_say_yes_is_asked_again(shell, registry, command):
    """The owner was shown a new file at the last question and did not say yes. The next job signed for it."""
    plain(shell)
    assert shell["register"](typed=["y"])[0] == 0

    def no():
        done, out = shell["run"]("report", str(shell["game"]), "--settle", typed=[""]) if command == "report" else \
            shell["register"]("--version", "2", typed=[""])
        assert done == (0 if command == "report" else "nothing was registered")
        return out
    out = no()   # nothing is new, so there is nothing to ask about
    assert "goes on, as all of them were there when you last looked" in out or command == "register"
    assert shell["register"]("--version", "2")[0] == 0
    put(shell, {"src/web.py": code(40)})
    out = no()
    assert "so a registration asks about what is new" in out or command == "register"
    done, out = shell["register"]("--version", "3")
    assert done == 3 and "nobody has said yes to these files yet" in out and "\nsrc/web.py\n" in out
    assert shell["register"]("--version", "3", "--yes")[0] == 0    # which says to ask nothing about them
    assert shell["register"]("--version", "4")[0] == 3
    # a yes ends it, at a terminal or in the file
    assert shell["register"]("--version", "4", typed=["y"])[0] == 0 and shell["register"]("--version", "5")[0] == 0
    assert "src/web.py" in listing(shell)


@pytest.mark.parametrize("command", ["report", "register"])
def test_what_waited_and_is_the_owners_after_the_last_question_is_told_of(shell, registry, command):
    """A copy waited with a file of a folder that the owner was not sure about. They left out that folder at the last
    question, and kept the copy. The page then listed it among what they sign for, and the stamp did not hold it."""
    plain(shell)
    put(shell, {"kit/a/a.py": code(20, "# Copyright (c) 2019 Cy Diaz\n"), "kit/a/b.py": code(21), "kit/c.py": code(22),
                "src/deep/b.py": code(21)})
    typed = ["", "u", "kit", "m"]
    if command == "report":   # which asks no registry, so it counts at once
        done, out = shell["run"]("report", str(shell["game"]), "--settle", typed=[*typed, "y"])
        assert done == 0 and "waited with others" not in out
        assert "\n4 files would be registered as yours: 1 names you, 1 is yours as you said and in 2 no" in out
        assert "points elsewhere:\n  src/deep/b.py\n" in out
        done, out = shell["register"]()
        assert done == 0 and "src/deep/b.py" in listing(shell) and len(listing(shell)) == 4
        return
    done, out = shell["register"](typed=typed)
    page = out[out.rindex("\n3 files will be registered"):]
    assert done == 0 and "You said that these are yours" not in page and "src/deep/b.py" not in listing(shell)
    assert "\n1 file that waited with others is yours now, and not in this registration: src/deep/b.py. To register " \
           "it too, press Enter here and run the same command again.\n" in page
    done, out = shell["register"]("--version", "2")
    assert done == 0 and "src/deep/b.py" in listing(shell) and len(listing(shell)) == 4
    assert "points elsewhere:\n  src/deep/b.py\n" in out and "waited with others" not in out


def test_a_part_that_was_left_out_after_all_stays_out(shell, registry):
    """The owner took a well-known part back by a slip, and left it out at the last question. The next job took it."""
    part = "steam_api64.dll"
    for path in ("src/shade.py", "third_party/zlib.c", "third_party/README.txt"):
        (shell["game"] / path).unlink()
    assert shell["register"](typed=["1", part, "y"])[0] == 0 and part not in listing(shell)
    doc = json.loads(shell["answers"].read_text())
    assert doc["parts"] == {part: NOT_MINE} and said_of_shell(shell)[part] == NOT_MINE
    report = json.loads((shell["home"] / "reports" / f"{shell['last'][-1]}.json").read_text())
    assert report["well_known_parts"] == {part: NOT_MINE}
    done, out = shell["register"]("--version", "2", "--no-shipped-list")
    assert done == 0 and part not in listing(shell) and "1 file with the name of a well-known part" in out


def test_a_part_that_was_left_out_and_taken_back_is_as_it_was(shell, registry):
    part = "steam_api64.dll"
    for path in ("src/shade.py", "third_party/zlib.c", "third_party/README.txt"):
        (shell["game"] / path).unlink()
    assert shell["register"](typed=["1", part, "b", "y"])[0] == 0 and part in listing(shell)
    assert json.loads(shell["answers"].read_text())["parts"] == {part: MINE}
    assert shell["register"]("--version", "2")[0] == 0 and part in listing(shell)


def test_a_part_that_was_refused_as_any_other_file_can_be_taken_back(shell, registry):
    plain(shell)
    put(shell, {"steam_api64.dll": code(20)})
    done, out = shell["register"]("--no-default-excludes", typed=["n", "y"])
    assert done == 0 and "steam_api64.dll" not in listing(shell)
    # its name leaves it out from now on, and nobody asks whether they made it, as they have said so
    done, out = shell["register"]("--version", "2", typed=["y"])
    assert done == 0 and "steam_api64.dll" not in listing(shell) and "Did you make any" not in out
    edit(shell, lambda doc: doc["parts"].update({"steam_api64.dll": MINE}))
    for v in "34":
        done, out = shell["register"]("--version", v)
        assert done == 0 and "steam_api64.dll" in listing(shell) and "you said is not yours" not in out
    assert "steam_api64.dll" not in said_of_shell(shell)   # the other answer is gone


def test_an_own_part_that_is_another_file_now_is_asked_about(shell, registry):
    """The owner builds a file that is called as a well-known part is. Its next build has other bytes, and a build job
    left it out with the parts of others. At a terminal they were asked, and a job said nothing of its own about it."""
    part = "steam_api64.dll"
    plain(shell)
    put(shell, {part: code(7)})
    assert shell["register"](typed=["1", "y"])[0] == 0 and part in listing(shell)
    assert shell["register"]("--version", "2")[0] == 0 and part in listing(shell)
    put(shell, {part: code(70)})
    asks = f"\n{part}\n    It has the name of a well-known part that many programs ship.\n    You said that you made " \
           "the file of this name, and it is another file now.\n    Its answer goes under \"parts\" in the answers " \
           "file: \"mine\" or \"not mine\".\n"
    for _ in range(2):   # until somebody answers
        done, out = shell["register"]("--version", "3")
        assert done == 3 and "1 question about files that may not be" in out and asks in out
    done, out = shell["register"]("--version", "3", "--leave-out-open")
    assert done == 0 and asks in out and "left out, since nobody has answered for it yet: 1 file\n" in out
    assert part not in listing(shell)
    kept = shell["answers"].read_bytes()
    edit(shell, lambda doc: doc["parts"].update({part: MINE}))
    for v in "45":
        assert shell["register"]("--version", v)[0] == 0 and part in listing(shell)
    shell["answers"].write_bytes(kept)
    edit(shell, lambda doc: doc["parts"].update({part: NOT_MINE}))
    for n in (70, 71):   # which holds for whatever lies there later
        put(shell, {part: code(n)})
        assert shell["register"]("--version", str(n))[0] == 0 and part not in listing(shell)
    # at a terminal it stands in the list, with the reason
    shell["answers"].write_bytes(kept)
    done, out = shell["register"]("--version", "8", typed=["1", "y"])
    assert done == 0 and f"     1  {part}   you made another file of this name\n" in out and part in listing(shell)
    # its old version can lie beside it under another name, and stays theirs
    put(shell, {part: code(73), "steam_old.dll": code(71)})
    for said in (MINE, NOT_MINE):
        done, out = shell["register"]("--version", "9")
        assert done == 3 and "1 question about files that may not be" in out and asks in out
        kept = shell["answers"].read_bytes()
        edit(shell, lambda doc: doc["parts"].update({part: said}))
        for _ in range(2):
            done, out = shell["register"]("--version", "9")
            assert done == 0 and "steam_old.dll" in listing(shell) and (part in listing(shell)) == (said == MINE)
        shell["answers"].write_bytes(kept)
    (shell["game"] / "steam_old.dll").unlink()
    # another question can be open beside it
    put(shell, {part: code(72), "x/y.py": code(41, "# Copyright (c) 2019 Ann Bolt\n")})
    done, out = shell["register"]("--version", "9")
    assert done == 3 and "2 questions about files that may not be" in out and asks in out and "\nx/y.py\n" in out


def test_an_answer_about_a_part_is_kept_when_the_window_is_closed_at_the_next_question(shell, registry):
    """The owner said once more that they made it, and closed the window. The next build job asked about it again."""
    part = "steam_api64.dll"
    plain(shell)
    put(shell, {part: code(7)})
    assert shell["register"](typed=["1", "y"])[0] == 0 and part in listing(shell)
    put(shell, {part: code(70), "x/y.py": code(41, BO)})
    with pytest.raises(Killed):
        shell["register"]("--version", "2", typed=["1", "", "y", "^K"])
    done, out = shell["register"]("--version", "2")
    assert done == 3 and "1 question about files that may not be the" in out and "\nx/y.py\n" in out
    assert "it is another file now" not in out


@pytest.mark.parametrize("names", ["# Copyright (c) 2026 Moon Harbor Games\n", ""])
def test_an_own_part_with_the_bytes_of_a_file_that_waits_is_asked_about_once(shell, registry, names):
    """The owner's own part lies in a folder for others' code too, of which they were not sure. So it was left out with
    that file, and each build job asked about it. The answer in the file was never read, as nobody had thought of a
    question about such a part."""
    part = "steam_api64.dll"
    plain(shell)
    put(shell, {part: code(7, names)})
    assert shell["register"](typed=["1"] * (not names) + ["y"])[0] == 0 and part in listing(shell)
    put(shell, {"third_party/box/a.bin": code(7, names), "third_party/box/b.py": code(8, BO)})
    for said, holds in ((MINE, True), (NOT_SURE, False), (NOT_MINE, False)):
        asked = 0
        while (got := shell["register"]("--version", "2"))[0] == 3 and asked < 3:
            asked += part in got[1]
            edit(shell, lambda doc: [q.update(answer=said if part in doc["files"][q["id"]] else NOT_SURE)
                                     for q in doc["questions"] if not q["answer"]])
        assert got[0] == 0 and asked <= bool(names) and (part in listing(shell)) == (holds or not names), got[1]
        assert "third_party/box/a.bin" not in listing(shell)
        for v in "34":   # and it stays so
            assert shell["register"]("--version", v)[0] == 0 and (part in listing(shell)) == (holds or not names)
        if names:   # the owner thinks again, and writes it at the same question
            kept = json.loads(shell["answers"].read_text())["parts"]
            assert kept[part] == (NOT_MINE if said == NOT_MINE else MINE)
            edit(shell, lambda doc: [q.update(answer="") for q in doc["questions"] if part in doc["files"][q["id"]]])


def test_an_old_version_of_a_refused_part_stays_out_under_another_name(tmp_path):
    """A part of somebody else's was updated, and the old file stayed beside it as a spare."""
    old, new = entry("bin/SDL2_old.dll"), entry("bin/SDL2.dll")

    def look(*files):
        a = R.Answers.load(tmp_path / "answers.json")
        rep = R.make([*files, *OWN], a.ours, parts=["bin/SDL2.dll"])
        S.part_names(rep, a, lambda p: {"sha256": (new if files else old)["sha256"]})
        a.parts.setdefault("bin/SDL2.dll", NOT_MINE)
        a.apply(rep)
        while more := a.more(rep):
            rep.lines = [*more, *rep.lines]
        a.keep(rep)
        a.save()
        return rep
    R.Answers(path=tmp_path / "answers.json").save()
    look()
    for _ in range(3):   # also once the answers know the new one alone
        rep = look(old)
        assert claimed(rep) == SRC and not rep.open
        assert [(x.kind, x.what, x.answer, x.implied) for x in rep.lines] == [
            ("copy", "bin/SDL2.dll", NOT_MINE, True)]
    # where the old one was the owner's, it still is
    a = R.Answers(path=tmp_path / "b.json", parts={"bin/SDL2.dll": MINE}, part_files={
        "bin/SDL2.dll": old["sha256"][:R.SHORT]})
    a.save()
    a = R.Answers.load(tmp_path / "b.json")
    rep = R.make([old, *OWN], a.ours, parts=["bin/SDL2.dll"])
    S.part_names(rep, a, lambda p: {"sha256": new["sha256"]})
    a.apply(rep)
    assert a.again == {"bin/SDL2.dll"} and not a.more(rep) and claimed(rep) == ["bin/SDL2_old.dll", *SRC]


@pytest.mark.parametrize("said", [MINE, "", NOT_MINE])
def test_only_the_old_bytes_of_a_refused_part_are_refused(tmp_path, said):
    """A part goes on under another name, and somebody else's lies at its place. ``said``: what the owner said of the
    first one, where "" is nothing, as it names them alone. What they say of the second one is not about the first."""
    old, new = entry("bin/tbb_old.dll", *["Moon Harbor Games"] * (not said)), entry("bin/tbb12.dll")
    R.Answers(path=tmp_path / "answers.json", parts={"bin/tbb12.dll": said} if said else {}, part_files={
        "bin/tbb12.dll": old["sha256"][:R.SHORT]}).save()
    for v in range(3):
        a = R.Answers.load(tmp_path / "answers.json")
        a.known = ["Moon Harbor Games"]
        rep = R.make([old, *OWN], a.ours, parts=["bin/tbb12.dll"])
        S.part_names(rep, a, lambda p: {"sha256": new["sha256"]})
        a.parts["bin/tbb12.dll"] = NOT_MINE
        a.apply(rep)
        while more := a.more(rep):
            rep.lines = [*more, *rep.lines]
        a.keep(rep)
        a.save()
        assert not rep.open and claimed(rep) == ["bin/tbb_old.dll"] * (said != NOT_MINE) + SRC, v
        # with the one that they spoke of, where that is another one
        assert R.last_and_said(a.part_files["bin/tbb12.dll"]) == tuple(
            e["sha256"][:R.SHORT] for e in (new, old if said == NOT_MINE else new))


def test_a_file_of_the_owners_at_the_place_of_a_refused_part_says_nothing_of_it(shell, registry):
    """steam_api64.dll was refused, and src/api.py is the owner's. Then a copy of that one lay at the other's place. Its
    name leaves out what lies there, whatever it is. But the file kept the new bytes as if they had refused those. So
    the second build job after that stopped: "the same as steam_api64.dll, which is not yours"."""
    plain(shell)
    put(shell, {"steam_api64.dll": code(7), "src/api.py": code(70, BO)})
    assert shell["register"](typed=["", "", "y", "m"])[0] == 0 and "src/api.py" in listing(shell)
    put(shell, {"steam_api64.dll": code(70, BO)})
    for v in "2345":
        done, out = shell["register"]("--version", v)
        assert done == 0 and "src/api.py" in listing(shell) and "steam_api64.dll" not in listing(shell), out
    # the first one is refused wherever it lies
    put(shell, {"src/old.py": code(7)})
    done, out = shell["register"]("--version", "6")
    assert done == 0 and "src/old.py" not in listing(shell) and "covers it: src/old.py" in out


def test_the_bytes_of_a_refused_part_are_refused_at_the_place_of_a_kept_copy_too(shell, registry):
    """The owner kept steam_api64.dll and its copy src/api.py. Then another file lay at the part's place, and they said
    that they had not made it. When that one took the place of the copy, a build job signed for it: the copy had been
    kept beside the part, so it was taken for the next version of both."""
    part = "steam_api64.dll"
    plain(shell)
    assert shell["register"](typed=["y"])[0] == 0
    put(shell, {part: code(7), "src/api.py": code(7)})
    done, out = shell["register"]("--version", "2")   # nobody has said anything of the part yet
    assert done == 0 and "src/api.py" not in listing(shell) and "1 file that you were not asked about, as it holds " \
        "the same bytes as a file with the name of a well-known part: src/api.py" in " ".join(out.split())
    edit(shell, lambda doc: doc["parts"].update({part: MINE}))
    assert shell["register"]("--version", "3")[0] == 3
    edit(shell, lambda doc: [q.update(answer=MINE) for q in doc["questions"] if "src/api.py" in doc["files"][q["id"]]])
    assert shell["register"]("--version", "3")[0] == 0 and {part, "src/api.py"} <= set(listing(shell))
    put(shell, {part: code(70)})
    assert shell["register"]("--version", "4", typed=["", "y"])[0] == 0 and part not in listing(shell)
    assert "src/api.py" in listing(shell)
    put(shell, {part: code(71), "src/api.py": code(70)})
    done, out = shell["register"]("--version", "5")
    assert done == 0 and "src/api.py" not in listing(shell) and "covers it: src/api.py" in out


def test_an_old_version_of_a_refused_part_stays_out_after_a_stop(shell, registry):
    """The owner stopped at the first question, before the old file under its new name was left out. By then the answers
    knew the part's new version alone."""
    plain(shell)
    put(shell, {"steam_api64.dll": code(7)})
    assert shell["register"](typed=["", "y"])[0] == 0
    put(shell, {"steam_api64.dll": code(70), "steam_old.dll": code(7), "x/y.py": code(41, "# Copyright (c) 2019 Ann "
                                                                                      "Bolt\n")})
    for _ in range(2):
        assert "Stopped. Nothing was registered" in str(shell["register"]("--version", "2", typed=["", "q"])[0])
    for v in "23":
        done, out = shell["register"]("--version", v, "--leave-out-open", "--yes")
        assert done == 0 and "steam_old.dll" not in listing(shell) and (v == "3" or "not yours covers it" in out)
    kept = json.loads(shell["answers"].read_text())["part_files"]["steam_api64.dll"]
    assert kept == "~".join(R.sha256_hex(code(k))[:R.SHORT] for k in (70, 7))   # what lies there, and what they refused


def test_the_names_that_were_chosen_are_kept_when_the_first_question_is_the_last(shell, registry):
    plain(shell)
    put(shell, {"src/bo.py": code(20, BO), "vendor/ann.py": code(21, ANN)})
    with pytest.raises(Killed):
        shell["register"](typed=["Bo Chen", "y", "^K"])
    names = json.loads(shell["answers"].read_text())["names"]
    assert names["Bo Chen"] == MINE and set(names) <= {"Bo Chen", "Ann Bolt"}


def test_a_kept_file_that_lies_at_two_places_is_asked_about_when_one_is_taken_out(shell, registry):
    """The owner had kept kit/x.py, which lay under a licence of others. Later it lay in src/ and in src/deep/, and they
    took out src/deep. The other one went too, "as it holds the same bytes", as if that "mine" had been for a folder.
    The next build job counted it as said of the file itself, so it stopped and asked."""
    plain(shell)
    mit = b"MIT License\n\nCopyright (c) 2020 Bo Chen\n\nPermission is hereby granted, free of charge, to any person " \
          b"obtaining a copy\n"
    put(shell, {"kit/x.py": code(50), "kit/LICENSE": mit})
    assert shell["register"](typed=["", "y", "m"])[0] == 0 and "kit/x.py" in listing(shell)
    (shell["game"] / "kit" / "x.py").unlink()
    put(shell, {"src/x.py": code(50), "src/deep/y.py": code(50)})
    for said in ("m", "n"):
        first = shell["answers"].read_bytes()
        done, out = shell["register"]("--version", "3", typed=["src/deep", said])
        assert done == 0 and "\nsrc/x.py\n    It is the same, byte for byte, as src/deep/y.py, which is not yours.\n" \
            "    But you said that it is yours.\n" in out and ("src/x.py" in listing(shell)) == (said == "m")
        for v in "45":
            assert shell["register"]("--version", v)[0] == 0 and ("src/x.py" in listing(shell)) == (said == "m")
        shell["answers"].write_bytes(first)


def test_a_small_file_waits_for_an_answer_that_the_owner_opened(shell, registry):
    """A refused file has a new version, of 60 bytes, which names nobody. The owner wrote "open" at its answer, and
    closed the window when they were asked. The next build job signed for it, as nobody asks about so small a file."""
    plain(shell)
    put(shell, {"x/y.py": code(41, BO)})
    assert by_file(shell, ["src"])[0] == 0
    put(shell, {"x/y.py": b"x = 1\n" * 10})
    edit(shell, lambda doc: [q.update(answer=OPEN) for q in doc["questions"] if q["answer"] == NOT_MINE])
    with pytest.raises(Killed):
        shell["register"]("--version", "2", typed=["^K"])
    for _ in range(2):
        done, out = shell["register"]("--version", "2")
        assert done == 3 and "\nx/y.py\n    It was asked about before, and has no answer yet.\n" in out
    for said in (NOT_MINE, MINE):
        edit(shell, lambda doc: [q.update(answer=said) for q in doc["questions"] if "x/y.py" in doc["files"][q["id"]]
                                 and not doc["files"][q["id"]]["x/y.py"].startswith("-")])
        assert shell["register"]("--version", "2")[0] == 0 and ("x/y.py" in listing(shell)) == (said == MINE)


def test_a_small_file_that_was_signed_stays_beside_refused_ones(shell, registry):
    """A small file goes along with the others of its folder, where most of those are left out. At the last question the
    owner took out two files there, and signed for the rest. In the next version the two are left with the small one,
    and a build job left that out too, though nothing had changed in it."""
    plain(shell)
    own = {f"kit/{n}.py": code(k) for k, n in enumerate("cdefghijklm", 60)}
    put(shell, {"kit/a.py": code(50, BO), "kit/b.py": code(51, BO.replace("Bo Chen", "Ann Bolt")),
                "kit/size.txt": b"16\n", **own})
    done, out = shell["register"](typed=["", "y", "m", "m", "kit/a.py, kit/b.py"])
    assert done == 0 and "kit/size.txt" in listing(shell) and "kit/a.py" not in listing(shell), out
    for path in own:
        (shell["game"] / path).unlink()
    for v in "23":
        done, out = shell["register"]("--version", v)
        assert done == 0 and "kit/size.txt" in listing(shell) and "kit/a.py" not in listing(shell), out


def test_a_part_that_is_taken_out_no_longer_speaks_for_its_folder(shell, registry):
    """lib/ holds two libraries of others, and zlib1.dll, which names the owner. So nothing else there was asked about.
    At the last question they took out zlib1.dll. The next build job did not look at it, and stopped to ask about the
    rest of lib/, though the release before had been signed with it."""
    plain(shell)
    put(shell, {"lib/a/x.py": code(50, BO), "lib/b/y.py": code(51, BO.replace("Bo Chen", "Ann Bolt")),
                "lib/c.py": code(52), "lib/zlib1.dll": code(53, "# Copyright (c) 2026 Moon Harbor Games\n")})
    done, out = shell["register"](typed=["", "y", "n", "n", "lib/zlib1.dll", "m"])
    assert done == 0 and "Of the files that are left, 1 file lies beside what you said is not yours." in out
    assert "lib/c.py" in listing(shell) and "lib/zlib1.dll" not in listing(shell)
    for v in "23":
        assert shell["register"]("--version", v)[0] == 0 and "lib/c.py" in listing(shell)


def test_a_stop_forgets_no_copy_of_a_file_that_is_asked_about_again(tmp_path):
    """A copy was left out with a refused file, and stayed out when it changed. The owner opened the answer about the
    other file, and stopped at that question. The copy had no entry any more then, so the next build registered it."""
    bo, copy = entry("x/one.c", "Bo Chen", sha="7a" * 32), entry("src/two.c", sha="7a" * 32)
    release([bo, copy, *OWN], tmp_path, {"Bo Chen": NOT_MINE})
    copy = entry("src/two.c")
    rep, _ = job([bo, copy, *OWN], tmp_path)
    assert claimed(rep) == SRC and said_of(tmp_path) == {"x/one.c": NOT_MINE, "src/two.c": NOT_MINE}
    write(tmp_path, lambda doc: doc["names"].update({"Bo Chen": NOT_MINE}))
    write(tmp_path, lambda doc: [q.update(answer=OPEN) for q in doc["questions"] if q["kind"] == "names"])
    opened = (tmp_path / "answers.json").read_bytes()
    for _ in range(2):
        with pytest.raises(S.Stopped):
            terminal([bo, copy, *OWN], tmp_path, ["q"])
        assert said_of(tmp_path) == {"x/one.c": "", "src/two.c": NOT_MINE}
    # nor when the one about the copy itself is not answered, which comes once the file is the owner's
    with pytest.raises(S.Stopped):
        terminal([bo, copy, *OWN], tmp_path, ["m", "q"])
    rep, _ = job([bo, copy, *OWN], tmp_path)
    assert claimed(rep) == ["x/one.c", *SRC] and [paths(rep, x.at) for x in rep.open] == [["src/two.c"]]
    # at a terminal and in a job the answers come to the same
    for said in (MINE, NOT_MINE):
        (tmp_path / "answers.json").write_bytes(opened)
        rep, _, _ = terminal([bo, copy, *OWN], tmp_path, [said[0]] * 2)
        assert set(claimed(rep)) == {*SRC, *["x/one.c", "src/two.c"] * (said == MINE)}
        rep, _ = job([bo, copy, *OWN], tmp_path)
        assert set(claimed(rep)) == {*SRC, *["x/one.c", "src/two.c"] * (said == MINE)} and not rep.open


def test_the_answers_file_says_that_a_name_settled_a_very_small_file(tmp_path):
    small = {**entry("src/a.txt", "Bo Chen"), "size": 60}
    release([small, *OWN], tmp_path, {"Bo Chen": NOT_MINE})
    write(tmp_path, lambda doc: doc["names"].update({"Bo Chen": MINE}))
    rep, _ = job([small, *OWN], tmp_path)
    assert claimed(rep) == ["src/a.txt", *SRC] and said_of(tmp_path) == {"src/a.txt": ""}
    # also where its next version names nobody, and is no question by itself any more
    (tmp_path / "answers.json").unlink()
    release([small, *OWN], tmp_path, {"Bo Chen": NOT_MINE})
    write(tmp_path, lambda doc: doc["names"].update({"Bo Chen": MINE}))
    rep, _ = job([{**entry("src/a.txt"), "size": 60}, *OWN], tmp_path)
    assert claimed(rep) == ["src/a.txt", *SRC] and said_of(tmp_path) == {"src/a.txt": ""}


def test_not_mine_for_a_part_counts_over_a_name_in_it():
    a = R.Answers(known=["Moon Harbor"], parts={"x/SDL2.dll": NOT_MINE, "y/ogg.dll": ""})
    rep = R.make([*OWN], a.ours, parts=["x/SDL2.dll", "y/ogg.dll", "z/zlib1.dll"])
    named = {"x/SDL2.dll": ["Moon Harbor"], "y/ogg.dll": ["Moon Harbor"], "z/zlib1.dll": ["Moon Harbor", "Bo Chen"]}
    S.part_names(rep, a, lambda p: {"names": named[p], "sha256": R.sha256_hex(p.encode())})
    assert a.own_parts == {"y/ogg.dll"}    # and one that names somebody else too is asked about


def test_a_folder_that_was_given_up_covers_what_comes_later(tmp_path):
    """One file of a folder that the owner had kept whole was gone. Its old "mine" ended the "not mine" for the folder
    around it, and a new file there was registered."""
    art = [entry("art/logo.c"), *(entry(f"art/music/{k}.c", "Bo Chen") for k in range(3))]
    release([*art, *OWN], tmp_path, {"art/music": MINE})
    for left in (art, art[:-1]):
        a = R.Answers.load(tmp_path / "answers.json")
        rep, a, _ = talk([*left, *OWN], [], a)
        said = S.take_out(rep, a, list(range(len(left))), "art", {"art"})
        assert said == ("4 files, in art/" if len(left) == 4 else "3 files, in art/, and 1 that is not in this version")
        assert claimed(rep) == SRC
        a.look(rep, R.settled(rep).ours)
        a.path, a.text = tmp_path / str(len(left)) / "answers.json", b""
        a.path.parent.mkdir()
        a.save()
        # with what is away, whatever was said of that before
        more = [*art, entry("art/music/web.c"), entry("art/new.c")]
        rep, _ = job([*more, *OWN], a.path.parent, looks=True)
        assert claimed(rep) == SRC and not rep.open and set(paths(rep, rep.follow)) >= {"art/music/web.c", "art/new.c"}


def test_a_kept_folder_ends_a_not_mine_only_while_something_of_it_is_there(tmp_path):
    """art/music/ was the owner's, and a later version does not hold it. All of art/ is refused then, by a question that
    was not about art/music/. What comes to art/music/ after that did not come with what the owner had kept there."""
    music = [entry(f"art/music/{k}.c", "Bo Chen") for k in range(3)]
    art = [entry(f"art/{k}.c", "Ann Bolt") for k in "abc"]
    release([*music, *OWN], tmp_path, {"art/music": MINE})
    release([*art, *OWN], tmp_path, {"art": NOT_MINE})
    rep, _ = job([*art, entry("art/music/web.c"), *OWN], tmp_path)
    assert claimed(rep) == SRC and paths(rep, rep.follow) == ["art/music/web.c"] and not rep.open
    # what they had kept is theirs when it comes back, and what else lies there is looked at again then
    rep, _ = job([*art, *music, entry("art/music/new.c"), *OWN], tmp_path, looks=True)
    assert set(claimed(rep)) >= {e["path"] for e in music} and "art/music/new.c" in {
        p for x in rep.open for p in paths(rep, x.at)}


def test_a_refused_file_that_is_away_stays_known_when_its_folder_is_given_up(shell, registry):
    plain(shell)
    put(shell, {"kit/one.py": code(20)})
    assert shell["register"](typed=["kit/one.py", "y"])[0] == 0 and "kit/one.py" not in listing(shell)
    (shell["game"] / "kit" / "one.py").unlink()
    put(shell, {"kit/two.py": code(21)})
    assert shell["register"]("--version", "2", typed=["kit", "y"])[0] == 0 and "kit/two.py" not in listing(shell)
    put(shell, {"src/three.py": code(20)})   # it is back, elsewhere and with another name
    done, out = shell["register"]("--version", "3")
    assert done == 0 and "src/three.py" not in listing(shell) and "covers it: src/three.py" in out


def test_not_mine_for_some_files_of_a_folder_says_nothing_of_one_that_is_away(tmp_path):
    """The owner had kept lib/own.c, and a build did not hold it. A "not mine" for others in lib/ took it along."""
    own, some = entry("lib/own.c", "Bo Chen"), [entry(f"lib/{k}.c", "Ann Bolt") for k in range(5)]
    release([own, *OWN], tmp_path, {"Bo Chen": MINE})
    rep, _ = release([*some, *OWN], tmp_path, {"lib": NOT_MINE})
    assert [(x.kind, x.what, x.wide) for x in rep.lines] == [("folder", "lib", True)]
    rep, _ = job([own, *some, entry("lib/new.c"), *OWN], tmp_path)
    assert claimed(rep) == ["lib/own.c", *SRC] and not rep.open and paths(rep, rep.follow) == ["lib/new.c"]


def test_files_that_are_away_take_no_answer_that_claims_more(tmp_path):
    """Two files of a refused folder were not in a build. The owner changed the answer to "mine" for the three that the
    file named, and the next build with all five claimed the two."""
    gui = [entry(f"gui/{n}.c", "Bo Chen") for n in ("a", "b", "c", "debug1", "debug2")]
    release([*gui, *OWN], tmp_path, {"gui": NOT_MINE})
    job([*gui[:3], *OWN], tmp_path)
    assert about(tmp_path) == [("gui/ (3 files), and 2 that are not in this version", NOT_MINE)]
    less = (tmp_path / "answers.json").read_bytes()

    def changed(answer, files):
        (tmp_path / "answers.json").write_bytes(less)
        write(tmp_path, lambda doc: doc["questions"][0].update(answer=answer))
        rep, _ = job(files, tmp_path)
        return claimed(rep)[:-3], [paths(rep, x.at) for x in rep.open]
    # the two come back at once, or later
    assert changed(MINE, [*gui, *OWN]) == (["gui/a.c", "gui/b.c", "gui/c.c"], [])
    assert changed(MINE, [*gui[:3], *OWN]) == (["gui/a.c", "gui/b.c", "gui/c.c"], [])
    assert about(tmp_path) == [("gui/ (3 files)", MINE),
                               ("not in this version: gui: debug1.c, debug2.c", NOT_MINE)]
    rep, _ = job([*gui, *OWN], tmp_path)
    assert claimed(rep)[:-3] == ["gui/a.c", "gui/b.c", "gui/c.c"] and not rep.open
    # an answer about them alone is about them
    job([*gui[:3], *OWN], tmp_path)
    assert about(tmp_path)[1] == ("not in this version: gui: debug1.c, debug2.c", NOT_MINE)
    write(tmp_path, lambda doc: doc["questions"][1].update(answer=MINE))
    assert claimed(job([*gui, *OWN], tmp_path)[0])[:-3] == [e["path"] for e in gui]
    # and one that claims less holds for those that are away too
    (tmp_path / "answers.json").unlink()
    release([*gui, *OWN], tmp_path, {"gui": MINE})
    job([*gui[:3], *OWN], tmp_path)
    assert about(tmp_path) == [("gui/ (3 files), and 2 that are not in this version", MINE)]
    write(tmp_path, lambda doc: doc["questions"][0].update(answer=NOT_MINE))
    assert claimed(job([*gui, *OWN], tmp_path)[0]) == SRC
    # what nobody had answered for stays open
    (tmp_path / "answers.json").unlink()
    job([*gui, *OWN], tmp_path)
    job([*gui[:3], *OWN], tmp_path)
    write(tmp_path, lambda doc: [q.update(answer=MINE) for q in doc["questions"] if q["about"] == "gui/ (3 files)"])
    rep, _ = job([*gui, *OWN], tmp_path)
    assert [paths(rep, x.at) for x in rep.open] == [["gui/debug1.c", "gui/debug2.c"]]


def test_a_kept_copy_that_holds_another_refused_file_is_asked_about(tmp_path):
    """themes/ was not the owner's, but for the copy of one theme that a build makes, as they said. Then the build
    copied another one of them."""
    themes = [entry(f"themes/{n}.css", "Bo Chen") for n in ("dark", "light", "sea", "sun")]
    moon = entry("themes/moon.css")
    active = entry("app/theme.css", sha=moon["sha256"])
    rep, a, _ = talk([*themes, moon, active, *OWN], ["", "y", "n", "m"])
    assert claimed(rep) == ["app/theme.css", *SRC]
    a.path = tmp_path / "answers.json"
    a.look(rep, R.settled(rep).ours)
    a.save()
    rep, _ = job([*themes, moon, active, *OWN], tmp_path, looks=True)
    assert claimed(rep) == ["app/theme.css", *SRC] and not rep.open
    rep, _ = job([*themes, moon, entry("app/theme.css", sha=themes[0]["sha256"]), *OWN], tmp_path)
    assert claimed(rep) == SRC and [paths(rep, x.at) for x in rep.open] == [["app/theme.css"]]
    assert R.describe(rep, rep.open[0])[1] == ["It is the same, byte for byte, as themes/dark.css, which is not yours.",
                                               "But you said that it is yours."]


def test_a_refused_source_map_stays_out_beside_its_bundle(tmp_path):
    """It lay alone and was refused. A release later its bundle lay beside it, and both were registered."""
    m = entry("dist/vendor.js.map", "Meta Platforms, Inc.")
    for said in (NOT_MINE, NOT_SURE):
        release([m, *OWN], tmp_path, {"Meta Platforms, Inc.": said})
        rep, _ = job([m, entry("dist/vendor.js"), *OWN], tmp_path)
        assert claimed(rep) == ["dist/vendor.js", *SRC] and said_of(tmp_path)["dist/vendor.js.map"] == said
        (tmp_path / "answers.json").unlink()
    # one that nobody answered for is asked about
    release([m, *OWN], tmp_path)
    rep, _ = job([m, entry("dist/vendor.js"), *OWN], tmp_path)
    assert [paths(rep, x.at) for x in rep.open] == [["dist/vendor.js.map"]]
    write(tmp_path, lambda doc: doc["questions"][0].update(answer=MINE))
    rep, _ = job([m, entry("dist/vendor.js"), *OWN], tmp_path)
    assert claimed(rep) == ["dist/vendor.js.map", "dist/vendor.js", *SRC] and not rep.open


def test_what_the_owner_said_of_a_source_map_itself_counts(tmp_path):
    """They were asked about it alone, as they had not been sure of it, and said "mine". Its bundle was refused at the
    same time. A release later it went out with the bundle, and no word was said."""
    def files(k):
        return [entry("dist/app.js.map", "Ann Bolt", sha=f"{k}" * 64), entry("dist/app.js", "Bo Chen"), *OWN]
    release([files(1)[0], *OWN], tmp_path, {"Ann Bolt": NOT_SURE})
    rep, _ = release(files(1), tmp_path, {"Ann Bolt": MINE, "Bo Chen": NOT_MINE})
    for k in (1, 1, 2, 3):   # and so do its next versions, as of any other file
        assert claimed(rep) == ["dist/app.js.map", *SRC] and not rep.open
        rep, _ = job(files(k), tmp_path)


def test_the_same_files_and_answers_come_to_the_same_at_a_second_look(tmp_path):
    """At a terminal the questions are made anew once the owner has chosen names. What the answers had changed in the
    first report stayed changed, so files were grouped in another way."""
    m = entry("dist/vendor.js.map", "Meta Platforms, Inc.")
    release([m, *OWN], tmp_path, {"Meta Platforms, Inc.": NOT_MINE})
    a = R.Answers.load(tmp_path / "answers.json")
    first = R.make([m, entry("dist/vendor.js"), *OWN], a.ours)
    assert first.tied == {0: "dist/vendor.js"}
    a.apply(first)
    assert not first.tied and claimed(first) == ["dist/vendor.js", *SRC]
    second = R.make(first.files, a.ours, like=first)
    assert second.tied == {0: "dist/vendor.js"} and not second.same and not second.sure
    a.apply(second)
    assert not second.tied and claimed(second) == claimed(first) and second.same == first.same


def test_the_owners_own_file_does_not_drop_out_with_a_refused_path(tmp_path):
    """src/util.c was somebody else's. The owner put a copy of their own core/util.c in its place. That one was left out
    as "what is not yours", though it had not changed since they signed for it."""
    files = [entry("src/util.c", "Bo Chen"), entry("core/util.c"), *OWN]
    rep, a, _ = talk(files, ["", "y", "n"])
    a.path = tmp_path / "answers.json"
    a.look(rep, R.settled(rep).ours)
    a.save()
    files[0] = entry("src/util.c", sha=files[1]["sha256"])
    for _ in range(2):   # nor is there anything to ask, as they had refused another file there (test_by_bytes.py)
        rep, _ = job(files, tmp_path, looks=True)
        assert claimed(rep) == ["core/util.c", *SRC] and not rep.open


def test_the_next_build_of_a_refused_bundle_is_refused(tmp_path):
    """The advice to put the libraries of a web page into a file of their own failed with the usual bundlers, which put
    a hash of the contents into its name."""
    def build(a, b):
        return [entry(f"dist/index-{a}.js"), entry(f"dist/vendor-{b}.js"),
                entry(f"dist/vendor-{b}.js.map", "Meta Platforms, Inc."), *OWN]
    rep, a, _ = talk(build("aa11bb", "3f2a1b"), [])
    S.take_out(rep, a, [1], "dist/vendor-3f2a1b.js", set())
    a.path = tmp_path / "answers.json"
    a.look(rep, R.settled(rep).ours)
    a.save()
    for one, two in (("bb22cc", "9c8d7e"), ("Bw3x9aKz", "Dq7Tz_4a")):
        rep, _ = job(build(one, two), tmp_path, looks=True)
        assert claimed(rep) == [f"dist/index-{one}.js", *SRC] and not rep.open
        assert paths(rep, rep.follow) == [f"dist/vendor-{two}.js"]    # which the job names


def test_what_is_no_next_build_of_a_refused_file(tmp_path):
    """"Mine" covers no file that comes later, whatever it is called. Two pictures can lie side by side whose names
    differ in the hash alone, so that is a question. And a file that names the owner, and nobody else, is theirs by its
    own words."""
    files = [entry("dist/index-aa11bb.js", "Bo Chen"), entry("img/photo-3f2a1b.png"), *OWN]
    rep, a, _ = talk(files, ["", "y", "m"])
    S.take_out(rep, a, [1], "img/photo-3f2a1b.png", set())
    a.path = tmp_path / "answers.json"
    a.look(rep, R.settled(rep).ours)
    a.save()
    assert claimed(rep) == ["dist/index-aa11bb.js", *SRC]
    kept = a.path.read_bytes()
    rep, _ = job([entry("dist/index-bb22cc.js", "Bo Chen"), files[1], entry("img/photo-9c8d7e.png"), *OWN], tmp_path)
    assert sorted(paths(rep, x.at) for x in rep.open) == [["dist/index-bb22cc.js"], ["img/photo-9c8d7e.png"]]
    assert claimed(rep) == SRC and not rep.follow
    a.path.write_bytes(kept)
    mine = entry("img/photo-9c8d7e.png", "Moon Harbor")
    rep, _ = job([mine, *OWN], tmp_path, known=["Moon Harbor"])
    assert claimed(rep) == ["img/photo-9c8d7e.png", *SRC] and not rep.follow


def test_which_names_hold_a_hash():
    for name, without in (
            ("vendor-3f2a1b.js", "vendor-#.js"), ("vendor.3f2a1b9c.chunk.js", "vendor.#.chunk.js"),
            ("vendor-3f2a1b.js.map", "vendor-#.js.map"), ("index-BwZ3x9aK.css", "index-#.css"),
            ("index-B-3x9_aK.js", "index-#.js"), ("main-5QVTNNGA.js", "main-#.js"), ("logo.8d3f1c5a.svg", "logo.#.svg"),
            ("inter-latin-400-normal-BOOGhInR.woff2", "inter-latin-400-normal-#.woff2"),
            # words, versions, dates, sizes, and what no bundler writes
            ("app-MyWidget.js", ""), ("app-SETTINGS.js", ""), ("report-Version2.html", ""), ("vendor-polyfill.js", ""),
            ("a-facade.js", ""), ("photo-20240101.jpg", ""), ("jquery-3.7.1.min.js", ""), ("icon-192x192.png", ""),
            ("3f2a1b9c.js", ""), ("vendor-3f2a1b.py", ""), ("vendor-3f2a1b", ""), ("", ""), ("hud_Ab12Cd34.png", ""),
            ("x" * 400 + "-3f2a1b.js", "")):
        assert hints.unhashed(name) == without, name


def test_a_new_version_of_the_owners_file_does_not_drop_out_without_a_question(tmp_path):
    """All that names Bo Chen is somebody else's. The next version of a file that was registered as the owner's names
    him, and was left out as the others are. The output only told of it."""
    theirs = [entry(f"x{k}/a.c", "Bo Chen") for k in range(9)]
    release([*theirs, entry("app/own.c"), *OWN], tmp_path, {"Bo Chen": NOT_MINE})
    rep, a = job([*theirs, entry("app/own.c"), *OWN], tmp_path, looks=True)
    write(tmp_path, lambda doc: [q.update(answer=MINE) for q in doc["questions"] if q["kind"] == "rest"])
    files = [*theirs, entry("app/own.c", "Bo Chen"), entry("app/new.c", "Bo Chen"), *OWN]
    rep, a = job(files, tmp_path, looks=True)
    [line] = rep.open
    assert paths(rep, line.at) == ["app/own.c"] and "app/own.c" not in claimed(rep)
    assert paths(rep, rep.follow) == ["app/new.c"] and R.describe(rep, line)[1] == [
        "It names Bo Chen.", "It is what you said is yours, and other answers of yours would leave it out now."]
    kept = (tmp_path / "answers.json").read_bytes()
    for answer in (NOT_MINE, MINE):
        (tmp_path / "answers.json").write_bytes(kept)
        write(tmp_path, lambda doc: [q.update(answer=answer) for q in doc["questions"] if not q["answer"]])
        rep, a = job(files, tmp_path, looks=True)
        assert not rep.open and ("app/own.c" in claimed(rep)) == (answer == MINE)


def test_so_too_where_nothing_in_it_points_at_anybody(tmp_path):
    """A file of the owner's moved into a folder of others. Its next version names the owner no more, and no one."""
    some = [entry(f"lib/{k}.c", "Bo Chen") for k in range(9)]
    own = entry("app/own.c", "Ann Bolt", "Moon Harbor")
    job([*some, own, *OWN], tmp_path, known=["Moon Harbor"])
    write(tmp_path, lambda doc: [q.update(answer=MINE if "app/own.c" in doc["files"][q["id"]] else NOT_MINE)
                                 for q in doc["questions"]])
    for _ in range(2):
        rep, _ = job([*some, own, *OWN], tmp_path, known=["Moon Harbor"])
        assert not rep.open and own["path"] in claimed(rep)
        own = {**own, "path": "lib/own.c"}
    files = [*some, entry("lib/own.c"), entry("lib/new.c"), *OWN]
    before = (tmp_path / "answers.json").read_bytes()
    # one that no check finds is no question of its own
    rep, _ = job([*some, {**files[-5], "size": 60}, *OWN], tmp_path, known=["Moon Harbor"])
    assert not rep.open and paths(rep, rep.follow) == ["lib/own.c"] and claimed(rep) == SRC
    (tmp_path / "answers.json").write_bytes(before)
    rep, _ = job(files, tmp_path, known=["Moon Harbor"])
    assert [paths(rep, x.at) for x in rep.open] == [["lib/own.c"]] and paths(rep, rep.follow) == ["lib/new.c"]
    assert R.describe(rep, rep.open[0]) == ("lib/own.c", [
        "It is what you said is yours, and other answers of yours would leave it out now.",
        "No copyright holder was found in it."])
    for answer in (NOT_MINE, MINE):
        write(tmp_path, lambda doc: [q.update(answer=answer) for q in doc["questions"]
                                     if "lib/own.c" in doc["files"][q["id"]]])
        rep, _ = job(files, tmp_path, known=["Moon Harbor"])
        assert claimed(rep) == ["lib/own.c", *SRC][answer == NOT_MINE:] and not rep.open


@pytest.mark.parametrize("old, new, how, called", [
    ("app/own.c", "lib/own.c", "signed", "app/own.c"),
    ("app/own.c", "lib/mine.c", "signed", "a file in app/"),   # only the start of a name's hash is kept
    ("own.c", "lib/mine.c", "signed", "a file in the top folder"),
    ("app/own.c", "vendor/own.c", "kept", "app/own.c"),
    ("app/SDL2.dll", "lib/own.dll", "a part", "app/SDL2.dll"),
])
def test_what_moved_to_the_files_of_others_is_known_by_the_answers_alone(tmp_path, old, new, how, called):
    """lib/ is somebody else's, and so is what comes there. One of the owner's own files moves there. The lists of
    earlier stamps tell that it is theirs. A build machine has none, and only told that the file was left out."""
    d = new.partition("/")[0]
    some, own = [entry(f"{d}/{k}.c", "Bo Chen") for k in range(9)], entry(old, *["Ann Bolt"] * (how == "kept"))
    a = R.Answers(path=tmp_path / "answers.json", parts={old: MINE} if how == "a part" else {})
    a.save()
    release([*some, own, *OWN], tmp_path, {d: NOT_MINE, "Ann Bolt": MINE})
    a = R.Answers.load(tmp_path / "answers.json")
    a.part_files = {p: own["sha256"][:R.SHORT] for p in a.parts}
    rep = R.make([*some, own, *OWN], a.ours)
    a.apply(rep)
    a.look(rep, R.settled(rep).ours)
    a.save()
    assert old in claimed(rep) and not rep.open
    kept = (tmp_path / "answers.json").read_bytes()
    files = [*some, {**own, "path": new}, entry(f"{d}/other.c"), *OWN]
    for _ in range(2):   # also where nobody answered the first time
        rep, _ = job(files, tmp_path)
        assert [paths(rep, x.at) for x in rep.open] == [[new]] and paths(rep, rep.follow) == [f"{d}/other.c"]
        assert f"You registered it before, as {called}. Now it lies in {d}/, and you said that what is there is " \
               "not yours." in R.describe(rep, rep.open[0])[1]
    # one that is still where it was did not move, and very small ones are only told of
    (tmp_path / "answers.json").write_bytes(kept)
    rep, _ = job([*files, own], tmp_path)
    assert not [x for x in rep.open if x.kind == "before"]
    (tmp_path / "answers.json").write_bytes(kept)
    if how != "kept":
        rep, _ = job([*some, {**own, "path": new, "size": 60}, *OWN], tmp_path)
        assert not rep.open and paths(rep, rep.follow) == [new]


def test_a_well_known_part_of_others_that_is_renamed_was_never_the_owners(tmp_path):
    some, part = [entry(f"lib/{k}.c", "Bo Chen") for k in range(9)], entry("bin/SDL2.dll")
    a = R.Answers(path=tmp_path / "answers.json", parts={"bin/SDL2.dll": NOT_MINE},
                  part_files={"bin/SDL2.dll": part["sha256"][:R.SHORT]})
    a.save()
    release([*some, *OWN], tmp_path, {"lib": NOT_MINE})
    rep, _ = job([*some, {**part, "path": "lib/own.dll"}, *OWN], tmp_path)
    assert not rep.open and paths(rep, rep.follow) == ["lib/own.dll"] and claimed(rep) == SRC and not rep.was_mine


def test_what_a_tool_made_from_such_a_file_goes_with_it(tmp_path):
    """The question is about the file, as with any other, and its answer holds for what was made from it."""
    some, own = [entry(f"lib/{k}.c", "Bo Chen") for k in range(9)], entry("app/own.c", "Ann Bolt", "Moon Harbor")
    meta = entry("app/own.c.meta")
    release([*some, own, meta, *OWN], tmp_path, {"lib": NOT_MINE, "Ann Bolt": MINE}, ours=["Moon Harbor"])
    a = R.Answers.load(tmp_path / "answers.json")
    rep = R.make([*some, own, meta, *OWN], a.ours)
    a.apply(rep)
    a.look(rep, R.settled(rep).ours)
    a.save()
    moved = [{**own, "path": "lib/own.c"}, {**meta, "path": "lib/own.c.meta"}]
    rep, a = job([*some, *moved, *OWN], tmp_path, looks=True)
    a.look(rep, R.settled(rep).ours)
    a.save()
    assert not rep.open and {"lib/own.c", "lib/own.c.meta"} <= set(claimed(rep))
    files = [*some, entry("lib/own.c"), moved[1], *OWN]
    rep, _ = job(files, tmp_path)
    assert [paths(rep, x.at) for x in rep.open] == [["lib/own.c"]] and claimed(rep) == SRC and not rep.follow
    write(tmp_path, lambda doc: [q.update(answer=MINE) for q in doc["questions"] if not q["answer"]])
    rep, _ = job(files, tmp_path)
    assert not rep.open and {"lib/own.c", "lib/own.c.meta"} <= set(claimed(rep))


def test_a_question_without_a_reason_promises_nothing_about_later_files():
    files = [entry("lib/a.c"), entry("lib/b.c"), entry("lib/c.c", "Bo Chen"), entry("lib/d.c", "Bo Chen")]
    rep = R.make(files, [])
    assert [(x.kind, x.what, x.at, x.wide) for x in R.by_reason(rep, [0, 1, 2, 3])] == [
        ("files", "lib/*", [0, 1], False), ("names", "Bo Chen", [2, 3], True)]


# ---------------------------------------------------------------- what counts as looked through
def test_open_at_the_last_question_is_a_look_at_what_is_kept_then(tmp_path):
    """The only file of effects/ was refused. A later one there was registered, and only named."""
    files = [entry("effects/bloom.c"), *OWN]
    job(files, tmp_path, looks=True)
    write(tmp_path, lambda doc: doc["questions"][0].update(answer=OPEN))
    rep, _ = job(files, tmp_path, looks=True)
    assert sorted(paths(rep, x.at) for x in rep.open) == [["effects/bloom.c"], SRC]
    write(tmp_path, lambda doc: [q.update(answer=MINE if SRC[0] in doc["files"][q["id"]] else NOT_MINE)
                                 for q in doc["questions"]])
    assert not job(files, tmp_path, looks=True)[0].open
    rep, a = job([*files, entry("effects/web.c"), entry("src/new.c")], tmp_path, looks=True)
    assert a.looked_through and [paths(rep, x.at) for x in rep.open] == [["effects/web.c"]]
    assert "src/new.c" in claimed(rep)


def test_what_was_said_at_the_last_question_stays_said(tmp_path):
    """A yes ends what waited there, and "not mine" or "not sure" holds on once something else is registered."""
    mine = entry("src/me.c", "Moon Harbor")
    rep, a = job([mine, *OWN], tmp_path, looks=True, known=["Moon Harbor"])
    assert [x.kind for x in rep.open] == ["rest"]
    kept = (tmp_path / "answers.json").read_bytes()
    a = R.Answers.load(tmp_path / "answers.json")
    a.known = ["Moon Harbor"]
    rep = R.make([mine, *OWN], a.ours)
    a.apply(rep)
    assert a.waits.keys() == set(SRC)
    a.keep(rep)   # as after each answer at a terminal, and it is open until somebody says yes
    assert [x.kind for x in a.kept if not x.answer] == ["rest"]
    a.look(rep, R.settled(rep).ours)
    a.save()
    assert not a.waits and not [q for q in about(tmp_path) if not q[1]]
    a.keep(rep)
    assert not [x for x in a.kept if not x.answer]
    for said in (NOT_MINE, NOT_SURE):
        (tmp_path / "answers.json").write_bytes(kept)
        write(tmp_path, lambda doc: doc["questions"][0].update(answer=said))
        for _ in range(3):
            rep, a = job([mine, *OWN], tmp_path, looks=True, known=["Moon Harbor"])
            assert claimed(rep) == ["src/me.c"] and not rep.open
            a.look(rep, R.settled(rep).ours)
            a.save()


def test_a_file_that_waits_is_asked_about_once(tmp_path):
    """It waited at the last question, and its next version names somebody. Then that is the question about it."""
    job([entry("src/new.c"), *OWN], tmp_path, looks=True)
    a = R.Answers.load(tmp_path / "answers.json")
    rep = R.make([entry("src/new.c", "Bo Chen"), *OWN], a.ours)
    a.apply(rep)
    for answer in (None, MINE):
        rep.lines[0].answer = answer
        a.keep(rep)
        assert sorted((x.kind, x.answer, sorted(x.files)) for x in a.kept) == [
            ("names", answer or "", ["src/new.c"]), ("rest", "", SRC)]


def test_what_was_signed_stays_in_beside_others_that_wait(tmp_path):
    """Two files of somebody's library came to a file that the owner had signed for. With --leave-out-open, all of the
    folder was left out."""
    plain, new = entry("lib/foo/plain.c"), [entry(f"lib/foo/{k}.c", "Bo Chen") for k in "ab"]
    job([plain, *OWN], tmp_path, looks=True)
    write(tmp_path, lambda doc: doc["questions"][0].update(answer=MINE))
    rep, a = job([plain, *OWN], tmp_path, looks=True)
    a.look(rep, R.settled(rep).ours)
    a.save()
    files = [plain, *new, entry("lib/foo/other.c"), *OWN]
    a = R.Answers.load(tmp_path / "answers.json")
    rep = R.make(files, a.ours)
    a.apply(rep, unsure=True)
    assert [paths(rep, x.at) for x in rep.open] == [["lib/foo/a.c", "lib/foo/b.c"]]
    S.leave_out(rep.open)
    assert claimed(rep) == ["lib/foo/plain.c", *SRC]   # and what is new there waits with the two


def test_a_folder_that_came_back_with_other_files_was_not_looked_through(tmp_path):
    fx = [entry("fx/a.c"), entry("fx/b.c")]
    for files in ([*fx, *OWN], OWN):
        rep, a, _ = terminal(files, tmp_path, [])
        a.path = tmp_path / "answers.json"
        a.look(rep, R.settled(rep).ours)
        a.save()
    rep, _ = job([entry("fx/w.c"), *OWN], tmp_path, looks=True)
    assert [paths(rep, x.at) for x in rep.open] == [["fx/w.c"]]


def test_what_was_signed_stays_in_beside_a_file_that_still_waits(tmp_path):
    """One question was left open with "x", and the rest was seen and signed. The next job with --leave-out-open left
    out everything that lay in the same folder."""
    files = [entry("src/z.c", "Bo Chen"), *OWN, entry("docs/x.c")]
    rep, a, _ = talk(files, ["", "y", "x"])
    a.path = tmp_path / "answers.json"
    a.look(rep, R.settled(rep).ours)
    a.save()
    rep, a = job([*files, entry("src/new.c")], tmp_path, looks=True)
    assert sorted(paths(rep, x.at) for x in rep.open) == [["src/new.c"], ["src/z.c"]]   # the folder is not done
    assert set(claimed(rep)) == {*SRC, "docs/x.c"}


def test_a_folder_above_one_that_was_looked_through_may_hold_refused_files(tmp_path):
    files = [entry("lib/x.c", "Bo Chen"), entry("lib/own/a.c"), entry("lib/own/b.c"), *OWN]
    rep, a, _ = talk(files, ["", "y", "n"])
    a.path = tmp_path / "answers.json"
    a.look(rep, R.settled(rep).ours)
    a.save()
    rep, _ = job([*files, entry("lib/new.c"), entry("top.c")], tmp_path, looks=True)
    assert [paths(rep, x.at) for x in rep.open] == [["lib/new.c"]] and "top.c" in claimed(rep)


def test_a_look_at_the_whole_project_is_one_at_all_folders_above(shell, registry):
    """The project had nothing of its own in src/one, nor in src/one/two, when its owner looked through all of it."""
    plain(shell)
    put(shell, {"src/one/two/three/deep.py": code(20)})
    assert shell["register"](typed=["y"])[0] == 0
    put(shell, {"src/one/a.py": code(21), "src/one/two/b.py": code(22), "src/one/two/b.py.map": code(23)})
    done, out = shell["register"]("--version", "2")
    assert done == 0 and "    src/one/a.py\n    src/one/two/b.py\n\n" in out
    assert "src/one/two/b.py.map" in listing(shell)   # which goes with its file, and is not named beside it


# ---------------------------------------------------------------- the smaller ones
def test_the_names_and_the_files_of_a_team_can_be_answered_in_one_edit(tmp_path):
    """Four names were too many for one "mine", also where the same edit said that all four are the owner's."""
    team = ["Ann Bolt", "Bo Chen", "Cy Diaz", "Di Evans"]
    files = [*(entry(f"code/{k}.c", team[k % 4]) for k in range(8)), *OWN]
    rep, a = job(files, tmp_path)
    a.names = dict.fromkeys(team, "")
    a.save()
    empty = (tmp_path / "answers.json").read_bytes()

    def say(names):
        (tmp_path / "answers.json").write_bytes(empty)
        write(tmp_path, lambda doc: (doc["names"].update(dict.fromkeys(names, MINE)),
                                     [q.update(answer=MINE) for q in doc["questions"]]))
        return job(files, tmp_path)[0]
    assert len(claimed(say(team))) == len(files)
    assert len(claimed(say(team[:1]))) == len(files)    # three names are few enough
    with pytest.raises(R.AnswersError, match="name more than 3 people"):
        say([])


def test_a_new_copy_is_named_though_the_first_run_stopped(tmp_path):
    lib = entry("lib/a.c", "Bo Chen")
    release([lib, *OWN], tmp_path, {"Bo Chen": MINE})
    twin, other = entry("lib/new.c", "Bo Chen", sha=lib["sha256"]), entry("x.c", "Ann Bolt")
    rep, a = job([lib, twin, other, *OWN], tmp_path)
    assert rep.open
    write(tmp_path, lambda doc: [q.update(answer=NOT_MINE) for q in doc["questions"] if not q["answer"]])
    rep, a = job([lib, twin, other, *OWN], tmp_path)
    assert not rep.open and "    lib/new.c" in S.new_files(rep, a, set(R.settled(rep).ours))
    a.told(rep)
    a.save()
    rep, _ = job([lib, twin, other, *OWN], tmp_path)
    assert not rep.twins and "lib/new.c" in claimed(rep)


@pytest.mark.parametrize("gone", [False, True])
def test_a_copy_is_no_move_wherever_it_stands_in_the_list(tmp_path, gone):
    """It was taken for the kept file that had moved, and stayed the owner's when its bytes changed."""
    lib = entry("m/z.c", "Bo Chen")
    release([lib, *OWN], tmp_path, {"Bo Chen": MINE})
    twins = [entry(f"m/{n}.c", "Bo Chen", sha=lib["sha256"]) for n in "ab"]
    files = [*twins, *OWN] if gone else [twins[0], lib, *OWN]
    rep, a = job(files, tmp_path)
    new = paths(rep, rep.twins)
    assert new == (["m/b.c"] if gone else ["m/a.c"]) and not rep.open
    changed = [entry(e["path"], "Bo Chen") if e["path"] in new else e for e in files]
    rep, _ = job(changed, tmp_path)
    assert [paths(rep, x.at) for x in rep.open] == [new]


def test_open_at_an_entry_that_a_name_had_settled_asks_about_its_files(tmp_path):
    files = [*GUI, entry("gui/plain.c"), *OWN]
    job(files, tmp_path)
    write(tmp_path, lambda doc: doc["names"].update({"Bo Chen": MINE}))
    rep, _ = job(files, tmp_path)
    assert not rep.open and "gui/plain.c" in claimed(rep) and about(tmp_path)[0][0].startswith("settled by a name: ")
    write(tmp_path, lambda doc: [q.update(answer=OPEN) for q in doc["questions"]])
    rep, _ = job(files, tmp_path)
    assert "gui/plain.c" in {p for x in rep.open for p in paths(rep, x.at)}


def test_a_file_that_was_kept_with_its_folder_goes_with_its_refused_twin(tmp_path):
    """The twin was refused by itself. The other one was kept in one answer with its folder, which says less of it."""
    files = [*GUI, entry("src/twin.c", "Bo Chen", sha=GUI[0]["sha256"]), *OWN]
    rep, a, shown = talk(files, ["", "y", "m", "n"])
    assert claimed(rep) == [*(e["path"] for e in GUI[1:]), *SRC]
    assert "Left out too, as it holds the same bytes as what is not yours: gui/a.c" in shown
    # the other way round, each of the two answers was about the file, so they are asked which one holds
    rep, a, shown = talk(files, ["", "y", "n", "m", "m"])
    assert claimed(rep) == ["src/twin.c", *SRC] and "But you said that it is yours." in shown
    text = "\n".join(S.about_to_claim(rep, set(R.settled(rep).ours)))   # it is in two questions, and named once
    assert text.count("src/twin.c") == 1 and "  src/twin.c, with the name of Bo Chen" in text


# ---------------------------------------------------------------- the last check
FILES = [entry("app/x.c", "Bo Chen"), entry("lib/y.c", "Ann Bolt"), entry("web/z.c", "Cy Diaz"), entry("me.c"), *OWN]


def before(tmp_path):
    """A release that was signed: app/x.c is the owner's, lib/y.c is not, and of web/z.c they were not sure."""
    a = R.Answers.load(tmp_path / "answers.json")
    rep = R.make(FILES, a.ours)
    a.apply(rep)
    said = {"Bo Chen": MINE, "Ann Bolt": NOT_MINE, "Cy Diaz": NOT_SURE}
    for x in rep.lines:
        x.answer = said[x.what]
    assert a.more(rep) == []
    a.keep(rep)
    a.look(rep, R.settled(rep).ours)
    a.save()


def lose(rep, path):
    """As a mistake would: the file is in no question any more, and so nothing keeps it out."""
    at = {i for i, e in enumerate(rep.files) if e["path"] == path}
    R._take(rep, at)
    rep.follow = [i for i in rep.follow if i not in at]


def turn(rep, path):
    """As a mistake would: an earlier "not mine" about something else covers the file."""
    lose(rep, path)
    at = [i for i, e in enumerate(rep.files) if e["path"] == path]
    rep.lines.append(R.Line("folder", "somewhere", at, R.Counter(), True, NOT_MINE, True))


@pytest.mark.parametrize("harm, path, says", [
    (lose, "lib/y.c", "It is what you said is not yours, and other answers of yours would register it now."),
    (lose, "web/z.c", "It was asked about before, and you were not sure."),
    (turn, "app/x.c", "It is what you said is yours, and other answers of yours would leave it out now."),
    (turn, "me.c", "It is what you said is yours, and other answers of yours would leave it out now."),
])
def test_what_the_owner_said_last_is_never_overruled_without_a_question(tmp_path, harm, path, says):
    """What an answer covers is worked out in many steps, and each review found a mistake in one. Whatever goes wrong
    there, the outcome for each file is held against the last word about it."""
    before(tmp_path)
    a = R.Answers.load(tmp_path / "answers.json")
    rep = R.make(FILES, a.ours)
    a.apply(rep, unsure=True)
    assert a.more(rep) == [] and claimed(rep) == ["app/x.c", "me.c", *SRC]
    harm(rep, path)
    assert (path in claimed(rep)) == (harm is lose)
    [line] = a.more(rep)
    rep.lines = [line, *rep.lines]
    assert paths(rep, line.at) == [path] and says in R.describe(rep, line)[1] and a.more(rep) == []
    assert path not in claimed(rep)    # as with any open question
    # the answer is kept as any other, and it is not asked about again
    for answer in (MINE, NOT_MINE):
        line.answer = answer
        a.keep(rep)
        assert (path in claimed(rep)) == (answer == MINE) and said_of_kept(a)[path] == answer
        a.path, a.text = tmp_path / f"{answer}.json", b""
        a.save()
        b = R.Answers.load(a.path)
        rep2 = R.make(FILES, b.ours)
        b.apply(rep2, unsure=True)
        assert b.more(rep2) == [] and (path in claimed(rep2)) == (answer == MINE)


@pytest.mark.parametrize("place, says", [
    ("lib/y.c", "You registered it before, as a file in the top folder. Now it lies where another file lay, which you "
                "had left out."),
    ("web/z.c", "You registered it before, as a file in the top folder. Now it lies where another file lay, which you "
                "had left out."),
    ("app/x.c", "It is what you said is yours, and other answers of yours would leave it out now.")])
def test_so_it_is_for_a_file_that_moved_over_another(tmp_path, place, says):
    before(tmp_path)
    a = R.Answers.load(tmp_path / "answers.json")
    rep = R.make([{**e, "path": place} if e["path"] == "me.c" else e for e in FILES if e["path"] != place], a.ours)
    a.apply(rep, unsure=True)
    assert [paths(rep, x.at) for x in rep.open] == [[place]] * (place != "app/x.c")
    turn(rep, place)
    assert not rep.open and place not in claimed(rep)
    [line] = a.more(rep)
    assert paths(rep, line.at) == [place] and says in R.describe(rep, line)[1]


def said_of_kept(a):
    return {p: x.answer for x in a.kept for p in x.files}


def test_a_copy_of_a_refused_file_is_never_taken_without_a_question(tmp_path, monkeypatch):
    before(tmp_path)
    files = [*FILES, entry("new/copy.c", sha=FILES[1]["sha256"])]
    a = R.Answers.load(tmp_path / "answers.json")
    rep = R.make(files, a.ours)
    a.apply(rep, unsure=True)
    monkeypatch.setattr(R.Answers, "_copies", lambda self, report: [])   # as if a mistake had lost it
    lose(rep, "new/copy.c")
    assert "new/copy.c" in claimed(rep)
    [line] = a.more(rep)
    assert paths(rep, line.at) == ["new/copy.c"] and R.describe(rep, line)[1] == [
        "It is the same, byte for byte, as lib/y.c, which is not yours."]


def test_the_question_about_two_words_is_asked_at_a_terminal(tmp_path, monkeypatch):
    before(tmp_path)
    real, harmed = R.Answers._left, []

    def left(self, report):
        if not harmed:
            harmed.append(1)
            lose(report, "lib/y.c")
        return real(self, report)
    monkeypatch.setattr(R.Answers, "_left", left)
    rep, a, shown = terminal(FILES, tmp_path, ["", "y", "u", "n"])
    assert "\nOf 1 file, your answers say two different things.\n" in shown
    assert "\nlib/y.c\n    It names Ann Bolt.\n    It is what you said is not yours, and other answers of" in shown
    assert claimed(rep) == ["app/x.c", "me.c", *SRC]


def test_the_last_check_finds_nothing_where_nothing_is_wrong(tmp_path):
    """What ends an answer by the rules is no contradiction: a name that is chosen later, a file that only waited with
    others, one that moved or changed, and a folder that is given up."""
    files = [*GUI, entry("gui/plain.c"), entry("x/a.c", "Ann Bolt"), entry("x/b.c"), entry("y/c.c", "Ann Bolt"),
             *FILES]
    rep, a = job(files, tmp_path)
    assert rep.open
    for names, answers in (({"Bo Chen": MINE}, {}), ({}, {"Ann Bolt": NOT_MINE}), ({"Ann Bolt": MINE}, {}),
                           ({}, {"Cy Diaz": NOT_SURE}), ({"Cy Diaz": MINE}, {})):
        write(tmp_path, lambda doc: (doc["names"].update(names), [
            q.update(answer=answers[q["what"]]) for q in doc["questions"] if q["what"] in answers]))
        rep, a = job(files, tmp_path)
        assert not [x for x in rep.lines if not x.by.keys().isdisjoint(("kept", "refused"))], (names, answers)
    assert len(claimed(rep)) == len(files) and not rep.open


def test_whatever_is_lost_on_the_way_no_file_changes_sides_without_a_question(tmp_path):
    """Random projects and answers, and at the next release a mistake in the middle: a question that is lost, one whose
    answer is another, or files that go from one to another. What nobody is asked about is as they last said."""
    r, asked = random.Random(7), 0
    for n in range(150):
        path = tmp_path / f"{n}" / "answers.json"
        path.parent.mkdir()
        files = [entry(f"{r.choice(['src', 'lib', 'lib/in', 'gui'])}/{k}.c", *r.sample(
            ["Bo Chen", "Ann Bolt"], r.choice([0, 0, 1]))) for k in range(r.randint(3, 14))]
        a = R.Answers.load(path)
        rep = R.make(files, a.ours)
        a.apply(rep)
        while some := rep.open or a.more(rep):
            rep.lines += [x for x in some if x not in rep.lines]
            for x in some:
                x.answer = x.answer or r.choice([MINE, NOT_MINE, NOT_MINE, NOT_SURE])
        a.keep(rep)
        stand = R.settled(rep)
        a.look(rep, stand.ours)
        a.save()
        was = {e["path"]: "ours" if i in stand.ours else "out" for i, e in enumerate(files)}
        a = R.Answers.load(path)
        rep = R.make(files, a.ours)
        a.apply(rep, unsure=True)
        for _ in range(r.randint(1, 3)):
            if rep.lines:
                x = r.choice(rep.lines)
                way = r.random()
                if way < 0.4:
                    rep.lines.remove(x)
                elif way < 0.7:
                    x.answer = r.choice([MINE, NOT_MINE, NOT_SURE])
                else:
                    r.choice(rep.lines).at += x.at
                    x.at = x.at[:1]
        rep.sure = set()
        while more := a.more(rep):
            rep.lines = [*more, *rep.lines]
        stand, open_ = R.settled(rep), {i for x in rep.open for i in x.at}
        asked += bool(open_)
        for i, e in enumerate(files):
            now = "ours" if i in stand.ours else "out"
            assert i in open_ or now == was[e["path"]], (n, e["path"], was[e["path"]], now)
    assert asked > 40


def test_the_projects_own_release_after_a_refusal_at_the_terminal(shell, registry):
    """All of it once with the real command: what was typed at the last question stays out in the next job."""
    assert shell["register"](typed=[*THEIRS, "src/util.py", "y"])[0] == 0 and "src/util.py" not in listing(shell)
    done, out = shell["register"]("--version", "2")
    assert done == 0 and listing(shell) == ["src/c.py", "src/main.py"]
    put(shell, {"lib/util.py": (shell["game"] / "src" / "util.py").read_bytes()})
    done, out = shell["register"]("--version", "3")
    assert done == 0 and "lib/util.py" not in listing(shell) and "lib/util.py" in out


# ---------------------------------------------------------------- what the third independent look found
ANN = "# Copyright (c) 2019 Ann Bolt\n"


@pytest.mark.parametrize("key", ["", "q", "^C", "^K"])
@pytest.mark.parametrize("command", ["report", "register"])
def test_a_terminal_that_ends_at_the_last_question_is_no_yes(shell, registry, command, key):
    """With Enter there, what was new stayed an open question. With Ctrl-C, or a window that was closed, nothing was
    kept, and the next build job signed for it."""
    def ends(typed):
        argv = ("report", str(shell["game"]), "--settle") if command == "report" else (
            "register", str(shell["game"]), "--title", "Moonrise", "--version", "2")
        try:
            return shell["run"](*argv, typed=typed)[0]
        except Killed:
            return "killed"
    plain(shell)
    assert shell["register"](typed=["y"])[0] == 0
    put(shell, {"src/web.py": code(40)})
    ends([key])
    assert said_of_shell(shell) == {"src/web.py": ""}
    for _ in range(2):
        done, out = shell["register"]("--version", "2")
        assert done == 3 and "nobody has said yes to these files yet" in out and "\nsrc/web.py\n" in out
    # nor is it forgotten when the terminal ends at another question, or right after something was left out there
    put(shell, {"x/y.py": code(41, ANN)})
    ends(["", key or "q"])
    assert said_of_shell(shell) == {"src/web.py": "", **({} if key == "^K" else {"x/y.py": ""})}
    (shell["game"] / "x" / "y.py").unlink()
    put(shell, {"src/main.py": code(1), "app/two.py": code(1)})   # it named the owner, so nobody was asked about it
    ends(["src/main.py", key or "q"])
    assert said_of_shell(shell)["src/web.py"] == ""
    edit(shell, lambda doc: [q.update(answer=MINE) for q in doc["questions"] if "app/two.py" in doc["files"][q["id"]]])
    done, out = shell["register"]("--version", "2")
    assert done == 3 and "\nsrc/web.py\n" in out


@pytest.mark.parametrize("said", [MINE, NOT_MINE, NOT_SURE])
def test_no_is_kept_whatever_was_said_of_the_rest_before(shell, registry, said):
    """Somebody had written "not mine" at the question about files with no holder. From then on, a "no" at the last
    question was not kept, as that answered entry was taken for the open one."""
    plain(shell)
    assert shell["register"](typed=["y"])[0] == 0
    put(shell, {"effects/bloom.py": code(30)})
    assert shell["register"]("--version", "2")[0] == 3
    edit(shell, lambda doc: [q.update(answer=said) for q in doc["questions"]])
    assert shell["register"]("--version", "2")[0] == 0
    put(shell, {"src/web.py": code(40)})
    done, out = shell["register"]("--version", "3", typed=["u"] * (said == NOT_SURE), last="")
    assert "src/web.py" in out and said_of_shell(shell)["src/web.py"] == ""
    done, out = shell["register"]("--version", "3")
    assert done == 3 and "nobody has said yes to these files yet" in out and "\nsrc/web.py\n" in out


def test_a_file_that_waited_for_a_yes_and_is_away_still_waits(tmp_path):
    """The owner did not say yes to it. One build does not hold it, and the owner says yes to the rest."""
    job(OWN, tmp_path, looks=True)
    write(tmp_path, lambda doc: doc["questions"][0].update(answer=MINE))
    new = [entry("src/web.c"), entry("src/more.c")]
    rep, a = job([*OWN, *new], tmp_path)
    assert a.ask_later(rep, R.settled(rep).ours)
    a.keep(rep)
    a.save()
    assert about(tmp_path) == [("2 files in which no copyright holder was found: src/more.c, src/web.c", "")] or about(
        tmp_path) == [("2 files in which no copyright holder was found: src/web.c, src/more.c", "")]
    rep, a = job([*OWN, new[1]], tmp_path, looks=True)
    assert [paths(rep, x.at) for x in rep.open] == [["src/more.c"]]
    assert about(tmp_path) == [("src/more.c, and 1 that is not in this version", "")]
    a.look(rep, R.settled(rep).ours + rep.open[0].at)
    a.save()
    assert about(tmp_path) == [("not in this version: src/web.c", "")]
    rep, _ = job([*OWN, *new], tmp_path, looks=True)
    assert [paths(rep, x.at) for x in rep.open] == [["src/web.c"]]


def test_a_new_copy_waits_for_a_yes_too(tmp_path):
    """It is shown at the last question as new, though its bytes are known. Without a yes, a job asks about it."""
    job(OWN, tmp_path, looks=True)
    write(tmp_path, lambda doc: doc["questions"][0].update(answer=MINE))
    copy = entry("out/a.c", sha=OWN[0]["sha256"])
    rep, a = job([*OWN, copy], tmp_path, looks=True)
    assert not rep.open and [paths(rep, a.new_files(rep, R.settled(rep).ours, copies=True))] == [["out/a.c"]]
    assert a.ask_later(rep, R.settled(rep).ours)
    a.keep(rep)
    a.save()
    for _ in range(2):
        rep, _ = job([*OWN, copy], tmp_path, looks=True)
        assert [paths(rep, x.at) for x in rep.open] == [["out/a.c"]]


@pytest.mark.parametrize("again", ["tests", "tests/a.py", "*.py"])
def test_what_is_excluded_once_more_is_asked_about_once_more(shell, registry, again):
    """The owner had said "mine" of what --exclude left out. They left it out again later, and the next run without the
    option claimed it."""
    plain(shell)
    put(shell, {"tests/a.py": code(20), "tests/b.py": code(21), "readme.txt": code(22)})
    assert shell["register"]("--exclude", "tests", typed=["y"])[0] == 0
    done, _, _ = by_file(shell, ["src", "readme", "tests/a"], "--version", "2")
    assert done == 0 and "tests/a.py" in listing(shell) and "tests/b.py" not in listing(shell)
    assert shell["register"]("--version", "3", "--exclude", again)[0] == 0 and "tests/a.py" not in listing(shell)
    done, out = shell["register"]("--version", "4")
    assert done == 3 and "\ntests/a.py\n    It fits --exclude tests, which left files out before." in out
    # and an answer holds then, whichever of the patterns it was that the tool remembers first
    done, _, _ = by_file(shell, ["src", "readme", "tests/a"], "--version", "4")
    assert done == 0 and "tests/a.py" in listing(shell) and shell["register"]("--version", "5")[0] == 0


def zipped(files):
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as z:
        for name, data in files.items():
            z.writestr(name, data)
    return out.getvalue()


@pytest.mark.parametrize("pattern", ["*.zip", "art/kit.zip", "art"])
def test_an_archive_that_was_excluded_is_asked_about_with_what_is_in_it(shell, registry, pattern):
    """A pattern for the archive itself did not fit the files in it, so all of them were claimed without a word."""
    plain(shell)
    put(shell, {"art/kit.zip": zipped({"ui/a.py": code(20), "ui/b.py": code(21, BO)})})
    assert shell["register"](typed=["", "y", "m", "y"])[0] == 0 and "art/kit.zip!/ui/b.py" in listing(shell)
    assert shell["register"]("--version", "2", "--exclude", pattern)[0] == 0
    assert listing(shell) == ["src/c.py", "src/main.py", "src/util.py"]
    done, out = shell["register"]("--version", "3")
    assert done == 3 and f" --exclude {pattern}, which left files out before." in out
    assert {f"art/kit.zip!/ui/{k}.py" for k in "ab"} <= {p for p, said in said_of_shell(shell).items() if not said}


def test_a_file_in_an_archive_is_typed_as_the_list_shows_it(shell, registry):
    plain(shell)
    put(shell, {"kit.zip": zipped({"ui/a.py": code(20), "ui/b.py": code(21)})})
    done, out = shell["register"](typed=["kit.zip!/ui/a.py", "y"])
    assert done == 0 and "Left out as not yours: 1 file: kit.zip!/ui/a.py." in out
    assert "kit.zip!/ui/b.py" in listing(shell) and "kit.zip!/ui/a.py" not in listing(shell)


def test_a_signed_copy_waits_with_a_file_that_the_owner_is_not_sure_of(shell, registry):
    """The guide says that exact copies wait with it. One that the owner had signed for went on being claimed, and
    nothing was said of it."""
    plain(shell)
    put(shell, {"vendor/fancy.py": code(20), "app/fancy.py": code(20)})
    assert shell["register"](typed=["m", "y"])[0] == 0 and "app/fancy.py" in listing(shell)
    edit(shell, lambda doc: [q.update(answer=NOT_SURE) for q in doc["questions"]])
    first = shell["answers"].read_bytes()
    done, out = shell["register"]("--version", "2")
    asks = "\napp/fancy.py\n    It is what you said is yours, and the same, byte for byte, as vendor/fancy.py, which " \
           "waits for an answer.\n"
    assert done == 3 and asks in out
    done, out = shell["register"]("--version", "2", "--leave-out-open")
    assert done == 0 and "\napp/fancy.py\n    It was asked about before, and has no answer yet.\n" in out
    assert "fancy" not in str(listing(shell))
    shell["answers"].write_bytes(first)
    done, out = shell["register"]("--version", "3", typed=["u", "m", "y"])
    assert done == 0 and "\nOf 1 file, your answers say two different things.\n\n1 of 1" + asks in out
    assert "app/fancy.py" in listing(shell) and "vendor/fancy.py" not in listing(shell)
    for v in "45":
        assert shell["register"]("--version", v)[0] == 0 and "app/fancy.py" in listing(shell)


@pytest.mark.parametrize("opened", [False, True])
def test_a_signed_file_waits_for_no_copy_that_nobody_answered_about(shell, registry, opened):
    """A build copied two files of the owner's into a folder that is called as one for others' code is. With
    --leave-out-open, the next release lost the originals too, which the owner had signed for in each one before."""
    plain(shell)
    copy = {"vendor/fancy.py": code(20)}
    put(shell, {"app/fancy.py": code(20), **(copy if opened else {})})
    assert shell["register"](typed=["m", "y"] if opened else ["y"])[0] == 0
    edit(shell, lambda doc: [q.update(answer=OPEN) for q in doc["questions"]])
    put(shell, copy)
    done, out = shell["register"]("--version", "2")
    assert done == 3 and "\nvendor/fancy.py\n" in out and "app/fancy.py" not in out
    for v in "23":
        done, out = shell["register"]("--version", v, "--leave-out-open")
        assert done == 0 and "app/fancy.py" in listing(shell) and "vendor/fancy.py" not in listing(shell)
    # what is said of the copy then holds for the bytes, so they are asked about the other one
    done, out = shell["register"]("--version", "4", typed=["n", "n", "y"])
    assert done == 0 and "the same, byte for byte, as vendor/fancy.py, which is not yours" in out
    assert "fancy" not in str(listing(shell))


def test_an_answer_about_one_file_is_no_look_at_its_folder(shell, registry):
    """A header came from a template, and the owner took it out. Their "mine" for that one file counted as a look at the
    others in the folder, and a build job signed for them."""
    plain(shell)
    put(shell, {"app/main.py": code(20, ANN), "app/util.py": code(21), "docs/guide.txt": code(22)})
    assert shell["register"]()[0] == 3
    put(shell, {"app/main.py": code(20)})
    assert shell["register"]()[0] == 3
    edit(shell, lambda doc: [q.update(answer=MINE) for q in doc["questions"]])
    done, out = shell["register"]()
    assert done == 3 and "nobody has looked through these files yet" in out and "    app/util.py\n" in out
    # one about the folder is
    write_ = json.loads(shell["answers"].read_text())["questions"]
    assert [q["kind"] for q in write_ if not q["answer"]] == ["rest"]


@pytest.mark.parametrize("said", [MINE, ""])
def test_the_owners_own_at_the_place_of_a_refused_file_is_a_question(shell, registry, said):
    """The owner wrote a file of their own and put it where a refused one lay. It dropped out, no line named it, and the
    output told how to let go of it for good. ``said``: whether they had kept it by an answer, or signed for it."""
    plain(shell)
    put(shell, {"src/zip.py": code(20, BO), "draft/zip.py": code(21, ANN if said else "")})
    typed = ["", "y", "m", "n"] if said else ["", "y", "n"]
    done, out = shell["register"](typed=typed)
    assert done == 0 and "draft/zip.py" in listing(shell) and "src/zip.py" not in listing(shell)
    (shell["game"] / "draft" / "zip.py").replace(shell["game"] / "src" / "zip.py")
    asks = "You registered it before, as draft/zip.py. Now it lies where another file lay, which you had left out.\n"
    done, out = shell["register"]("--version", "2")
    assert done == 3 and "\nsrc/zip.py\n" in out and asks in out and "disclaim" not in out
    done, out = shell["register"]("--version", "2", typed=["", "y", "m", "y"] if said else ["m", "y"])
    assert "src/zip.py" in listing(shell)
    for v in "34":
        assert shell["register"]("--version", v)[0] == 0 and "src/zip.py" in listing(shell)


@pytest.mark.parametrize("key", ["q", "^C", "^K"])
def test_a_stop_keeps_what_was_said_beside_what_was_there(shell, registry, key):
    """What was said so far was kept with all that the earlier answers cover, before that was held against what the
    owner had said last. So an own file that lay where a refused one had been stood there as refused itself, and the
    next job left it out without a word."""
    plain(shell)
    put(shell, {"kit/zip.py": code(20, BO), "lib/bo.py": code(22, BO), "draft/zip.py": code(21)})
    assert shell["register"](typed=["", "y", "n"])[0] == 0 and "draft/zip.py" in listing(shell)
    (shell["game"] / "draft" / "zip.py").replace(shell["game"] / "kit" / "zip.py")
    put(shell, {"lib/bo.py": code(23, BO), "src/bo.py": code(24, BO), "x/one.py": code(30, ANN)})
    kept = json.loads(shell["answers"].read_text())
    try:
        assert "Stopped" in str(shell["register"]("--version", "2", typed=["", "y", key])[0])
    except Killed:
        pass
    doc = json.loads(shell["answers"].read_text())
    where = {p: v for q in kept["questions"] for p, v in kept["files"][q["id"]].items()}
    now = {p: (q["answer"], v) for q in doc["questions"] for p, v in doc["files"][q["id"]].items()}
    # the new version of a refused file, and one more that names the same person, are left to the next run
    assert now["lib/bo.py"] == (NOT_MINE, where["lib/bo.py"]) and "src/bo.py" not in now
    for _ in range(2):
        done, out = shell["register"]("--version", "2")
        assert done == 3 and "\nkit/zip.py\n" in out and "You registered it before, as draft/zip.py." in out
        assert "\nx/one.py\n" in out and "bo.py\n" not in out
    done, _, _ = by_file(shell, ["src/main", "src/util", "src/c.", "kit"], "--version", "2")
    assert done == 0 and listing(shell) == ["kit/zip.py", "src/c.py", "src/main.py", "src/util.py"]


def test_a_stop_keeps_the_answer_about_a_folder_whose_only_file_is_asked_about(shell, registry):
    plain(shell)
    put(shell, {"kit/one.py": code(20), "draft/own.py": code(21)})
    assert shell["register"](typed=["kit", "y"])[0] == 0 and "draft/own.py" in listing(shell)
    (shell["game"] / "draft" / "own.py").replace(shell["game"] / "kit" / "one.py")
    put(shell, {"kit/two.py": code(22), "x/ann.py": code(23, ANN)})
    assert "Stopped" in str(shell["register"]("--version", "2", typed=["", "y", "m", "q"])[0])
    done, out, asked = by_file(shell, ["src", "kit"], "--version", "2")
    assert done == 0 and asked == [["x/ann.py"]] and "covers it: kit/two.py" in out
    assert "kit/one.py" in listing(shell) and "kit/two.py" not in listing(shell)


def test_a_copy_of_a_refused_source_map_is_a_question_beside_a_new_bundle(shell, registry):
    plain(shell)
    put(shell, {"maps/vendor.js.map": code(20)})
    assert shell["register"](typed=["maps/vendor.js.map", "y"])[0] == 0 and "maps/vendor.js.map" not in listing(shell)
    put(shell, {"src/vendor.js": code(21), "src/vendor.js.map": code(20)})
    done, out = shell["register"]("--version", "2")
    assert done == 3 and "\nsrc/vendor.js.map\n    It is the same, byte for byte, as maps/vendor.js.map, which is " \
                         "not yours.\n" in out
    edit(shell, lambda doc: [q.update(answer=NOT_MINE) for q in doc["questions"]])
    for v in "23":
        assert shell["register"]("--version", v)[0] == 0
        assert "src/vendor.js" in listing(shell) and "src/vendor.js.map" not in listing(shell)


@pytest.mark.parametrize("old, new, how", [
    ("vendor-3f2a1b9c.js", ["vendor-9c8d7e6f.js"], "covered"),
    ("vendor-QKZWXYAB.js", ["vendor-5QVTNNGA.js"], "covered"),     # the first holds no digit, and could be a word
    ("vendor-5QVTNNGA.js", ["vendor-QKZWXYAB.js"], "covered"),
    ("vendor-QKZWXYAB.js", ["vendor-PLMNXCVB.js"], "asked"),       # as both of them could
    ("vendor-3f2a1b9c.js", ["vendor-9c8d7e6f.js", "vendor-3f2a1b9c.js"], "asked"),   # the old one is still there
    ("index-C4kd91Lm.js", ["index-Fr4d91Lm.js", "index-Hq7Tz4aB.js"], "asked"),      # more than one can be it
    ("theme-dark.css", ["theme-light.css"], "new"), ("image-original.png", ["image-modified.png"], "new")])
def test_the_next_build_of_a_refused_file_is_told_from_the_owners_pieces(tmp_path, old, new, how):
    """Most bundlers call all their pieces alike. One refused piece left out every new one, the owner's too. And a "not
    mine" failed where the old build still lay there, or where the hash held letters alone."""
    first = [entry(f"dist/{old}"), *OWN]
    rep, a, _ = talk(first, [])
    S.take_out(rep, a, [0], f"dist/{old}", set())
    a.path = tmp_path / "answers.json"
    a.look(rep, R.settled(rep).ours)
    a.save()
    now = [entry(f"dist/{n}") for n in new]
    rep, _ = job([*now, *OWN], tmp_path)
    fresh = [f"dist/{n}" for n in new if n != old]
    asked = sorted(p for x in rep.open for p in paths(rep, x.at))
    assert (paths(rep, rep.follow), asked) == {"covered": (fresh, []), "asked": ([], fresh), "new": ([], [])}[how]
    assert claimed(rep) == [*fresh * (how == "new"), *SRC]
    if how != "asked":
        return
    write(tmp_path, lambda doc: [q.update(answer=MINE) for q in doc["questions"] if not q["answer"]])
    for _ in range(2):   # which holds for these files, and not for the next build
        rep, _ = job([*now, *OWN], tmp_path)
        assert not rep.open and claimed(rep) == [*fresh, *SRC]
    rep, _ = job([entry(f"dist/{old.split('-')[0]}-Zw22z9aK.js"), *OWN], tmp_path)
    assert len(rep.open) == 1 and claimed(rep) == SRC


def test_a_piece_of_the_owners_that_is_called_so_too_makes_it_a_question(tmp_path):
    """The library's piece is gone, and there is one new piece. It can be the next build of the owner's own."""
    files = [entry("dist/index-C4kd91Lm.js"), entry("dist/index-BwZ3x9aK.js"), *OWN]
    rep, a, _ = talk(files, [])
    S.take_out(rep, a, [0], "dist/index-C4kd91Lm.js", set())
    a.path = tmp_path / "answers.json"
    a.look(rep, R.settled(rep).ours)
    a.save()
    kept = a.path.read_bytes()
    rep, _ = job([entry("dist/index-Xw11z9aK.js"), files[1], *OWN], tmp_path)
    assert [paths(rep, x.at) for x in rep.open] == [["dist/index-Xw11z9aK.js"]] and not rep.follow
    head, said = R.describe(rep, rep.open[0])
    assert (head, said[0]) == ("dist/index-Xw11z9aK.js", "It is called as dist/index-C4kd91Lm.js is, but for the part "
                               "that changes with each build, and that one is not yours.")
    # one that names the owner alone, and what a tool made from another file, are no question
    a.path.write_bytes(kept)
    rep, _ = job([entry("dist/index-Xw11z9aK.js", "Moon Harbor"), files[1], *OWN], tmp_path, known=["Moon Harbor"])
    assert not rep.open and "dist/index-Xw11z9aK.js" in claimed(rep)


@pytest.mark.parametrize("was, now, sha", [
    ("dist/index-BwZ3x9aK.js", "dist/index-BwZ3x9aK.js", "8b" * 32),    # it changed, and is called as it was
    ("old/index-BwZ3x9aK.js", "dist/index-BwZ3x9aK.js", "7a" * 32)])    # or it moved to that folder
def test_a_piece_that_the_owner_looked_through_is_no_next_build(tmp_path, was, now, sha):
    files = [entry("dist/index-C4kd91Lm.js"), entry(was, sha="7a" * 32), *OWN]
    rep, a, _ = talk(files, [])
    S.take_out(rep, a, [0], "dist/index-C4kd91Lm.js", set())
    a.path = tmp_path / "answers.json"
    a.look(rep, R.settled(rep).ours)
    a.save()
    rep, _ = job([entry(now, sha=sha), *OWN], tmp_path)
    assert not rep.open and not rep.follow and claimed(rep) == [now, *SRC]


def test_the_next_build_of_a_refused_source_map_stays_out_beside_its_bundle(tmp_path):
    rep, a, _ = talk([entry("dist/app-3f2a1b9c.js.map"), *OWN], [])
    S.take_out(rep, a, [0], "dist/app-3f2a1b9c.js.map", set())
    a.path = tmp_path / "answers.json"
    a.look(rep, R.settled(rep).ours)
    a.save()
    one = [entry("dist/app-9c8d7e6f.js"), entry("dist/app-9c8d7e6f.js.map")]
    rep, _ = job([*one, *OWN], tmp_path)
    assert not rep.open and claimed(rep) == ["dist/app-9c8d7e6f.js", *SRC]
    assert paths(rep, rep.follow) == ["dist/app-9c8d7e6f.js.map"]
    # with two of them, nobody can say which of them it is
    two = [entry("dist/app-5e6f7a8b.js"), entry("dist/app-5e6f7a8b.js.map")]
    rep, _ = job([*one, *two, *OWN], tmp_path)
    assert [paths(rep, x.at) for x in rep.open] == [["dist/app-5e6f7a8b.js.map"]]


def test_a_file_that_waited_and_has_its_answer_holds_up_no_new_one(shell, registry):
    """The owner left a question open with "x", and looked through the rest of the folder. The other file got its answer
    later. Yet each new file there stopped a build job, for good."""
    plain(shell)
    put(shell, {"src/z.py": code(20, BO)})
    assert shell["register"](typed=["", "y", "x", "y"])[0] == 0 and "src/z.py" not in listing(shell)
    put(shell, {"src/new.py": code(30)})
    done, out = shell["register"]("--version", "2", "--leave-out-open")   # while it waits, that is so
    assert done == 0 and "src/new.py" not in listing(shell) and "    src/new.py\n" in out or "\nsrc/new.py\n" in out
    edit(shell, lambda doc: [q.update(answer=NOT_MINE) for q in doc["questions"] if q["kind"] == "names"])
    edit(shell, lambda doc: [q.update(answer=MINE) for q in doc["questions"] if q["kind"] == "rest"])
    assert shell["register"]("--version", "2")[0] == 0 and "src/new.py" in listing(shell)
    for k in (31, 32):
        put(shell, {f"src/new{k}.py": code(k)})
        done, out = shell["register"]("--version", str(k))
        assert done == 0 and f"src/new{k}.py" in listing(shell) and f"    src/new{k}.py\n" in out


def kept_copy(tmp_path):
    """themes/dark.css is not the owner's. They were asked about its copy app/theme.css, and kept it."""
    files = [entry("themes/dark.css", "Bo Chen", sha="7a" * 32), entry("app/theme.css", "Bo Chen", sha="7a" * 32), *OWN]
    release(files, tmp_path)
    write(tmp_path, lambda doc: doc["questions"][0].update(answer=OPEN))
    job(files, tmp_path)
    write(tmp_path, lambda doc: [q.update(answer=MINE if "app/theme.css" in doc["files"][q["id"]] else NOT_MINE)
                                 for q in doc["questions"]])
    rep, _ = job(files, tmp_path)
    write(tmp_path, lambda doc: [q.update(answer=MINE) for q in doc["questions"] if not q["answer"]])
    rep, _ = job(files, tmp_path)
    assert claimed(rep) == ["app/theme.css", *SRC] and not rep.open
    return files


def test_a_copy_that_the_owner_kept_moves_with_its_answer(tmp_path):
    """The folder of the copy got another name, and the "mine" was lost."""
    files = kept_copy(tmp_path)
    moved = [files[0], {**files[1], "path": "web/theme.css"}, *OWN]
    for _ in range(2):
        rep, _ = job(moved, tmp_path)
        assert claimed(rep) == ["web/theme.css", *SRC] and not rep.open and not rep.follow
    # one more copy is left out with the refused file, and told of
    rep, _ = job([*moved, {**files[1], "path": "old/theme.css"}], tmp_path)
    assert claimed(rep) == ["web/theme.css", *SRC] and paths(rep, rep.follow) == ["old/theme.css"]


def test_open_at_one_of_two_equal_files_asks_about_it(tmp_path):
    """The other one is not the owner's, which leaves its copies out without a question. But "open" asks for one."""
    files = [entry("a/x.c", "Bo Chen", sha="7a" * 32), entry("b/x.c", "Bo Chen", sha="7a" * 32), *OWN]
    release(files, tmp_path)
    write(tmp_path, lambda doc: doc["questions"][0].update(answer=OPEN))
    job(files, tmp_path)
    write(tmp_path, lambda doc: [q.update(answer=NOT_MINE) for q in doc["questions"]])
    rep, _ = job(files, tmp_path)
    assert claimed(rep) == SRC and not rep.open
    write(tmp_path, lambda doc: [q.update(answer=OPEN) for q in doc["questions"] if "b/x.c" in doc["files"][q["id"]]])
    for _ in range(2):
        rep, _ = job(files, tmp_path)
        assert [paths(rep, x.at) for x in rep.open] == [["b/x.c"]] and claimed(rep) == SRC


def test_a_copy_of_what_is_registered_anyway_waits_for_no_look(shell, registry):
    """The owner's file changed, and a build copied it to a new folder. The copy waited for a look, and took the
    owner's own file along: with --leave-out-open, both were left out."""
    plain(shell)
    assert shell["register"](typed=["y"])[0] == 0
    put(shell, {"src/util.py": code(20), "public/util.py": code(20)})
    done, out = shell["register"]("--version", "2")
    assert done == 0 and {"src/util.py", "public/util.py"} <= set(listing(shell)) and "    public/util.py\n" in out
    # with something else in that folder, it is that one alone
    put(shell, {"src/util.py": code(21), "public/util.py": code(21), "public/web.py": code(22)})
    shell["answers"].write_text(shell["answers"].read_text())
    done, out = shell["register"]("--version", "3")
    assert done == 3 and "\npublic/web.py\n" in out and "util.py" not in out


def test_a_file_that_nobody_was_asked_about_is_not_offered_to_be_let_go(shell, registry):
    """A build job registered it, so the answers do not know it, and a computer without the lists of earlier stamps does
    not either. When it moves to a refused folder there, it is left out, and named. The output said that the owner had
    called it not theirs, and how to let go of it for good."""
    plain(shell)
    put(shell, {f"lib/{k}.py": code(20 + k, BO) for k in range(5)})
    assert shell["register"](typed=["", "y", "n"])[0] == 0
    put(shell, {"src/own.py": code(30)})
    assert shell["register"]("--version", "2")[0] == 0 and "src/own.py" in listing(shell)
    (shell["game"] / "src" / "own.py").replace(shell["game"] / "lib" / "own.py")
    for path in (shell["home"] / "reports").glob("*.files.json"):
        path.unlink()
    for version in "345":   # the output of the next release said that the owner had refused it
        done, out = shell["register"]("--version", version)
        assert done == 0 and "disclaim" not in out and "lib/own.py" not in listing(shell)
        assert "\nAn earlier stamp of yours claims 1 file that is left out now, though you were not asked, as what " \
               "you said of others covers it: lib/own.py. To say whether it is yours, write \"open\" at that answer " \
               f"in {shell['answers']}, and run this again.\n" in out
        assert last_stamp(shell, registry)["shipped"] == 5   # nor is it in the list of what is not theirs
    edit(shell, lambda doc: [q.update(answer=OPEN) for q in doc["questions"]])
    done, _, _ = by_file(shell, ["src", "lib/own"], "--version", "3")
    assert done == 0 and "lib/own.py" in listing(shell) and "lib/1.py" not in listing(shell)


def test_going_back_twice_asks_about_each_file_once(shell, registry):
    """A question was opened, and its first piece got "m" but for one file, which came next. After "b" twice, the
    closed question was there again, and one of its pieces too. What was said of that piece last was overruled without
    a word."""
    plain(shell)
    put(shell, {**{f"kit/one/{k}.py": code(20 + k, BO if not k else "") for k in range(6)},
                **{f"kit/two/{k}.py": code(30 + k) for k in range(4)}, "kit/LICENSE": b"Copyright (c) 2019 Ann Bolt\n\n"
                + b"Permission is hereby granted, free of charge, to any person obtaining a copy of this software.\n"})
    done, out = shell["register"](typed=["", "y", "o", "m", "b", "b", "n", "y"])
    assert done == 0 and out.count("\n1 of 1\nkit/ (10 files)\n") == 2 and not any(
        p.startswith("kit/") for p in listing(shell))
    asked = [x for x in out.split("\n") if x.startswith("kit/")]
    assert asked == ["kit/ (10 files)", "kit/one/ (6 files)", "kit/one/0.py", "kit/one/ (6 files)", "kit/ (10 files)"]


def test_a_file_that_waited_with_a_library_is_not_forgotten_at_a_stop(shell, registry):
    """Two files of a library came, and what lies beside them waited with them. Then the two were gone. The owner
    answered one question, and the window closed at the next."""
    plain(shell)
    put(shell, {"lib/foo/own.py": code(20)})
    assert shell["register"](typed=["y"])[0] == 0
    put(shell, {"lib/foo/a.py": code(21, BO), "lib/foo/b.py": code(22, BO), "lib/foo/plain.py": code(23)})
    assert shell["register"]("--version", "2")[0] == 3
    for path in ("a.py", "b.py"):
        (shell["game"] / "lib" / "foo" / path).unlink()
    put(shell, {"src/x.py": code(24, ANN)})
    with pytest.raises(Killed):
        shell["register"]("--version", "2", typed=["", "y", "n", "^K"])
    done, out = shell["register"]("--version", "2")
    assert done == 3 and "\nlib/foo/plain.py\n" in out and "was left out before" in out


@pytest.mark.parametrize("said", [NOT_MINE, NOT_SURE])
def test_what_is_not_the_owners_is_no_question_at_the_place_of_another_such_file(shell, registry, said):
    """An earlier stamp claims it, so it was registered once. But the owner has said since that it is not theirs."""
    plain(shell)
    put(shell, {"kit/a.py": code(20, BO), **{f"lib/{k}.py": code(21 + k, ANN) for k in range(2)},
                **{f"cy/{k}.py": code(24 + k, "# Copyright (c) 2024 Cy Diaz\n") for k in range(2)}})
    assert by_file(shell, ["src", "lib"])[0] == 0 and {"lib/0.py", "lib/1.py"} < set(listing(shell))
    edit(shell, lambda doc: [q.update(answer=said) for q in doc["questions"] if "lib/0.py" in doc["files"][q["id"]]])
    assert shell["register"]("--version", "2")[0] == 0 and listing(shell) == ["src/c.py", "src/main.py", "src/util.py"]
    (shell["game"] / "lib" / "0.py").replace(shell["game"] / "kit" / "a.py")
    done, out = shell["register"]("--version", "3")
    assert done == 0 and "kit/a.py" not in listing(shell) and "You registered it before" not in out


def test_an_answer_about_an_excluded_file_holds_where_another_pattern_fits_too(shell, registry):
    plain(shell)
    put(shell, {"tests/one.py": code(20), "tests/two.py": code(21), "demo/one.py": code(22)})
    assert shell["register"]("--exclude", "tests", "--exclude", "one.py", typed=["y"])[0] == 0
    done, _, asked = by_file(shell, ["src", "tests"], "--version", "2")
    assert done == 0 and sorted(asked) == [["demo/one.py"], ["tests/one.py", "tests/two.py"]]
    done, out = shell["register"]("--version", "3")   # by now only the other pattern leaves anything out
    assert done == 0 and "tests/one.py" in listing(shell) and "demo/one.py" not in listing(shell)


def test_a_copy_of_the_owners_file_at_a_refused_place_goes_with_the_answer_about_it(shell, registry):
    """The copy was left out before the question, as the place was refused, and stayed out after a "mine"."""
    plain(shell)
    put(shell, {"src/zip.py": code(20, BO), "draft/zip.py": code(21, ANN)})
    assert shell["register"](typed=["", "y", "m", "n"])[0] == 0 and "draft/zip.py" in listing(shell)
    (shell["game"] / "draft" / "zip.py").replace(shell["game"] / "src" / "zip.py")
    put(shell, {"out/zip.py": code(21, ANN)})
    done, out = shell["register"]("--version", "2", typed=["", "y", "m", "y"])
    assert {"src/zip.py", "out/zip.py"} < set(listing(shell)) and "Left out too" not in out


@pytest.mark.parametrize("other", ["a/gone.c", "z/gone.c"])
def test_a_copy_of_several_files_stays_out_with_any_of_them(tmp_path, other):
    """It was left out unasked with a refused file, and before that with another one. Which of the two counted hung on
    the order of a set, which differs from run to run: one build job registered, and the next one asked."""
    files = [*(entry(f"third_party/{k}.c", sha=k * 64) for k in "abc"), *OWN]
    release(files, tmp_path, {"third_party": NOT_MINE})
    files.append(entry("m/x.c", sha="a" * 64))
    rep, _ = job(files, tmp_path)
    assert [paths(rep, x.at) for x in rep.open] == [["m/x.c"]]

    def left_out(doc):
        q = next(q for q in doc["questions"] if "m/x.c" in doc["files"][q["id"]])
        assert q["why"] == ["copy: third_party/a.c"]
        q.update(answer=NOT_MINE, unasked=True, done="n", why=[*q["why"], f"copy: {other}"])
        doc["files"][q["id"]]["m/x.c"] += " 1"
    write(tmp_path, left_out)
    for _ in range(2):
        rep, _ = job(files, tmp_path)
        assert claimed(rep) == SRC and not rep.open and said_of(tmp_path)["m/x.c"] == NOT_MINE
