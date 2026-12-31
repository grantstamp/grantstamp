"""The everyday stories that have to end right before a release goes out (0.7.10), one test for each, with the real
commands. What an owner does is typed at a terminal. A build job has nobody to ask. Other tests hold to single rules.
These hold to what an owner sees, so whatever keeps the answers can be built anew behind them. Each has to end right at
a registry as it is released, and at one whose operator turned letting go of single files on."""

import json
import shutil

import pytest

import test_report
from conftest import restart
from test_answers import listing
from test_disclaim import a_week_passes, at_terminal, lister
from test_last_word import put
from test_report import MINE, NOT_MINE, THEIRS, code, last_stamp, make_client

shell = test_report.shell   # a terminal and a project: three files of the owner's, shade.py, third_party/ and a known DLL
TURNED_ON = pytest.mark.parametrize("registry", [True], ids=["letting go"], indirect=True)
OURS = ["src/c.py", "src/main.py", "src/util.py"]
BO, ANN = "# Copyright (c) 2020 Bo Chen\n", "# Copyright (c) 2019 Ann Bolt\n"


@pytest.fixture(params=[False, True], ids=["as released", "letting go"])
def registry(registry, request):
    return restart(registry, letting_go=request.param)


def first(shell):
    """The first release: no part is the owner's, no name is, and then third_party and shade.py are not."""
    done, out = shell["register"](typed=THEIRS)
    assert done == 0 and listing(shell) == OURS, out


def job(shell, version, *more):
    """A build job. Gives whether it registered, and what it printed. It stops with 3 where somebody has to answer."""
    done, out = shell["register"]("--version", version, *more)
    assert done in (0, 3) and ("NOT REGISTERED" in out) == (done == 3), out
    return done == 0, out


def write(shell, answer, about=None):
    """Somebody answers in the file: what is open there, or the entries that hold this file."""
    doc = json.loads(shell["answers"].read_text())
    some = [q for q in doc["questions"] if (about in doc["files"][q["id"]] if about else not q["answer"])]
    assert some
    for q in some:
        q["answer"] = answer
    shell["answers"].write_text(json.dumps(doc))


def move(shell, old, new):
    (shell["game"] / new).parent.mkdir(parents=True, exist_ok=True)
    (shell["game"] / old).rename(shell["game"] / new)


def test_1_a_first_release_holds_only_what_is_the_owners(shell, registry):
    done, out = shell["register"](typed=THEIRS)
    assert done == 0 and listing(shell) == OURS and last_stamp(shell, registry)["files"] == 3
    assert "third_party/ (2 files)" in out and "It names Lior Halphon." in out and "steam_api64.dll" in out


def test_2_a_release_with_changes_of_the_owners_asks_nothing(shell, registry):
    first(shell)
    put(shell, {"src/util.py": code(12), "src/c.py": code(13)})
    done, _ = job(shell, "2")
    assert done and listing(shell) == OURS


def test_3_a_new_version_of_a_library_stays_out(shell, registry):
    first(shell)
    put(shell, {"third_party/zlib.c": code(25, "/* Copyright (C) 1995-2024 Mark Adler */\n"),
                "third_party/inflate.c": code(26)})
    done, out = job(shell, "2")
    assert done and listing(shell) == OURS and "third_party/inflate.c" in out   # which nobody was asked about


def test_4_a_new_library_stops_a_build_job_until_somebody_answers(shell, registry):
    first(shell)
    put(shell, {f"vendor/bolt/{n}.py": code(k, ANN) for k, n in enumerate("abc", 30)})
    done, out = job(shell, "2")
    assert not done and "vendor/bolt/ (3 files)" in out and str(shell["answers"]) in out
    assert "\"mine\", \"not mine\" or \"not sure\"" in out and "At a terminal, the command asks the questions itself." in out
    write(shell, NOT_MINE)
    assert job(shell, "2")[0] and listing(shell) == OURS
    assert job(shell, "3")[0] and listing(shell) == OURS


def test_5_a_new_file_of_the_owners_is_named_and_a_new_folder_is_shown_once(shell, registry):
    first(shell)
    put(shell, {"src/new.py": code(40)})
    done, out = job(shell, "2")
    assert done and "    src/new.py\n" in out and listing(shell) == sorted([*OURS, "src/new.py"])
    put(shell, {"tools/pack.py": code(41)})
    done, out = job(shell, "3")
    assert not done and "nobody has looked through what is new yet" in out and "tools/pack.py" in out
    write(shell, MINE)
    assert job(shell, "3")[0] and "tools/pack.py" in listing(shell)
    put(shell, {"tools/sign.py": code(42)})
    done, out = job(shell, "4")
    assert done and "    tools/sign.py\n" in out and "tools/sign.py" in listing(shell)


def test_6_an_add_on_of_the_owners_beside_those_of_others_is_asked_about(shell, registry):
    put(shell, {"addons/talk/a.gd": code(50, BO), "addons/talk/b.gd": code(51, BO), "addons/cam/a.gd": code(52, ANN),
                "addons/cam/b.gd": code(53, ANN)})
    done, out = shell["register"](typed=["", "", "n", "n", "n"])
    assert done == 0 and "addons/ (4 files)" in out and listing(shell) == OURS
    put(shell, {"addons/moon/a.gd": code(54), "addons/moon/b.gd": code(55)})
    done, out = job(shell, "2")
    assert not done and "addons/moon/ (2 files)" in out
    write(shell, MINE)
    for version in "23":
        assert job(shell, version)[0] and listing(shell) == sorted([*OURS, "addons/moon/a.gd", "addons/moon/b.gd"])


def test_7_a_refused_file_stays_out_wherever_it_lies(shell, registry):
    first(shell)
    put(shell, {"dist/shade.py": (shell["game"] / "src/shade.py").read_bytes()})
    done, out = job(shell, "2")
    assert done and listing(shell) == OURS and "dist/shade.py" in out
    move(shell, "src/shade.py", "core/light.py")
    (shell["game"] / "dist/shade.py").unlink()
    done, out = job(shell, "3")
    assert done and listing(shell) == OURS and "core/light.py" in out


def test_8_the_owners_files_stay_claimed_under_other_names(shell, registry):
    first(shell)
    move(shell, "src/util.py", "core/helpers.py")
    move(shell, "src/c.py", "src/colours.py")
    for version in "23":
        done, out = job(shell, version)
        assert done and listing(shell) == ["core/helpers.py", "src/colours.py", "src/main.py"], out


def test_9_an_owner_can_change_their_mind_in_the_file(shell, registry):
    first(shell)
    for answer, more in ((MINE, ["src/shade.py"]), (NOT_MINE, []), (MINE, ["src/shade.py"])):
        write(shell, answer, about="src/shade.py")
        for version in "23":
            assert job(shell, version)[0] and listing(shell) == sorted([*OURS, *more])


def test_10_a_window_that_closes_signs_nothing_and_loses_no_answer(shell, registry):
    done, out = shell["run"]("register", str(shell["game"]), "--title", "Moonrise", typed=["", "", "n"])
    assert "Stopped. Nothing was registered." in done and shell["last"] == []
    done, out = shell["register"](typed=["n"])   # only what is left is asked
    assert done == 0 and "third_party/ (2 files)" not in out and "It names Lior Halphon." in out
    assert listing(shell) == OURS


def test_11_a_build_job_on_another_computer_comes_to_the_same(shell, registry, tmp_path):
    first(shell)
    there = tmp_path / "ci" / "game"
    shutil.copytree(shell["game"], there)
    shutil.copy(shell["answers"], there.parent / "game.grantstamp-answers.json")
    for some in (shell["home"] / "reports").iterdir():   # that one has no lists of earlier stamps
        some.unlink()
    done, out = shell["run"]("register", str(there), "--title", "Moonrise", "--version", "2")
    assert done == 0 and listing(shell) == OURS, out


@TURNED_ON
def test_12_an_earlier_stamp_lets_go_of_what_the_owner_says_is_not_theirs(shell, registry):
    first(shell)
    earlier, c = shell["last"][-1], make_client(registry)
    # at the last question they type the name of a file that they had taken for their own
    done, out = shell["register"]("--version", "2", typed=["src/util.py", "y", "y"], last="y")
    assert done == 0 and listing(shell) == ["src/c.py", "src/main.py"]
    assert "Earlier stamps of yours still claim 1 file that you say is not yours" in out and "src/util.py" in out
    assert c.stamp(earlier)["disclaimed"] == 1 and c.stamp(shell["last"][-1])["disclaimed"] == 0
    # nothing finds it any more, and the next release leaves it out without a question
    assert job(shell, "3")[0] and listing(shell) == ["src/c.py", "src/main.py"]


@TURNED_ON
def test_13_what_another_owner_says_is_a_question_and_takes_nothing(shell, registry):
    first(shell)
    sid, c = shell["last"][-1], make_client(registry)
    lister(registry, shell, "src/util.py")   # they ship it, and say that it is not theirs. A week passes
    assert c.stamp(sid)["disclaimed"] == 0
    done, out = at_terminal(shell, typed=["y"])   # "Is it yours?"
    assert done == 0 and "src/util.py" in out and "Ships It" not in out and c.stamp(sid)["disclaimed"] == 0
    a_week_passes(registry)
    assert c.stamp(sid)["disclaimed"] == 0
    # they look again, and name it themselves. Only a yes to the page that shows the file and the stamp signs it away
    done, out = at_terminal(shell, "src/util.py", typed=["n"])
    assert "Nothing was signed." in out and c.stamp(sid)["disclaimed"] == 0
    done, out = at_terminal(shell, "src/util.py", typed=["y"])
    assert done == 0 and "Moonrise" in out and "That is for good there." in out and c.stamp(sid)["disclaimed"] == 1
