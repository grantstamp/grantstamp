"""0.7.9: the report that an owner reads before registering, and the owner's answers. Nothing is answered beforehand, an
open question stops the registration before anything is sent, and only what is the owner's is registered."""

import io
import json
import os
import random
import re
import sys
import zipfile

import pytest

from conftest import make_client
from grantstamp import report as R
from grantstamp import settle as S
from grantstamp.client import RegistryError, private_bundle, registration_bundle
from grantstamp.crypto import generate_key
from grantstamp.fingerprint import REF_CAP, Options, fingerprint
from grantstamp.fingerprint.bundle import entry_from_bytes

MINE, NOT_MINE, NOT_SURE = R.MINE, R.NOT_MINE, R.NOT_SURE


def under(folder, *names, files):
    """These files, with a licence in a folder above them that names someone."""
    licence = {"of": folder, "names": list(names), "in": "LICENSE"}
    return [{**e, "local": {**e.get("local", {}), "licence": licence}} for e in files]


def entry(path, *names, size=4096, sha=None, kind="text", **local):
    local = {**({"names": list(names)} if names else {}), **local}
    return {
        "path": path,
        "size": size,
        "kind": kind,
        "sha256": sha or R.sha256_hex(os.fsencode(path)),
        **({"local": local} if local else {}),
    }


def lines(rep):
    return [(x.kind, x.what, [rep.files[i]["path"] for i in x.at], x.answer) for x in rep.lines]


def paths(rep, places):
    return [rep.files[i]["path"] for i in places]


# ---------------------------------------------------------------- the questions
def test_files_are_grouped_by_what_points_at_them():
    files = [
        entry("src/main.py", "Moon Harbor"),
        entry("src/a.py"),
        entry("src/shade.glsl", "Lior Halphon"),
        entry("src/deep/scale.glsl", "LIOR HALPHON"),
        entry("src/deep/b.py"),
        entry("src/deep/c.py"),
        entry("src/d.py"),
        entry("third_party/zlib/inflate.c", "Mark Adler"),
        entry("third_party/zlib/Makefile"),
        entry("locales/de.pak"),
        entry("bin/old.dll", old_signer="Starfall Studio, Inc."),
        entry("small.txt", size=R.SMALL - 1),
        entry("vendor/tiny.h", size=R.SMALL - 1),
        entry("poem.txt", "Ann Bolt", size=R.SMALL - 1),
    ]
    rep = R.make(files, ["Moon Harbor Inc."])
    assert [x[:3] for x in lines(rep)] == [
        ("folder", "third_party/zlib", ["third_party/zlib/inflate.c", "third_party/zlib/Makefile"]),
        ("names", rep.lines[1].what, ["src/shade.glsl", "src/deep/scale.glsl"]),  # one name in two spellings
        ("engine", "Chromium", ["locales/de.pak"]),
        # a check finds next to no file under 128 bytes. So one is asked about only when it names someone
        ("names", "Ann Bolt", ["poem.txt"]),
        ("signer", "Starfall Studio, Inc.", ["bin/old.dll"]),
    ]
    assert rep.lines[1].what.casefold() == "lior halphon" and all(x.answer is None for x in rep.lines)
    assert len(rep.names) == 4 and len(R.make(files).lines) == 6  # nobody said who they are
    assert R.describe(rep, rep.lines[2]) == ("locales/de.pak", ["It has the name of a part of Chromium."])


def test_a_folder_is_one_question_when_most_of_its_files_point_elsewhere():
    stb = [entry(f"lib/stb/{n}.h", "Sean Barrett") for n in "abcdefgh"] + [
        entry("lib/stb/notes.txt"),
        entry("lib/stb/ours.h", "Moon Harbor"),
    ]
    files = [entry(f"lib/{n}.c") for n in "xyz"] + stb
    rep = R.make(files, ["Moon Harbor"])
    # 8 of its 9 files but the one that names the owner, which stays theirs whatever is said of the folder
    assert lines(rep) == [("folder", "lib/stb", [f"lib/stb/{n}.h" for n in "abcdefgh"] + ["lib/stb/notes.txt"], None)]
    assert R.describe(rep, rep.lines[0]) == (
        "lib/stb/ (9 of its 10 files)",
        ["8 of them name Sean Barrett (8).",
         "One of them names nobody, and only lies beside the others. Open the question to answer about it by itself."],
    )
    few = [entry(f"lib/stb/{n}.h", *(["Sean Barrett"] if n in "abcd" else [])) for n in "abcdefgh"]
    assert lines(R.make(few))[0][0] == "names"  # half of them make no folder


def test_a_file_that_names_the_owner_beside_others_is_asked_about_and_says_so():
    files = [
        entry("a.c", "Ann Bolt", "Moon Harbor"),
        entry("b.c", "Moon Harbor and Ann Bolt"),
        entry("c.c", "Ann Bolt"),
        entry("d.c", "Moon Harbor"),
    ]
    rep = R.make(files, ["Moon Harbor"])
    assert lines(rep) == [("names", "Ann Bolt", ["a.c", "c.c"], None),
                          ("names", "Moon Harbor and Ann Bolt", ["b.c"], None)]
    changed = "is yours if it only mentions them. If you changed what they wrote, it is not yours alone."
    assert R.describe(rep, rep.lines[0])[1] == [
        "They name Ann Bolt (2).", f"One of them names you too. A file {changed}"]
    changed = "It " + changed
    assert R.describe(rep, rep.lines[1])[1] == ["It names Moon Harbor and Ann Bolt.", f"It names you too. {changed}"]
    alone = R.make(files[:1], ["Moon Harbor"])
    assert R.describe(alone, alone.lines[0]) == ("a.c", ["It names Ann Bolt.", f"It names you too. {changed}"])
    # one word can be a first name that others have too, so it counts alone, and not inside a longer name
    files = [entry("a.c", "Michael"), entry("b.c", "Michael Niedermayer")]
    assert lines(R.make(files, ["Michael"])) == [("names", "Michael Niedermayer", ["b.c"], None)]
    # in a folder for other people's code, a file that names the owner may still be someone else's
    rep = R.make([entry("vendor/a.c", "Moon Harbor"), entry("vendor/b.c")], ["Moon Harbor"])
    assert [x[2] for x in lines(rep)] == [["vendor/a.c", "vendor/b.c"]]


def test_a_longer_name_that_holds_the_owners_is_another_name():
    """It was taken for the owner's, even after "not mine" for it, and counted as one that the owner chose."""
    files = [entry("a/1.py", "Red Fox"), entry("lib/band.py", "Red Fox Entertainment Asia"),
             entry("b/7.py", "Kim Dahl"), entry("c.py")]
    rep, a, shown = talk(files, ["2", "y", "n", "n"])
    assert a.names == {"Kim Dahl": NOT_MINE, "Red Fox": MINE, "Red Fox Entertainment Asia": NOT_MINE}
    assert claimed(rep) == ["a/1.py", "c.py"] and "It names Red Fox Entertainment Asia.\n    It names you too." in shown
    said = R.document(rep, a, "")
    assert said["names"] == a.names and R.summary(said)["names"] == 1
    # an account's name counts so too. A licence that names the owner beside others is the project's own
    rep = R.make([entry("x.c", "Starfall Studio and Acme Corp"), entry("y.c", "starfall studio, inc."),
                  entry("z.c", licence={"of": "", "names": ["Starfall Studio and Acme Corp"]})], ["Starfall Studio"])
    assert lines(rep) == [("names", "Starfall Studio and Acme Corp", ["x.c"], None)]


def test_files_that_others_signed_get_no_question_and_neither_do_well_known_parts():
    files = [entry("x.dll", "Microsoft Corporation"), entry("y.dll", "Ann Bolt")]
    rep = R.make(files, signed={"Microsoft Corporation": [0]}, parts=["SDL2.dll"])
    assert lines(rep) == [("names", "Ann Bolt", ["y.dll"], None)] and "Microsoft Corporation" not in rep.names
    assert S.left_out(rep, R.Answers()) == [
        "1 file signed by Microsoft Corporation, with a key that you have not proven",
        "1 file with the name of a well-known part: SDL2.dll",
    ]


def test_a_package_and_what_is_in_it_are_one_question_and_so_are_the_packages_beside_it():
    def wheel(name):
        box = f"tools/{name}-1.0.whl"
        return [entry(box), entry(f"{box}!/{name}.py", "Benjamin Peterson"), entry(f"{box}!/METADATA")]

    others = [entry("src/a.py"), entry("tools/run.py"), entry("tools/x.py"), entry("tools/y.py")]
    six = wheel("six")
    rep = R.make([*others, *six])
    assert [x[:3] for x in lines(rep)] == [("package", "tools", [e["path"] for e in six])] and not rep.lines[0].wide
    head, said = R.describe(rep, rep.lines[0])
    assert head == "tools/six-1.0.whl (3 files)" and said == [
        "One of them names Benjamin Peterson (1).",
        "They are in a package.",
    ]
    rep = R.make([*others, *wheel("attrs"), *six])
    assert len(rep.lines) == 1 and rep.lines[0].wide
    head, said = R.describe(rep, rep.lines[0])
    assert head == "tools/ (6 files, 2 packages)"
    assert said[1] == "They are in packages, such as tools/attrs-1.0.whl, tools/six-1.0.whl."
    assert [(x.kind, x.what, len(x.at)) for x in R.split(rep, rep.lines[0])] == [
        ("folder", "tools/attrs-1.0.whl!", 3),
        ("folder", "tools/six-1.0.whl!", 3),
    ]
    # an archive that says what it holds is no package, and neither is the project itself
    plain = [entry("art.zip"), entry("art.zip!/a.txt"), entry("art.zip!/b.txt"), entry("own.py")]
    assert R.make(plain).lines == []
    whole = [entry("game-1.0.whl"), entry("game-1.0.whl!/game.py"), entry("game-1.0.whl!/METADATA")]
    rep = R.make(whole)
    assert rep.lines == [] and rep.root == "game-1.0.whl"
    # its files go by their paths in it, which the next version has too
    assert [e["path"] for e in rep.files] == claimed(rep) == ["game-1.0.whl!", "game.py", "METADATA"]


def test_a_question_about_a_package_opens_down_to_its_files(tmp_path):
    """A project's own wheel can hold one file that somebody else made. "open" in the answers file came back as the same
    question at every run, since the folders in a package were opened no further than the first."""
    box = "dist/mytool-1.0.whl"
    files = [entry("src/a.py"), entry(box), *(entry(f"{box}!/{p}") for p in (
        "mytool/core.py", "mytool/net/hash.py", "mytool/net/http.py", "mytool-1.0.dist-info/METADATA"))]
    rep = R.make(files)
    [whole] = rep.lines
    top = R.split(rep, whole)
    assert [(x.what, len(x.at)) for x in top] == [(f"{box}!/mytool", 3), (box, 1), (f"{box}!/mytool-1.0.dist-info", 1)]
    assert R.describe(rep, top[0])[0] == f"{box}!/mytool/ (3 files)"
    inner = R.split(rep, top[0])
    assert [(x.what, len(x.at)) for x in inner] == [(f"{box}!/mytool/net", 2), (f"{box}!/mytool/core.py", 1)]
    assert [x.what for x in R.split(rep, inner[0])] == [f"{box}!/mytool/net/{n}.py" for n in ("hash", "http")]
    # and so in the file, at one run after the other
    answers = tmp_path / "answers.json"
    for n in (1, 3, 4, 5):
        a = R.Answers.load(answers)
        rep = R.make(files)
        a.apply(rep, unsure=True)
        a.keep(rep)
        a.save()
        assert len(rep.open) == n
        doc = json.loads(answers.read_text())
        for q in doc["questions"]:
            q["answer"] = "open"
        answers.write_text(json.dumps(doc))


def test_the_package_of_a_tool_is_one_question_with_its_other_files(tmp_path):
    jar = "gradle/wrapper/gradle-wrapper.jar"
    tool = [entry(jar), entry(f"{jar}!/org/gradle/A.class"), entry(f"{jar}!/META-INF/x"), entry("gradlew")]
    own = [entry(f"src/{n}.java") for n in "abcdef"]
    rep = R.make([*tool, *own])
    assert [x[:3] for x in lines(rep)] == [("engine", "Gradle", [e["path"] for e in tool])]
    assert R.describe(rep, rep.lines[0])[1][0] == "They have the names of parts of Gradle."
    release([*tool, *own], tmp_path, {"Gradle": NOT_MINE})
    rep, _ = release([*tool, entry(f"{jar}!/org/gradle/B.class"), *own], tmp_path)  # its next version
    assert not rep.open and len(rep.follow) == 1


def test_a_stamp_says_how_many_names_the_owner_took_as_theirs():
    """A name that is said to be the owner's settles its files without a question. So the stamp tells of it."""
    files = [entry(f"{who}.c", who) for who in ("Google", "Moon Harbor Games", "Bo Chen", "Cy Diaz")]
    a = R.Answers(names={"Google": MINE, "Bo Chen": NOT_MINE}, known=["Moon Harbor Games"])
    rep = R.make(files, a.ours)
    rep.lines[0].answer = NOT_MINE
    doc = R.document(rep, a, "sha256:0")
    assert doc["names"] == {"Bo Chen": NOT_MINE, "Cy Diaz": "", "Google": MINE, "Moon Harbor Games": MINE}
    assert R.summary(doc) == {
        "digest": "sha256:" + R.sha256_hex(R.as_kept(doc)),
        "questions": 1,
        "open": 1,
        "mine": {},
        "names": 1,
    }
    # with a salt in it, two reports that say the same have two digests, so nobody can test a guess at what it says
    assert R.summary(doc)["digest"] != R.summary(R.document(rep, a, "sha256:0"))["digest"]


def test_the_nearest_licence_points_at_files_that_name_nobody():
    top = under(
        "", "Moon Harbor", files=[entry("main.py"), entry("a.py"), entry("b.py"), entry("shade.glsl", "Lior Halphon")]
    )
    gut = under(
        "addons/gut",
        "Tom Wesley",
        files=[entry("addons/gut/gut.gd"), entry("addons/gut/x.gd"), entry("addons/gut/ours.gd", "Moon Harbor")],
    )
    rep = R.make(top + gut, ["Moon Harbor"])
    assert [x[:3] for x in lines(rep)] == [
        ("folder", "addons/gut", ["addons/gut/gut.gd", "addons/gut/x.gd"]),
        ("names", "Lior Halphon", ["shade.glsl"]),
    ]
    assert R.describe(rep, rep.lines[0]) == (
        "addons/gut/ (2 of its 3 files)",
        ["The licence nearest to them is addons/gut/LICENSE, which names Tom Wesley."],
    )
    assert list(rep.names) == ["Moon Harbor", "Tom Wesley", "Lior Halphon"]
    # nobody has said who the owner is: the project's own licence names someone, and that is one question
    rep = R.make(top[:3] + [entry("c.py", "Moon Harbor")])
    assert [x[:3] for x in lines(rep)] == [("folder", "", ["main.py", "a.py", "b.py", "c.py"])]
    assert R.describe(rep, rep.lines[0])[0] == "The whole project (4 files)"
    _, a, shown = talk(rep.files, ["1", "y"])
    assert "4 files   named in LICENSE\n" in shown and a.names == {"Moon Harbor": MINE}


def test_a_font_that_cannot_be_read_takes_the_names_of_its_twin():
    files = [
        entry("f/Roboto.ttf", "Google", kind="binary"),
        entry("f/roboto.woff2", font="WOFF 2", kind="binary"),
        entry("g/Own.woff2", font="WOFF 2", kind="binary"),
        entry("g/a.css"),
        entry("g/b.css"),
    ]
    rep = R.make(files)
    assert lines(rep) == [
        ("folder", "f", ["f/Roboto.ttf", "f/roboto.woff2"], None),
        ("font", "", ["g/Own.woff2"], None),
    ]
    assert R.describe(rep, rep.lines[0])[1] == ["They name Google (2)."]
    assert R.describe(rep, rep.lines[1]) == ("g/Own.woff2", ["It is a font whose maker cannot be read here."])


def test_a_question_opens_into_smaller_ones():
    files = [
        entry("vendor/a/1.c", "Ann Bolt"),
        entry("vendor/a/2.c"),
        entry("vendor/b/1.c"),
        entry("vendor/top.c", "Bo Chen"),
        entry("vendor/plain1.c"),
        entry("src/main.c"),
    ]
    rep = R.make(files)
    line = rep.lines[0]
    assert (line.kind, line.what, len(line.at)) == ("folder", "vendor", 5)
    got = R.split(rep, line)
    assert [(x.kind, x.what, len(x.at), x.wide) for x in got] == [
        ("folder", "vendor/a", 2, True),
        ("names", "Bo Chen", 1, False),
        ("folder", "vendor/b", 1, False),
        ("files", "vendor/plain1.c", 1, False),
    ]
    assert sorted(i for x in got for i in x.at) == sorted(line.at)  # nothing is lost
    # those that name one person are one piece, and the file beside them another. Opened again, it is each by itself
    side = R.make([entry(f"stb/{n}.h", *(["Sean Barrett"] if n != "z" else [])) for n in "abcdez"])
    opened = R.split(side, side.lines[0])
    assert [(x.kind, x.what, len(x.at), x.wide) for x in opened] == [
        ("names", "Sean Barrett", 5, True), ("files", "stb/*", 1, False)]
    assert [(x.kind, x.what) for x in R.split(side, opened[0])] == [("files", f"stb/{n}.h") for n in "abcde"]


# ---------------------------------------------------------------- the answers, from one release to the next
def release(files, tmp_path, said=None, ours=(), unsure=False, **more):
    """One release: the report with the answers from before, and then those given now, by what each question is about.
    Returns the report, and what it said before the new answers."""
    a = R.Answers.load(tmp_path / "answers.json")
    a.names.update({n: MINE for n in ours})
    rep = R.make(files, a.ours, **more)
    a.apply(rep, unsure=unsure)
    before = [(x.what, x.answer) for x in rep.lines]
    for x in rep.lines:
        x.answer = x.answer or (said or {}).get(x.what)
    rep.lines += a.more(rep)
    a.keep(rep)
    a.save()
    return rep, before


def claimed(rep):
    return paths(rep, R.settled(rep).ours)


def test_the_next_release_asks_only_about_what_is_new(tmp_path):
    one = [
        entry("src/shade.glsl", "Lior Halphon"),
        entry("vendor/zlib/a.c", "Mark Adler"),
        entry("vendor/zlib/b.c"),
        entry("ext.c", "Bo Chen"),
        entry("own.c"),
        entry("own2.c"),
    ]
    _, before = release(one, tmp_path, {"Lior Halphon": MINE, "vendor/zlib": NOT_MINE, "Bo Chen": NOT_SURE})
    assert all(said is None for _, said in before) and len(before) == 3
    # the same files, and one with new bytes at its old place: only what the owner was not sure of is asked again
    two = [entry("src/shade.glsl", "Lior Halphon", sha="1" * 64), *one[1:]]
    rep, before = release(two, tmp_path)
    assert dict(before) == {"Bo Chen": None, "Lior Halphon": MINE, "vendor/zlib": NOT_MINE} and not rep.follow
    # moved, with its bytes: the answer goes along
    rep, before = release([entry("gfx/s.glsl", "Lior Halphon", sha="1" * 64)], tmp_path)
    assert before == [("Lior Halphon", MINE)] and claimed(rep) == ["gfx/s.glsl"]


def test_mine_never_reaches_further_than_the_files_it_was_given_for(tmp_path):
    own = [entry("own1.c"), entry("own2.c")]
    release([entry("a.c", "Bo Chen"), *own], tmp_path, {"Bo Chen": MINE})
    rep, before = release([entry("a.c", "Bo Chen"), entry("b.c", "Bo Chen"), *own], tmp_path)
    assert sorted(before, key=str) == [("Bo Chen", MINE), ("Bo Chen", None)]  # the new file is asked about, alone
    assert claimed(rep) == ["a.c", "own1.c", "own2.c"]
    # and it ends when something new points at the same file
    rep, before = release([entry("a.c", "Bo Chen", "Ann Bolt"), *own], tmp_path)
    assert [said for _, said in before] == [None] and claimed(rep) == ["own1.c", "own2.c"]


def test_mine_of_a_folder_covers_no_new_file_there(tmp_path):
    """One that said nothing was taken for the owner's, and nobody was told, though it came with somebody's library."""
    one = [entry(f"gui/{n}.c", "Bo Chen") for n in "abcd"] + [entry("own1.c"), entry("own2.c")]
    release(one, tmp_path, {"gui": MINE})
    two = [*one, entry("gui/e.c"), entry("gui/f.c", "Cy Diaz"), entry("gui/g.c", "Bo Chen")]
    rep, before = release(two, tmp_path)
    assert [x for x in before if x[1] is None] == [("gui", None)]
    assert paths(rep, rep.open[0].at) == ["gui/e.c", "gui/f.c", "gui/g.c"]
    assert claimed(rep) == [e["path"] for e in one]


def test_mine_of_a_folder_is_no_answer_about_a_file_that_was_asked_about_by_itself(tmp_path):
    files = [entry(f"gui/{n}.c", "Bo Chen") for n in "abcd"] + [entry("own1.c"), entry("own2.c")]
    release(files, tmp_path, {"gui": MINE})
    odd = entry("gui/a.c", "Bo Chen", "Cy Diaz")  # it names someone new, and nobody says whose it is
    release([odd, *files[1:]], tmp_path)
    rep, _ = release([entry("gui/a.c", sha="4" * 64), *files[1:]], tmp_path)  # now it says nothing at all
    assert [x[2] for x in lines(rep) if x[3] is None] == [["gui/a.c"]] and "gui/a.c" not in claimed(rep)


def test_not_mine_reaches_new_files_of_the_same_kind_and_they_are_shown(tmp_path):
    one = [
        entry("vendor/a.c"),
        entry("vendor/b.c"),
        entry("locales/de.pak"),
        entry("locales/es.pak"),
        entry("src/s.c", "Bo Chen"),
        entry("src/t.c", "Bo Chen"),
        *(entry(f"src/own{i}.c") for i in range(4)),
    ]
    release(one, tmp_path, {"vendor": NOT_MINE, "locales": NOT_MINE, "Bo Chen": NOT_MINE})
    two = [
        *one,
        entry("vendor/deep/c.c", "Someone New"),
        entry("vendor/plain.c"),
        entry("locales/fr.pak"),
        entry("lib/t.c", "bo chen"),
        entry("lib/both.c", "Bo Chen", "Cy Diaz"),
        *(entry(f"lib/own{i}.c") for i in range(8)),
    ]
    rep, before = release(two, tmp_path)
    assert set(paths(rep, rep.follow)) == {"vendor/deep/c.c", "vendor/plain.c", "locales/fr.pak", "lib/t.c"}
    assert [x[2] for x in lines(rep) if x[3] is None] == [["lib/both.c"]]  # it names someone else too: asked
    text = S.left_out(rep, R.Answers())[0]
    assert text.startswith("4 files that you were not asked about, as ") and "vendor/deep/c.c" in text
    # shown until a release is signed, and then they are no longer new
    rep, _ = release(two, tmp_path)
    assert set(paths(rep, rep.follow)) == {"vendor/deep/c.c", "vendor/plain.c", "locales/fr.pak", "lib/t.c"}
    R.Answers.load(tmp_path / "answers.json").told(rep)
    rep, _ = release(two, tmp_path)
    assert not rep.follow and not set(claimed(rep)) & {"vendor/deep/c.c", "vendor/plain.c", "locales/fr.pak", "lib/t.c"}


def test_not_mine_follows_the_bytes_of_a_file_that_moved(tmp_path):
    one = [entry("vendor/a.c"), entry("vendor/b.c"), entry("own.c")]
    release(one, tmp_path, {"vendor": NOT_MINE})
    rep, before = release([entry("src/copy.c", "Someone Else", sha=one[0]["sha256"]), one[2]], tmp_path)
    assert before == [("vendor", NOT_MINE)] and claimed(rep) == ["own.c"] and paths(rep, rep.follow) == ["src/copy.c"]


def test_a_file_of_the_owners_that_moves_into_a_folder_that_is_not_theirs_stays_theirs(tmp_path):
    gui = [entry(f"gui/{n}.c", "Bo Chen") for n in "abcd"]
    was = entry("src/x.c", "Cy Diaz")
    release([*gui, was, entry("own1.c"), entry("own2.c")], tmp_path, {"gui": NOT_MINE, "Cy Diaz": MINE})
    # its old place holds a new version, so the first time is the last that it can be known by its hash
    new = entry("src/x.c", "Cy Diaz", sha="6" * 64)
    now = [gui[0], entry("gui/x.c", sha=was["sha256"]), new, entry("own1.c"), entry("own2.c")]
    for _ in range(2):
        assert "gui/x.c" in claimed(release(now, tmp_path)[0])


def test_an_answer_about_one_file_or_a_part_covers_nothing_else(tmp_path):
    one = [entry("ext.c", "Bo Chen"), entry("own.c"), entry("own2.c"), entry("own3.c")]
    release(one, tmp_path, {"Bo Chen": NOT_MINE})  # one file, shown by its path
    rep, before = release([*one, entry("new.c", "Bo Chen")], tmp_path)
    assert [x[2] for x in lines(rep) if x[3] is None] == [["new.c"]] and not rep.follow
    # a folder of which a part is the owner's: "not mine" about what is left holds for that alone
    lib = [entry(f"lib/{n}.c", "Ann Bolt") for n in "abcde"] + one
    a = R.Answers.load(tmp_path / "answers.json")
    said = {"lib/a.c": (lib[0]["sha256"][:16], frozenset(["names: ann bolt"]))}
    a.kept.append(R.Kept("files", "lib/a.c", MINE, False, said))
    a.save()
    release([*lib, entry("new.c", "Bo Chen")], tmp_path, {"lib": NOT_MINE, "Bo Chen": MINE})
    rep, before = release([*lib, entry("lib/f.c"), entry("lib/g.c", "Ann Bolt")], tmp_path)
    assert [x[2] for x in lines(rep) if x[3] is None] == [["lib/f.c", "lib/g.c"]] and not rep.follow
    assert "lib/a.c" in claimed(rep) and "lib/b.c" not in claimed(rep)


def test_not_mine_of_the_whole_project_covers_no_new_file(tmp_path):
    files = under("", "Bo Chen", files=[entry("a.c"), entry("b.c"), entry("c.c")])
    release(files, tmp_path, {"": NOT_MINE})
    rep, before = release([*files, entry("own.c")], tmp_path)
    assert not rep.follow and before == [("", NOT_MINE)] and claimed(rep) == ["own.c"]


@pytest.mark.parametrize("answer", [NOT_MINE, NOT_SURE, None])
def test_a_file_that_was_not_claimed_is_never_claimed_without_a_word(tmp_path, answer):
    """Its next version says nothing of whose it is, as when its copyright line is gone."""
    files = [entry("a.c", "Bo Chen"), entry("b.c"), entry("lib/tiny.c", "Bo Chen", size=10, sha="0" * 64)]
    release(files, tmp_path, {"Bo Chen": answer})
    two = [entry("a.c", sha="2" * 64), entry("b.c"), entry("own/tiny.c", size=10, sha="0" * 64)]
    rep, _ = release(two, tmp_path)
    assert claimed(rep) == ["b.c", "own/tiny.c"]
    # small files are the same in unrelated folders, such as empty ones, so what was said of one stays with its path
    assert [x[2] for x in lines(rep)] == [["a.c"]] and rep.lines[0].answer == (NOT_MINE if answer == NOT_MINE else None)
    if answer != NOT_MINE:
        assert R.describe(rep, rep.lines[0])[1] == ["It was asked about before, and " + (
            "has no answer yet." if answer is None else "you were not sure."), "No copyright holder was found in it."]


def test_a_copy_of_a_file_that_is_not_the_owners_is_asked_about(tmp_path):
    """As a library that a build copies into another folder, or a file of the owner's that a vendored library holds."""
    lib = [entry("vendor/zlib/z.c", "Mark Adler"), entry("vendor/zlib/y.c")]
    copy = entry("build/z.c", sha=lib[0]["sha256"])
    small = [entry("vendor/zlib/s.c", size=20, sha="3" * 64), entry("build/s.c", size=20, sha="3" * 64)]
    files = [*lib, copy, *small, entry("own.c")]
    a = R.Answers()
    rep = R.make(files)
    a.apply(rep)
    assert a.more(rep) == []  # nothing is known of the library yet
    rep.lines[0].answer = NOT_MINE
    more = a.more(rep)
    assert [(x.kind, x.what, paths(rep, x.at)) for x in more] == [("copy", "vendor/zlib/z.c", ["build/z.c"])]
    assert R.describe(rep, more[0]) == (
        "build/z.c",
        ["It is the same, byte for byte, as vendor/zlib/z.c, which is not yours."],
    )
    # the owner made it, and the library ships it. Said once, it holds, and its bytes are claimed and not listed
    more[0].answer = MINE
    rep.lines += more
    assert claimed(rep) == ["build/z.c", "build/s.c", "own.c"]
    stand = R.settled(rep)
    listed = R.shipped([files[i] for i in stand.ours], [files[i] for i in stand.theirs])
    assert listed == [lib[1]["sha256"]]
    a.path = tmp_path / "answers.json"
    a.keep(rep)
    a.save()
    rep, _ = release(files, tmp_path)
    assert "build/z.c" in claimed(rep) and not rep.open
    assert claimed(release([*files, entry("dist/z.c", sha=lib[0]["sha256"])], tmp_path)[0])[0] == "build/z.c"


def test_a_copy_that_is_the_owners_is_asked_about_once_though_it_names_someone(tmp_path):
    files = [entry("vendor/z/z.c", "Bo Chen"), entry("vendor/z/y.c"), *(entry(f"own{i}.c") for i in range(3))]
    files += [entry("src/z.c", "Bo Chen", sha=files[0]["sha256"])]
    release(files, tmp_path, {"vendor/z": NOT_MINE, "Bo Chen": MINE})
    a = R.Answers.load(tmp_path / "answers.json")
    for x in a.kept:
        x.answer = x.answer or MINE  # the question about the copy
    a.save()
    for _ in range(2):
        rep, _ = release(files, tmp_path)
        assert not rep.open and "src/z.c" in claimed(rep)


def test_answers_about_files_that_are_not_in_a_release_are_kept(tmp_path, monkeypatch):
    release([entry("tools/dbg.c", "Bo Chen"), entry("a.c")], tmp_path, {"Bo Chen": MINE})
    release([entry("a.c")], tmp_path)
    _, before = release([entry("tools/dbg.c", "Bo Chen"), entry("a.c")], tmp_path)
    assert before == [("Bo Chen", MINE)]
    monkeypatch.setattr(R, "GONE_KEPT", 3)  # a folder whose name changes with each version leaves many of them
    for v in range(4):
        files = [entry(f"game-{v}/{n}.c", "Ann Bolt") for n in "ab"] + [entry("a.c")]
        release(files, tmp_path, {f"game-{v}": NOT_MINE})
    kept = R.Answers.load(tmp_path / "answers.json").kept
    assert sum(len(x.files) for x in kept) == 5 and any("game-3/a.c" in x.files for x in kept)


@pytest.mark.parametrize("said", [MINE, NOT_MINE])
def test_the_answers_grow_only_with_what_is_new(tmp_path, said):
    files = [entry(f"gui/{n}.c", "Bo Chen") for n in "abcd"] + [entry("own1.c"), entry("own2.c")]
    release(files, tmp_path, {"gui": said})
    text = (tmp_path / "answers.json").read_bytes()
    for _ in range(3):
        release(files, tmp_path)
    assert (tmp_path / "answers.json").read_bytes() == text
    release(files[4:], tmp_path)  # the folder is gone, and comes back
    release([*files, entry("gui/e.c")], tmp_path)
    kept = R.Answers.load(tmp_path / "answers.json").kept
    assert [(x.about, x.answer, len(x.files)) for x in kept] == (
        [("gui/ (5 files)", said, 5)] if said == NOT_MINE else
        [("gui/ (4 of its 5 files): a.c, b.c, c.c and 1 more", MINE, 4), ("gui/e.c", "", 1)])


def test_a_new_font_that_says_nothing_is_asked_about(tmp_path):
    fonts = [entry(f"f/{n}.woff2", font=True, kind="binary") for n in "ab"]
    own = [entry(f"f/{n}.css") for n in "abcd"]
    release([*fonts, *own], tmp_path, {"": NOT_MINE})
    rep, _ = release([*fonts, *own, entry("f/c.woff2", font=True, kind="binary")], tmp_path)
    assert [x[2] for x in lines(rep) if x[3] is None] == [["f/c.woff2"]] and not rep.follow


def test_not_sure_counts_only_where_nobody_can_be_asked_again(tmp_path):
    files = [entry("a.c", "Bo Chen")]
    release(files, tmp_path, {"Bo Chen": NOT_SURE})
    for unsure, answer in ((False, None), (True, NOT_SURE)):
        a = R.Answers.load(tmp_path / "answers.json")
        rep = R.make(files)
        a.apply(rep, unsure=unsure)
        assert rep.lines[0].answer == answer
    assert S.left_out(rep, a) == ["1 file that you were not sure about: a.c"]


def test_an_answer_that_took_the_place_of_another_ends_it(tmp_path):
    files = [entry(f"gui/{n}.c", "Bo Chen") for n in "abcd"] + [entry("own1.c"), entry("own2.c")]
    release(files, tmp_path, {"gui": NOT_MINE})
    a = R.Answers.load(tmp_path / "answers.json")
    a.kept[0].answer = ""  # the owner changes the file, to be asked again
    a.save()
    release(files, tmp_path, {"gui": MINE})
    assert [x.answer for x in R.Answers.load(a.path).kept] == [MINE]
    rep, before = release([*files, entry("gui/new.c")], tmp_path)   # so the folder is not refused any more
    assert [x[2] for x in lines(rep) if x[3] is None] == [["gui/new.c"]] and not rep.follow
    # some new files there are someone else's, and that says nothing of what comes there later
    files += [entry("gui/e.c", "Cy Diaz"), entry("gui/f.c", "Cy Diaz")]
    release(files, tmp_path, {"gui": NOT_MINE})
    rep, _ = release([*files, entry("gui/g.c")], tmp_path)
    assert [x[2] for x in lines(rep) if x[3] is None] == [["gui/g.c"]]


def test_mine_holds_when_what_pointed_at_a_file_goes_and_comes_back(tmp_path):
    both, one = entry("a.c", "Bo Chen", "Cy Diaz"), entry("a.c", "Bo Chen", sha="5" * 64)
    release([both], tmp_path, {"Bo Chen": MINE})
    for files in ([one], [both]):
        assert claimed(release(files, tmp_path)[0]) == ["a.c"]


def test_a_new_file_of_the_owners_in_a_folder_that_is_not_theirs_is_theirs(tmp_path):
    files = [entry(f"gui/{n}.c", "Bo Chen") for n in "abcd"] + [entry("own1.c"), entry("own2.c")]
    release(files, tmp_path, {"gui": NOT_MINE}, ours=["Moon Harbor"])
    more = [entry("gui/e.c", "Moon Harbor"), entry("gui/f.c", "Moon Harbor", "Bo Chen"), entry("gui/g.c")]
    rep, _ = release([*files, *more], tmp_path)
    assert claimed(rep) == ["own1.c", "own2.c", "gui/e.c"] and paths(rep, rep.follow) == ["gui/f.c", "gui/g.c"]


def test_a_file_in_two_answers_takes_the_one_that_claims_least(tmp_path):
    a = R.Answers(path=tmp_path / "answers.json")
    e = entry("a.c", "Bo Chen")
    word = {"a.c": (e["sha256"][:16], frozenset(["names: bo chen"]))}
    a.kept = [R.Kept("files", "a.c", NOT_MINE, False, dict(word)), R.Kept("names", "Bo Chen", MINE, False, dict(word))]
    a.save()
    assert claimed(release([e], tmp_path)[0]) == []
    # and so do two answers about one folder, for a new file there
    path = tmp_path / "two.json"
    for said in ((NOT_MINE, MINE), (MINE, NOT_MINE)):
        a = R.Answers(path=path, kept=[R.Kept("folder", "gui", x, True) for x in said])
        rep = R.make([entry("gui/a.c", "Bo Chen"), entry("gui/b.c"), entry("own.c")])
        a.apply(rep)
        assert set(paths(rep, rep.places(NOT_MINE))) == {"gui/a.c", "gui/b.c"}


# ---------------------------------------------------------------- random projects, over random releases
FOLDERS = ("", "src", "src/deep", "vendor/z", "gui", "gui/in", "tools/a-1.whl!", "tools/a-1.whl!/x", "tools/b-1.whl!")
PEOPLE = ("Ann Bolt", "Bo Chen", "Cy Diaz", "Di Evans", "Ed Fox", "Moon Harbor")


def some_file(r, path):
    """A file at this path that names people, or lies under somebody's licence, or says nothing."""
    x = r.random()
    e = entry(path, *(r.sample(PEOPLE, r.choice([1, 1, 2])) if x < 0.45 else ()), size=r.choice([200, 4096, 9000]))
    e["sha256"] = f"{r.getrandbits(256):064x}"
    return under(path.rpartition("/")[0], r.choice(PEOPLE), files=[e])[0] if 0.45 < x < 0.6 else e


def change(r, files):
    """What happens to a project between two releases: files come, go, move, change, and are copied."""
    for path in sorted(files):
        x = r.random()
        if x < 0.05:
            del files[path]
        elif x < 0.1:
            to = f"{r.choice(FOLDERS)}/m{path.rsplit('/', 1)[-1]}".lstrip("/")
            files.setdefault(to, {**files.pop(path), "path": to})
        elif x < 0.16:
            files[path] = {**files[path], "sha256": f"{r.getrandbits(256):064x}"}
        elif x < 0.2:
            files[path] = some_file(r, path)
    for _ in range(r.randint(0, 6) if files else r.randint(4, 25)):
        path = f"{r.choice(FOLDERS)}/{r.choice('abcdefghij')}{r.randint(0, 3)}.c".lstrip("/")
        copy = files and r.random() < 0.2
        files[path] = {**files[r.choice(sorted(files))], "path": path} if copy else some_file(r, path)
    for box in sorted({p.split("!/")[0] for p in files if "!/" in p}):
        files.setdefault(box, some_file(r, box))


def answer_some(r, rep, a, asked):
    """The owner answers some of the questions, opens some, and passes over others."""
    for line in asked:
        x = r.random()
        if x < 0.6:
            line.answer = MINE if x < 0.3 and not line.mixed else NOT_MINE
        elif x < 0.75:
            line.answer = NOT_SURE
        elif x < 0.85 and line.kind != "copy" and len(pieces := R.split(rep, line)) > 1:
            there = [i for q in pieces for i in q.at]   # but for an archive that was opened, which goes with its files
            assert len(there) == len(set(there)) and set(line.at) - set(there) <= rep.wraps.keys()
            at = next(k for k, q in enumerate(rep.lines) if q is line)
            rep.lines[at : at + 1] = pieces
            answer_some(r, rep, a, pieces)


@pytest.mark.parametrize("seed", range(40))
def test_whatever_happens_no_file_is_claimed_that_the_owner_was_not_asked_about(tmp_path, seed):
    """What holds after every release, for a file that is large enough to be a copy of another in a check:

    - one that something points at is claimed only after "mine"
    - one that was not claimed is claimed later only after "mine", also when it moved, or says nothing any more. "Mine"
      about the same bytes in another file is enough
    - one with the bytes of a file that is not the owner's is claimed only after "mine"
    - one with the bytes of a file that is left out for now is left out with it
    - one that was left out only since it lies beside such a file is claimed once something there is the owner's
    - the same release again asks nothing, comes to the same, and leaves the answers as they are"""
    r, files, was = random.Random(seed), {}, {}  # was: what the last release that held it left out, with its hash
    near = {}                                    # and what it left out for where it lies

    def report(**how):
        a = R.Answers.load(tmp_path / "answers.json")
        a.known = ["Moon Harbor"]
        rep = R.make([json.loads(json.dumps(files[p])) for p in sorted(files)], a.ours)
        a.apply(rep, **how)
        return a, rep

    for _ in range(r.randint(2, 6)):
        change(r, files)
        alone = r.random() < 0.4  # as a build job is
        a, rep = report(unsure=alone)
        before = {p for k in a.kept if k.answer == MINE for p in k.files}
        lined = [i for x in rep.lines for i in x.at]
        assert len(lined) == len(set(lined))  # a file is in one question
        if not alone:
            answer_some(r, rep, a, rep.open)
            while more := a.more(rep):
                rep.lines = [*more, *rep.lines]
                for x in more:
                    x.answer = r.choice([MINE, NOT_MINE, NOT_SURE])
        else:
            while more := a.more(rep):
                rep.lines = [*more, *rep.lines]
        settled = not rep.open and not rep.places(NOT_SURE)
        said = {i: x.said for x in sorted(rep.lines, key=lambda x: x.kind == "copy") for i in x.at}
        S.leave_out(rep.open)
        a.keep(rep)
        a.save()
        stand = R.settled(rep)
        claims, theirs = set(stand.ours), set(stand.theirs)
        others = {rep.files[i]["sha256"] for i in theirs}
        assert not claims & theirs and sorted([*stand.ours, *stand.theirs, *stand.later]) == list(range(len(rep.files)))
        waits = {rep.files[i]["sha256"] for i in rep.places(NOT_SURE) if rep.files[i]["size"] >= R.SMALL}
        mine = {rep.files[i]["sha256"] for i in (*rep.places(MINE), *rep.sure)}
        gone = {sha for p, sha in was.items() if p not in files}
        own = [i for i, e in enumerate(rep.files) if i in said and said[i] == MINE or i in rep.sure
               or R._names_ours(e, rep.ours)]
        for i, e in enumerate(rep.files):
            path = e["path"]
            if i in claims and path in near and said.get(i) != MINE and path not in before:
                assert any(near[path] in rep.inside[k] for k in own), path
            near.pop(path, None)
            if i in stand.near:
                near[path] = stand.near[i]
                continue
            if i in claims and e["size"] >= R.SMALL and said.get(i) != MINE:
                assert not R.why_of(e, R.Ours(a.ours), rep.packages), path
                assert path in before or e["sha256"] in mine or not (
                    path in was or e["sha256"] in gone or e["sha256"] in others or e["sha256"] in waits), path
            was.pop(path, None)
            if i not in claims and e["size"] >= R.SMALL:
                was[path] = e["sha256"]
        if settled:
            untold = [rep.files[i]["path"] for i in rep.follow]
            b, again = report()
            assert not b.more(again) and not again.open
            assert sorted(again.files[i]["path"] for i in again.follow) == sorted(untold)   # until one is signed
            assert set(R.settled(again).ours) == claims
            b.keep(again)
            b.told(again)
            text = (tmp_path / "answers.json").read_bytes()
            b, again = report()
            assert not again.follow
            b.keep(again)
            b.save()
            assert (tmp_path / "answers.json").read_bytes() == text


# ---------------------------------------------------------------- the answers file
def answers_doc(**more):
    return {"format": R.ANSWERS_FORMAT, **more}


def question(files=(), **more):
    """An answers file with one question about these files."""
    q = {"kind": "names", "what": "Bo", "answer": "", "why": [], **more}
    q["id"] = R.Kept(q["kind"], q["what"], "").mark + "-1"
    return answers_doc(questions=[q], files={q["id"]: files or {}})


@pytest.mark.parametrize(
    "text, said",
    [
        ("{", "cannot be read"),
        ("[" * 100_000, "cannot be read"),
        ("[]", "not an answers file"),
        ('{"format": "other/1"}', "not an answers file"),
        (answers_doc(names=["x"]), "names must be an object"),
        (answers_doc(names={"Bo": "yes"}), 'the answer for Bo is yes. It can be "mine" or "not mine"'),
        (answers_doc(questions={"a": 1}), "questions must be a list"),
        (answers_doc(files=["a"]), "questions must be a list"),
        (answers_doc(lines=[]), "the file holds 'lines', which means nothing there"),
        (answers_doc(questions=["x"]), "each question needs an id"),
        (answers_doc(questions=[{"id": "1"}, {"id": "1"}]), "each question needs an id"),
        (answers_doc(questions=[{"id": "1", "kind": "names"}]), "a question needs"),
        (question(files={"a": 1}), "a question needs"),
        (question(files={"a": "00 1"}, why=["names: x"]), "a question needs"),
        (question(files={"a": "00 -1"}, why=["names: x"]), "a question needs"),
        (question(files={"a": ""}), "a question needs"),
        (question(files=["a"]), "a question needs"),
        (question(why=[1]), "a question needs"),
        (question(answer="all"), "the answer for Bo is all. It can be .* or \"open\""),
        (question(anwser="mine"), "the question about Bo holds 'anwser', which means nothing there"),
    ],
)
def test_an_answers_file_that_makes_no_sense_stops_the_command(tmp_path, text, said):
    (tmp_path / "a.json").write_text(text if isinstance(text, str) else json.dumps(text))
    with pytest.raises(R.AnswersError, match=said):
        R.Answers.load(tmp_path / "a.json")


def test_answers_are_read_as_people_write_them(tmp_path):
    q = question(what="X", why=["names: x"], files={"a.c": "00 0"}, answer="Not-Mine")
    text = json.dumps({**q, "names": {"Bo": " Mine", "Al": None}})
    (tmp_path / "a.json").write_bytes(b"\xef\xbb\xbf" + text.encode())  # with the mark that some editors put first
    a = R.Answers.load(tmp_path / "a.json")
    assert a.names == {"Bo": MINE, "Al": ""} and a.kept[0].answer == NOT_MINE and a.ours == ["Bo"]


def test_the_file_holds_the_answers_and_what_they_were_given_for(tmp_path):
    files = [entry("gui/a.c", "Bo Chen"), entry("gui/b.c", "Bo Chen"), entry("own.c")]
    release(files, tmp_path, {"gui": NOT_MINE}, ours=["Moon Harbor"])
    doc = json.loads((tmp_path / "answers.json").read_text())
    n = doc["questions"][0]["id"]
    assert re.fullmatch(r"[0-9a-f]{6}-1", n)
    assert doc["names"] == {"Moon Harbor": MINE} and doc["questions"] == [
        {
            "id": n,
            "about": "gui/ (2 files)",
            "answer": NOT_MINE,
            "kind": "folder",
            "what": "gui",
            "why": ["names: bo chen"],
            "not_mine_covers_new_files": True,
            "done": "n",   # taken over by the tool, so another answer beside it was written there since
        }
    ]
    assert doc["files"] == {n: {e["path"]: e["sha256"][:16] + " 0" for e in files[:2]}}
    # nothing new was said, so nothing is written
    before = os.stat(tmp_path / "answers.json").st_mtime_ns
    release(files, tmp_path)
    assert os.stat(tmp_path / "answers.json").st_mtime_ns == before


def test_a_linked_answers_file_is_written_where_the_link_points(tmp_path):
    real = tmp_path / "repo" / "kept.json"
    real.parent.mkdir()
    a = R.Answers(path=real, names={"Bo": MINE})
    a.save()
    os.chmod(real, 0o600)
    link = tmp_path / "answers.json"
    link.symlink_to(real)
    release([entry("a.c", "Bo Chen")], tmp_path, {"Bo Chen": NOT_MINE})
    assert link.is_symlink() and len(R.Answers.load(real).kept) == 1 and real.stat().st_mode & 0o777 == 0o600
    assert [p.name for p in real.parent.iterdir()] == ["kept.json"]


def test_open_in_the_file_asks_in_smaller_pieces(tmp_path):
    files = [entry(f"libs/{i}/x.c", f"Person{chr(65 + i)} Smith") for i in range(5)] + [entry("own.c")]
    release(files, tmp_path)
    path = tmp_path / "answers.json"
    doc = json.loads(path.read_text())
    assert len(doc["questions"]) == 1
    doc["questions"][0]["answer"] = MINE
    path.write_text(json.dumps(doc))
    with pytest.raises(R.AnswersError, match='name more than 3 people .*, so they cannot be kept in one go.*"open"'):
        R.Answers.load(path)
    doc["questions"][0]["answer"] = "open"
    path.write_text(json.dumps(doc))
    a = R.Answers.load(path)
    rep = R.make(files)
    a.apply(rep, unsure=True)
    assert [(x.what, x.answer) for x in rep.lines] == [(f"libs/{i}", None) for i in range(5)]
    a.keep(rep)
    a.save()
    doc = json.loads(path.read_text())
    assert [(x["what"], x["answer"]) for x in doc["questions"]] == [(f"libs/{i}", "") for i in range(5)]
    for x in doc["questions"][:2]:
        x["answer"] = MINE
    path.write_text(json.dumps(doc))
    rep, _ = release(files, tmp_path, unsure=True)
    assert claimed(rep) == ["libs/0/x.c", "libs/1/x.c", "own.c"]


def test_a_name_that_is_no_utf8_is_kept_as_it_is(tmp_path):
    """A disk from another country can hold such names. Python reads the odd bytes as halves of surrogate pairs."""
    odd = os.fsdecode(b"libs/fran\xe7ais.c")
    files = [entry(odd, "Bo Chen"), entry("own.c")]
    release(files, tmp_path, {"Bo Chen": NOT_MINE})
    rep, before = release(files, tmp_path)
    assert before == [("Bo Chen", NOT_MINE)] and claimed(rep) == ["own.c"]
    a = R.Answers.load(tmp_path / "answers.json")
    doc = R.document(rep, a, "sha256:0")
    assert json.loads(R.as_kept(doc)) == doc and R.summary(doc)["questions"] == 1
    assert R.answers_path(tmp_path / os.fsdecode(b"fran\xe7ais")).name.endswith(".grantstamp-answers.json")


def test_an_answers_file_is_never_part_of_a_project(tmp_path):
    (tmp_path / "dist.grantstamp-answers.json").write_text("{}" * 900)
    (tmp_path / "a.txt").write_text("words " * 400)
    assert [e["path"] for e in fingerprint(tmp_path, Options(hints=True))["files"]] == ["a.txt"]
    # a check does not pass over a file for its name, since anybody can call one so
    assert len(fingerprint(tmp_path, Options())["files"]) == 2


def test_the_answers_lie_beside_the_project_or_in_a_checkout(tmp_path, monkeypatch):
    monkeypatch.setenv("GRANTSTAMP_HOME", str(tmp_path / "gs"))
    game = tmp_path / "game"
    game.mkdir()
    assert R.answers_path(game) == tmp_path / "game.grantstamp-answers.json"
    monkeypatch.chdir(game)
    assert R.answers_path(R.Path(".")) == tmp_path / "game.grantstamp-answers.json"
    (game / ".git").mkdir()
    assert R.answers_path(game) == game / ".grantstamp-answers.json"
    monkeypatch.setattr(R.os, "access", lambda *a: False)  # a folder that cannot be written
    got = R.answers_path(game)
    assert got.parent == tmp_path / "gs" / "answers" and got.name.startswith("game-")
    assert R.answers_path(R.Path("/")).name.startswith("root-")
    long = tmp_path / ("x" * 250)
    assert R.answers_path(long).parent == tmp_path / "gs" / "answers"


# ---------------------------------------------------------------- the questions, at a terminal
def talk(files, typed, answers=None, parts=(), signed=None):
    """Settle a report as a person would. Returns the report, the answers, and what was shown."""
    a, shown, typed = answers or R.Answers(), [], list(typed)

    def ask(asked):
        shown.append(asked)
        return typed.pop(0) if typed else None

    rep = R.make(files, a.ours, signed, parts)
    rep.part_files = {p: R.sha256_hex(p.encode()) for p in rep.parts}
    S.ask_parts(rep, a, {}, shown.append, ask)
    a.apply(rep)
    rep = S.settle(rep, a, shown.append, ask)
    assert not typed, f"never asked: {typed}"
    return rep, a, "\n".join(shown)


def test_a_person_settles_each_question():
    files = [
        entry("src/main.py", "Moon Harbor"),
        entry("src/a.py"),
        entry("src/shade.glsl", "Lior Halphon"),
        entry("src/b.py"),
        entry("third_party/z/1.c", "Mark Adler"),
        entry("third_party/z/2.c"),
        entry("third_party/own.c"),
        entry("font.ttf", "Google"),
    ]
    # first the part with a well-known name, which is not theirs. The names are 1 Google, 2 Lior Halphon and 3 Moon
    # Harbor. Mark Adler stands only in a folder for others' code, which is asked about as a whole. Then come
    # third_party, which is opened, font.ttf and shade.glsl
    typed = ["2 7", "", "9", "x y", "1-3", "3", "y", "?", "s", "o", "n", "m", "n", "u"]
    rep, a, shown = talk(files, typed, parts=["SDL2.dll"])
    assert a.names == {"Google": NOT_MINE, "Lior Halphon": NOT_MINE, "Moon Harbor": MINE}
    assert lines(rep) == [
        ("folder", "third_party/z", ["third_party/z/1.c", "third_party/z/2.c"], NOT_MINE),
        ("files", "third_party/own.c", ["third_party/own.c"], MINE),
        ("names", "Google", ["font.ttf"], NOT_MINE),
        ("names", "Lior Halphon", ["src/shade.glsl"], NOT_SURE),
    ]
    assert a.parts == {"SDL2.dll": NOT_MINE}
    assert claimed(rep) == ["src/main.py", "src/a.py", "src/b.py", "third_party/own.c"]
    # what is listed as someone else's, and not what the owner is unsure of
    assert paths(rep, R.settled(rep).theirs) == ["third_party/z/1.c", "third_party/z/2.c", "font.ttf"]
    assert S.outcome(rep, a) == [
        "1 file is yours by the names that you chose: Moon Harbor.",
        "1 file stays in as yours, as you said.",
        "3 files are left out as someone else's.",
        "1 file is left out for now, since you are not sure.",
    ]
    assert "third_party/z/1.c" in shown and "3 questions about files that may not be yours." in shown


def test_no_key_keeps_everything_and_one_leaves_everything_out():
    files = [entry(f"d{i}/x.c", f"Person{chr(65 + i)} Smith") for i in range(4)]
    for typed in ("a", "all", "mine all", "y", "yes", "m m", "", "1"):
        with pytest.raises(S.Stopped):
            talk(files, ["", "y", typed])
    rep, a, _ = talk(files, ["", "y", "m", "x"])
    assert [x.answer for x in rep.lines] == [MINE, NOT_SURE, NOT_SURE, NOT_SURE]
    assert [x.answer for x in a.kept] == [MINE, "", "", ""]  # leaving out is no answer
    assert S.outcome(rep, a)[-1] == "3 files are left out for now, since nobody has answered."


def test_files_that_name_many_people_cannot_be_kept_in_one_go():
    files = [entry(f"libs/{i}.c", f"Person{chr(65 + i)} Smith") for i in range(5)]
    rep, _, shown = talk(files, ["", "y", "m", "o", *"mnmnm"])
    assert "cannot be kept in one go" in shown
    assert [x.answer for x in rep.lines] == [MINE, NOT_MINE, MINE, NOT_MINE, MINE]
    assert not R.make(files[:3]).lines[0].mixed


def test_the_names_chosen_are_shown_again_before_they_count():
    files = [entry("a.c", "Ann Bolt"), entry("b.c", "Moon Harbor"), entry("c.c", "Moon Harbor")]
    # 1 is Moon Harbor, with the most files. Chosen by mistake, it is taken back
    rep, a, shown = talk(files, ["2", "n", "1", "maybe", "y", "n"])
    assert a.names == {"Moon Harbor": MINE, "Ann Bolt": NOT_MINE} and claimed(rep) == ["b.c", "c.c"]
    assert shown.count("These are you, or people that you act for.") == 2


def test_none_of_the_names_is_said_back_too():
    """Pressing Enter once too often would have asked about each of the owner's own files, and kept that."""
    files = [entry("a.c", "Ann Bolt"), entry("b.c", "Moon Harbor"), entry("c.c", "Moon Harbor")]
    rep, a, shown = talk(files, ["", "", "n", "1", "y", "n"])
    assert a.names == {"Moon Harbor": MINE, "Ann Bolt": NOT_MINE} and claimed(rep) == ["b.c", "c.c"]
    assert shown.count("So none of the names in these files is you") == 2   # until it is y or n
    # not where one of the names is the owner's already, as by the account or an earlier release
    _, a, shown = talk(files, ["", "n"], R.Answers(known=["Moon Harbor"]))
    assert "So none" not in shown and a.names == {"Ann Bolt": NOT_MINE}


def test_stopping_keeps_the_answers_given(tmp_path):
    files = [entry("a/x.c", "Ann Bolt"), entry("b/y.c", "Bo Chen")]
    for typed in (["", "y", "m", "q"], ["", "y", "m"]):  # q, and an input that ends
        a = R.Answers(path=tmp_path / f"{len(typed)}.json")
        with pytest.raises(S.Stopped):
            talk(files, typed, a)
        again = R.Answers.load(a.path)
        assert {x.what: x.answer for x in again.kept} == {"Ann Bolt": MINE, "Bo Chen": ""}
        rep, _, _ = talk(files, ["n"], again)  # only the other one is asked
        assert {x.what: x.answer for x in rep.lines} == {"Ann Bolt": MINE, "Bo Chen": NOT_MINE}
    # an input that ends says nothing of a part either
    a = R.Answers()
    with pytest.raises(S.Stopped):
        talk(files, [], a, parts=["SDL2.dll"])
    assert a.parts == {}


def test_copies_that_name_many_people_can_be_the_owners_in_one_go(tmp_path):
    """Whom each names was asked by itself before. The tool wrote that answer, and then refused to read it."""
    lib = entry("vendor/z.c")
    names = ["Ann Bolt", "Bo Chen", "Cy Diaz", "Di Evans"]
    files = [lib, *(entry(f"src/{i}.c", n, sha=lib["sha256"]) for i, n in enumerate(names)), entry("own.c")]
    a, rep = R.Answers(path=tmp_path / "answers.json"), R.make(files)
    a.apply(rep)
    for x in rep.open:
        x.answer = NOT_MINE if x.what == "vendor" or "vendor/z.c" in paths(rep, x.at) else MINE
    more = a.more(rep)
    assert [(x.kind, len(x.at)) for x in more] == [("copy", 4)]
    more[0].answer = MINE
    rep.lines += more
    a.keep(rep)
    a.save()
    a, rep = R.Answers.load(a.path), R.make(files)
    a.apply(rep)
    assert not rep.open and not a.more(rep) and len(claimed(rep)) == 5


def test_a_file_that_changes_while_it_waits_and_then_moves_still_waits(tmp_path):
    release([entry("lib/a.c", "Bo Chen"), entry("b.c")], tmp_path, {"Bo Chen": NOT_SURE})
    release([entry("lib/a.c", "Bo Chen", sha="2" * 64), entry("b.c")], tmp_path)          # asked, and not answered
    rep, _ = release([entry("src/a.c", sha="2" * 64), entry("b.c")], tmp_path)
    assert [paths(rep, x.at) for x in rep.open] == [["src/a.c"]] and claimed(rep) == ["b.c"]


def test_a_question_that_is_asked_again_and_not_answered_stays_open(tmp_path):
    files = [entry("a.c", "Bo Chen"), entry("b.c", "Ann Bolt"), entry("c.c", "Di Evans")]
    release(files, tmp_path, {"Bo Chen": MINE, "Ann Bolt": MINE, "Di Evans": NOT_SURE})
    a = R.Answers.load(tmp_path / "answers.json")
    new = [entry("a.c", "Bo Chen", "Cy Diaz"), *files[1:]]
    with pytest.raises(S.Stopped):
        talk(new, ["", "y", "q"], a)
    for project in (new, files):  # the older "mine" does not come back by itself
        rep, before = release(project, tmp_path, unsure=True)
        assert claimed(rep) == ["b.c"] and paths(rep, rep.open[0].at) == ["a.c"]
        assert ("Di Evans", NOT_SURE) in before  # and a build job goes on past what the owner was not sure about


def test_names_are_asked_about_only_while_a_question_is_open():
    files = [entry("a.c", "Ann Bolt"), entry("b.c", "Moon Harbor")]
    a = R.Answers()
    for e, said in zip(files, (NOT_MINE, MINE)):
        who = e["local"]["names"][0]
        word = {e["path"]: (e["sha256"][: R.SHORT], frozenset([f"names: {who.lower()}"]))}
        a.kept.append(R.Kept("names", who, said, False, word))
    rep, _, shown = talk(files, [], a)
    assert shown == "" and {x.what: x.answer for x in rep.lines} == {"Ann Bolt": NOT_MINE, "Moon Harbor": MINE}


def test_a_long_list_of_names_is_shown_in_part_and_then_whole():
    files = [entry(f"f{i}.c", f"Person{i:03} Smith") for i in range(60)] + [entry("own.c", "Person007 Smith")]
    _, a, shown = talk(files, ["22", "all", "1, 3 4", "y", "x"])
    assert "Type numbers from 1 to 20" in shown  # one that was not shown cannot be chosen
    assert "and 40 more" in shown and "Person059 Smith" in shown
    chosen = [n for n, said in a.names.items() if said == MINE]
    assert chosen == ["Person007 Smith", "Person001 Smith", "Person002 Smith"]


def test_copies_of_what_is_not_theirs_are_asked_about_after_the_rest():
    lib = [entry("vendor/z/z.c", "Mark Adler"), entry("vendor/z/y.c")]
    files = [*lib, entry("build/z.c", sha=lib[0]["sha256"]), entry("own.c")]
    rep, a, shown = talk(files, ["n", "n"])
    assert "Of the files that are left, 1 file is a copy of what is not yours." in shown
    assert claimed(rep) == ["own.c"]
    assert talk(files, [], a)[2] == ""


def test_words_from_files_cannot_play_tricks_on_a_terminal():
    names = ("Evil\x1b[2J Corp", "\u202egnp.exe")
    files = [entry("src/\x1b[31mred\n.c", names[0]), entry("b.c", names[1]), entry("own.c"), entry("own2.c")]
    _, a, shown = talk(files, ["", "", "y", "s", "n", "n"], parts=["SDL2\x1b[8m.dll"])
    assert "red" in shown and "\x1b" not in shown and "\u202e" not in shown
    said = "\n".join(S.left_out(R.make(files, parts=["SDL\x1b[8m2.dll"], signed={"\x1bX": [0]}), R.Answers()))
    assert "SDL" in said and "\x1b" not in said


# ---------------------------------------------------------------- what the second reviews found
def test_an_archive_is_the_owners_only_when_something_in_it_is(tmp_path):
    """Its bytes are those of its files. After "not mine" for all of them, the archive itself was still claimed."""
    pack = [entry("assets/pack.zip", kind="zip"), *(entry(f"assets/pack.zip!/{n}.txt", "Bo Chen") for n in "ab")]
    own = [entry("a.py"), entry("b.py")]
    rep, _ = release([*pack, *own], tmp_path, {"assets/pack.zip!": NOT_MINE})
    assert [x[:2] for x in lines(rep)] == [("folder", "assets/pack.zip!")] and claimed(rep) == ["a.py", "b.py"]
    # the question said 2 files, so the end does too
    assert S.outcome(rep, R.Answers()) == [
        "2 files are left out as someone else's, and so is 1 archive that holds nothing else."]
    assert R.describe(rep, rep.lines[0]) == ("assets/pack.zip (2 files)", ["They name Bo Chen (2)."])
    assert R.settled(rep).theirs == [0, 1, 2]
    # two of its three texts are somebody's, which makes no question of the whole. It stays while one is the owner's
    more = [*pack, entry("assets/pack.zip!/own.txt")]
    for name, answer, left in (("one", NOT_MINE, []), ("two", MINE, ["assets/pack.zip", "assets/pack.zip!/own.txt"])):
        path = tmp_path / name
        path.mkdir()
        rep, _ = release([*more, *own], path, {"Bo Chen": NOT_MINE})
        assert rep.open[0].what == "assets/pack.zip!" and paths(rep, rep.open[0].at) == [
            "assets/pack.zip!/own.txt"]   # what lies beside them is asked about then
        rep.open[0].answer = answer
        assert [p for p in claimed(rep) if "pack" in p] == left
    # so it is no piece of a question about it, and is not asked about once its files have their answers
    rep = R.make([*pack, *own])
    pieces = R.split(rep, rep.lines[0])
    assert [paths(rep, x.at) for x in pieces] == [["assets/pack.zip!/a.txt"], ["assets/pack.zip!/b.txt"]]
    pieces[0].answer, pieces[1].answer = MINE, NOT_MINE
    rep.lines, a = pieces, R.Answers()
    a.keep(rep)
    again = R.make([*pack, *own])
    a.apply(again)
    assert again.open == [] and claimed(again) == claimed(rep) == [
        "assets/pack.zip", "assets/pack.zip!/a.txt", "a.py", "b.py"]
    # and of one that is the project itself
    for said, left in ((NOT_MINE, []), (NOT_SURE, []), (MINE, ["pack.zip!", "0.txt", "1.txt"])):
        rep = R.make([entry("pack.zip", kind="zip"), *(entry(f"pack.zip!/{i}.txt", f"P{i} Smith") for i in range(2))])
        for x in rep.lines:
            x.answer = said
        assert claimed(rep) == left


def test_a_program_in_one_archive_has_the_same_answers_whatever_the_archive_is_called(tmp_path):
    def version(n, *more):
        box = f"app-1.{n}.zip"
        inner = [entry(f"{box}!/lib/{k}.c", "Mark Adler", sha=f"{k}" * 64) for k in (1, 2)]
        local = {"licence": {"of": f"{box}!/docs", "names": ["Tom Wesley"]}}
        inner += [{**entry(f"{box}!/docs/{k}.md", sha=f"{k}" * 64), "local": local} for k in (3, 4)]
        return [entry(box, kind="zip"), *inner, *(entry(f"{box}!/{p}") for p in ("a.c", "b.c", "c.c", *more))]
    rep, _ = release(version(0), tmp_path, {"lib": NOT_MINE, "docs": MINE})
    assert rep.root == "app-1.0.zip" and [x.what for x in rep.lines] == ["docs", "lib"] and not rep.open
    assert claimed(rep) == ["app-1.0.zip!", "docs/3.md", "docs/4.md", "a.c", "b.c", "c.c"]
    rep, before = release(version(1, "new.c"), tmp_path)
    assert before == [("docs", MINE), ("lib", NOT_MINE)] and not rep.open and not rep.follow
    assert [rep.path_of(p) for p in ("app-1.1.zip", "app-1.1.zip!/lib/1.c")] == ["app-1.1.zip!", "lib/1.c"]


def test_packages_in_an_archive_and_archives_that_are_not_opened_are_asked_about():
    files = [entry("app.zip", kind="zip"), entry("app.zip!/a.c"), entry("app.zip!/libs/guava.jar", kind="zip"),
             entry("src/a.py"), entry("src/b.py"), entry("dist/six-1.16.0.tar.gz", kind="binary"), entry("data.tar.gz")]
    rep = R.make(files)
    assert [x[:3] for x in lines(rep)] == [
        ("package", "app.zip!/libs", ["app.zip!/libs/guava.jar"]), ("package", "dist", ["dist/six-1.16.0.tar.gz"])]
    alone = R.make([entry("app.zip", kind="zip"), entry("app.zip!/a.c"), entry("app.zip!/libs/guava.jar", kind="zip")])
    assert [x[:3] for x in lines(alone)] == [("package", "libs", ["libs/guava.jar"])]


def test_the_libraries_in_a_java_program_are_asked_about_by_their_packages():
    def classes(folder, n):
        return [entry(f"app.jar!/{folder}/{chr(65 + k)}.class", kind="binary") for k in range(n)]
    own = [entry("app.jar", kind="zip"), *classes("com/moonharbor/game", 6)]
    assert R.make(own).lines == [] and R.make(own).names == {}     # nobody else is in it
    ant = classes("org/apache/tools", 4) + [entry("app.jar!/org/apache/tools/a.properties")]
    files = [*own, *ant, *classes("org/kohsuke/args", 2)]
    rep, a, shown = talk(files, ["1", "y", "n"])
    assert a.names == {"com.moonharbor": MINE, "org.apache": NOT_MINE, "org.kohsuke": NOT_MINE}
    assert "org/ (7 files)\n    6 of them name org.apache (4), org.kohsuke (2)." in shown
    assert len(claimed(rep)) == 7 and len(R.settled(rep).theirs) == 7


def test_a_name_given_late_settles_what_was_asked_about_for_it(tmp_path):
    """As an agent does it: the first run writes the questions down, then "mine" goes beside the owner's name."""
    mine = [entry(f"src/{n}.c", "Ann Bolt") for n in "abcdefgh"]
    files = [*mine, entry("src/plain.c"), entry("src/md5.c", "Bo Chen"), entry("art.txt", "Ann Bolt"), entry("own.c")]
    first, _ = release(files, tmp_path)
    assert [x[:2] for x in lines(first)] == [("folder", "src"), ("names", "Ann Bolt")] and claimed(first) == ["own.c"]
    rep, before = release(files, tmp_path, ours=["Ann Bolt"], unsure=True)
    assert before == [("Bo Chen", None)]                           # as if the name had been given at first
    assert claimed(rep) == [e["path"] for e in files if e["path"] != "src/md5.c"]
    # a folder that is somebody else's all the same is asked about again, with what says nothing there
    other = tmp_path / "other"
    other.mkdir()
    lib = [entry(f"lib/{n}.c", "Bo Chen") for n in "abcdefgh"] + [entry("lib/plain.c"), entry("lib/me.c", "Ann Bolt")]
    release([*lib, entry("own.c")], other)
    rep, before = release([lib[8], lib[9], entry("own.c")], other, ours=["Ann Bolt"])
    assert [x[2] for x in lines(rep)] == [["lib/plain.c"]] and before == [("lib", None)]


def test_a_name_that_is_corrected_settles_the_answers_that_were_given_for_it(tmp_path):
    files = [entry("a.c", "Ann Bolt"), entry("b.c", "Ann Bolt"), entry("c.c", "Ann Bolt", "Bo Chen"), entry("own.c"),
             entry("vendor/x.c", "Ann Bolt"), entry("vendor/y.c")]
    release(files, tmp_path, {"Ann Bolt": NOT_MINE, "Bo Chen": NOT_MINE, "vendor": NOT_MINE})
    rep, _ = release(files, tmp_path, ours=["Ann Bolt"])
    # what was said of the files for her name is void, and what was said of a folder is not. One names somebody else too
    assert claimed(rep) == ["a.c", "b.c", "own.c"] and not set(claimed(rep)) & {"vendor/x.c", "vendor/y.c", "c.c"}


def test_copies_of_what_is_left_out_for_now_are_left_out_with_it(tmp_path):
    lib = [entry("vendor/z/z.c", "Mark Adler"), entry("vendor/z/y.c")]
    copy = entry("build.c", sha=lib[0]["sha256"])
    tiny = [entry("vendor/z/t.c", size=9, sha="0" * 64), entry("t.c", size=9, sha="0" * 64)]
    files = [*lib, *tiny, copy, entry("own.c")]
    for said in (NOT_SURE, None):
        path = tmp_path / str(said)
        path.mkdir()
        rep, _ = release(files, path, {"vendor/z": said})
        S.leave_out(rep.open)
        assert claimed(rep) == ["t.c", "own.c"] and paths(rep, R.settled(rep).later) == [
            "vendor/z/z.c", "vendor/z/y.c", "vendor/z/t.c", "build.c"]
        assert S.outcome(rep, R.Answers())[-1] == (
            "1 file is left out for now with those, as it holds the same bytes.")
        # once the library is gone, nothing explains why the copy was left out, so it is asked about
        rep, _ = release([copy, entry("own.c")], path)
        assert [x[2:] for x in lines(rep)] == [(["build.c"], None)] and claimed(rep) == ["own.c"]
    # and "mine" for the library is enough for its copy
    path = tmp_path / "third"
    path.mkdir()
    release(files, path)
    assert claimed(release(files, path, {"vendor/z": MINE})[0]) == [e["path"] for e in files]


def test_mine_ends_when_the_file_no_longer_names_the_owner(tmp_path):
    files = [entry("x.c", "Moon Harbor", "Di Evans"), entry("own.c")]
    release(files, tmp_path, {"Di Evans": MINE}, ours=["Moon Harbor"])
    assert release(files, tmp_path)[1] == [("Di Evans", MINE)]
    rep, before = release([entry("x.c", "Di Evans"), entry("own.c")], tmp_path)
    assert before == [("Di Evans", None)] and claimed(rep) == ["own.c"]


def test_one_key_for_the_whole_project_takes_in_nobody_elses_library():
    """The project's licence names somebody whom the owner acts for. That says nothing about the libraries in it."""
    own = [entry(f"{d}/{i}.txt") for i in range(10) for d in ("src", "docs")]
    lib = [entry("third_party/lz.c", "Yann Collet"), entry("third_party/lz.h")]
    lib += [entry("src/md5.c", "Aladdin Enterprises")]
    files = under("", "Jane Roe", files=[*own, *lib])
    rep, _, shown = talk(files, ["", "y", "m", "n", "n"])
    assert [(x.kind, x.what, len(x.at), x.answer) for x in rep.lines] == [
        ("folder", "", 20, MINE), ("folder", "third_party", 2, NOT_MINE), ("names", "Aladdin Enterprises", 1, NOT_MINE)]
    assert "The whole project (20 of its 23 files)" in shown and len(claimed(rep)) == 20
    # and where all that names somebody lies in one folder, the question is about that folder
    files = [*(entry(f"assets/plugins/kit/{i}.cs", "Kit Works") for i in range(9)), entry("assets/a.cs")]
    assert [x[:2] for x in lines(R.make(files))] == [("folder", "assets/plugins/kit")]


def test_a_folder_that_is_mostly_the_owners_is_never_given_up_in_one_go(tmp_path):
    """Ten files of others lie among 95 that name the owner. "Not mine" for those ten covered whatever came to lie in
    the main source folder later (0.7.9 reviews)."""
    own = [entry(f"src/{i}.c", "Moon Harbor") for i in range(95)]
    odd = [entry(f"src/o{i}.c", "DOSBox Team") for i in range(9)] + [entry("src/config.c")]
    rep = R.make([*own, *odd], ["Moon Harbor"])
    assert [(x.kind, x.what, len(x.at), x.wide) for x in rep.lines] == [("folder", "src", 9, False)]
    assert R.describe(rep, rep.lines[0]) == ("src/ (9 of its 105 files)", ["They name DOSBox Team (9)."])
    release([*own, *odd], tmp_path, {"src": NOT_MINE}, ours=["Moon Harbor"])
    rep, _ = release([*own, *odd, entry("src/gamepad.c")], tmp_path)
    assert "src/gamepad.c" in claimed(rep) and "src/config.c" in claimed(rep) and not rep.follow


def test_libraries_in_the_owners_own_folder_are_asked_about_by_their_folder():
    """It asked about "source/ (217 of its 365 files)", nearly all of which lay in two folders of libraries."""
    own = [entry(f"src/{i}.c", "Moon Harbor") for i in range(9)] + [entry("src/game/a.c", "Moon Harbor")]
    libs = [entry(f"src/libs/{n}/{i}.c", f"{n.title()} Corp") for n in ("fmt", "png", "ogg") for i in range(6)]
    stray = [entry(f"src/{n}.c", "Cy Diaz") for n in "xyz"]
    for some, asked in ((2, [("folder", "src/libs", 18), ("names", "Cy Diaz", 2)]),     # 18 of 20 lie deeper down
                        (3, [("folder", "src", 21)])):                                  # and 18 of 21 are too few
        rep = R.make([*own, *libs, *stray[:some]], ["Moon Harbor"])
        assert [(x.kind, x.what, len(x.at)) for x in rep.lines] == asked
    # not so where that lies in a folder that is the owner's for a good part too, as no library is
    mixed = [*own, *(entry(f"src/game/{i}.c", "Bo Chen") for i in range(19)), entry("src/in/x.c", "Bo Chen"),
             *(entry(f"src/game/own{i}.c", "Moon Harbor") for i in range(9))]
    rep = R.make(mixed, ["Moon Harbor"])
    assert [(x.kind, x.what, len(x.at)) for x in rep.lines] == [("folder", "src", 20)]
    # and in the project's top folder it is the same, however few files of the owner's lie there
    top = [entry(f"{n}.c", "Moon Harbor", size=500) for n in "abcde"]
    rep = R.make([*top, *(entry(f"{d}/{n}.c", "Bo Chen") for d in ("one", "two") for n in "pqrst")], ["Moon Harbor"])
    assert [(x.kind, x.what, len(x.at)) for x in rep.lines] == [("folder", "one", 5), ("folder", "two", 5)]


def test_the_rest_of_a_librarys_folder_is_asked_about_after_not_mine(tmp_path):
    """Right answers about a third of a library left the rest of it claimed, as nothing in those files says anything."""
    named = [entry(f"tests/unity/{n}.c", "Mike Karlesky") for n in ("src/a", "extras/b", "extras/c")]
    plain = [entry(f"tests/unity/{n}") for n in ("src/a.h", "extras/run.rb", "docs/guide.md", "tiny.h")]
    plain[-1]["size"] = 90
    own = [entry(f"src/{n}.c") for n in "abc"]
    files = [*named, *plain, *own, entry("src/x.c", "Bo Chen"), entry("src/y.c", "Bo Chen")]
    rep, a, shown = talk(files, ["", "y", "n", "n", "n"])
    assert [(x.kind, x.what, len(x.at), x.wide, x.answer) for x in rep.lines] == [
        ("folder", "tests/unity", 4, True, NOT_MINE), ("names", "Mike Karlesky", 3, True, NOT_MINE),
        ("names", "Bo Chen", 2, True, NOT_MINE)]
    assert "tests/unity/ (4 of its 7 files)\n    They lie in tests/unity with files that you said are not yours.\n" \
           "    No copyright holder was found in them." in shown
    assert "4 files lie beside what you said is not yours." in shown and claimed(rep) == [e["path"] for e in own]
    assert "\nsrc/ (" not in shown                                 # a folder with an everyday name is the owner's own
    # none is asked when nobody says so of the first, when one there names the owner, or for one file by itself
    ours = entry("tests/unity/ours.c", "Moon Harbor")
    for more, typed in (([], ["", "y", "m", "n"]), ([], ["", "y", "u", "n"]), ([ours], ["3", "y", "n", "n"])):
        assert "lie beside" not in talk([*files, *more], typed)[2]
    two = [entry(f"tests/unity/{n}.c", "Mike Karlesky") for n in "ab"]
    assert "lie beside" not in talk([two[0], *plain, *own], ["", "y", "n"])[2]
    # two files are enough, however many lie beside them
    big = [*two, *(entry(f"tests/unity/{i}.h") for i in range(69)), *own]
    assert "tests/unity/ (69 of its 71 files)" in talk(big, ["", "y", "n", "n"])[2]
    # a release later, it covers what is new there, and "mine" is not asked for twice
    a.path = tmp_path / "answers.json"
    a.keep(rep)
    a.save()
    rep, _ = release([*files, entry("tests/unity/new.c")], tmp_path)
    assert not rep.open and paths(rep, rep.follow) == ["tests/unity/new.c"]
    rep, a, _ = talk(files, ["", "y", "n", "n", "m"])
    a.path = tmp_path / "mine.json"
    a.save()
    again = R.Answers.load(a.path)
    rep = R.make(files, again.ours)
    again.apply(rep)
    assert again.more(rep) == [] and not rep.open and len(claimed(rep)) == 7


def test_the_rest_of_a_library_is_asked_about_too_when_its_files_were_answered_one_by_one(tmp_path):
    slider = [entry(f"slider/{n}.js", "Foo Corp") for n in "ab"] + [entry(f"slider/{n}.js") for n in "cd"]
    files = [*slider, entry("main.py"), entry("lone.js", "Foo Corp")]
    for typed in (["", "y", "n", "n"], ["", "y", "o", "n", "n", "n"]):
        rep, _, shown = talk(files, typed)
        assert "2 files lie beside what you said is not yours." in shown and claimed(rep) == ["main.py"], typed
    rep, _, shown = talk([*slider, entry("main.py")], ["", "y", "o", "n", "n", "n"])   # each of its files by itself
    assert "2 files lie beside what you said is not yours." in shown and claimed(rep) == ["main.py"]
    # and when an agent writes the answers into the file
    a, rep = R.Answers(path=tmp_path / "answers.json"), R.make(files)
    a.apply(rep)
    for x in rep.open:
        x.answer = R.OPEN_IT
    a.keep(rep)
    a.save()
    a, rep = R.Answers.load(a.path), R.make(files)
    a.apply(rep)
    assert [len(x.at) for x in rep.open] == [2, 1]     # the folder's two files, and the one beside
    for x in rep.open:
        x.answer = NOT_MINE
    assert [(x.what, len(x.at)) for x in a.more(rep)] == [("slider", 2)]


def test_the_rest_of_a_library_waits_with_what_nobody_answered(tmp_path):
    """It was claimed at once, and the next release asked about it and said to withdraw the stamp."""
    slider = [entry(f"slider/{n}.js", "Foo Corp") for n in "ab"] + [entry(f"slider/{n}.js") for n in "cd"]
    files = [*slider, entry("main.py"), entry("dist/c.js", sha=slider[2]["sha256"])]
    for said in (NOT_SURE, None):
        rep = R.make(files)
        a = R.Answers(path=tmp_path / f"{said}.json")
        a.apply(rep)
        rep.lines[0].answer = said
        if said is None:
            S.leave_out(rep.open)
        assert claimed(rep) == ["main.py"] and a.more(rep) == []
        assert "3 files are left out for now with those, as they lie beside them in slider/." in S.outcome(rep, a)
        a.keep(rep)
        a.save()
        about = {x["about"] for x in json.loads(a.path.read_text())["questions"]}
        assert "what lies beside files in slider that wait for an answer: c.js, d.js, c.js" in about
        # once those are the owner's, the rest is too. When they are not, it is asked about
        for then, left, asked in ((MINE, [e["path"] for e in files], []), (NOT_MINE, None, [("folder", "slider", 2)])):
            again = R.Answers.load(a.path)
            rep = R.make(files)
            again.apply(rep)
            assert [(x.kind, len(x.at)) for x in rep.open] == [("names", 2)]
            rep.open[0].answer = then
            assert [(x.kind, x.what, len(x.at)) for x in again.more(rep)] == asked
            assert left is None or claimed(rep) == left
        # and when the library is gone, what is left of it is asked about by itself
        again = R.Answers.load(a.path)
        rep = R.make(files[2:])
        again.apply(rep)
        assert not rep.open and [sorted(paths(rep, x.at)) for x in again.more(rep)] == [
            ["dist/c.js", "slider/c.js", "slider/d.js"]]


def test_a_copy_that_waits_goes_on_waiting_when_it_lies_beside_others_that_do(tmp_path):
    """What it waits for first is what it has the bytes of. That nobody answered, so nothing beside it frees it."""
    copy = entry("slider/c.c", sha=entry("vendor/x.c")["sha256"])
    foo = [entry(f"slider/{n}.c", "Foo Corp") for n in "ab"]
    release([entry("vendor/x.c"), copy, entry("own.c")], tmp_path)
    release([copy, *foo, entry("own.c")], tmp_path)
    a, rep = R.Answers.load(tmp_path / "answers.json"), R.make([copy, *foo, entry("own.c")])
    a.apply(rep)
    assert claimed(rep) == ["own.c"] and [len(x.at) for x in rep.open] == [2]
    rep.open[0].answer = MINE
    assert [paths(rep, x.at) for x in a.more(rep)] == [["slider/c.c"]]


def test_an_answers_file_changes_only_where_an_answer_does(tmp_path):
    """So that whoever keeps it with the source sees what a release changed."""
    files = [entry("vendor/z/a.c"), entry("m.c", "Bo Chen"), entry("own.c")]
    release(files, tmp_path, {"vendor": MINE, "Bo Chen": NOT_MINE})
    files.append(entry("lib/a.c", sha=files[0]["sha256"]))
    texts = []
    for _ in range(3):
        release(files, tmp_path)
        texts.append((tmp_path / "answers.json").read_text())
    assert texts[0] == texts[1] == texts[2] and '"lib/a.c"' in texts[0]


def test_two_open_questions_about_one_folder_stay_apart(tmp_path):
    """Kept as one, a name that settled the one settled a file of the other, which nobody had answered for."""
    plain, own = entry("gui/p.c"), entry("gui/m.c", "Al Fry")
    release([own, entry("b.c")], tmp_path, {"Al Fry": MINE})
    release([own, plain, *(entry(f"gui/{i}.c", "Cy Diaz") for i in range(4)), entry("b.c")], tmp_path)
    files = [{**plain, "path": "far/p.c"}, own, *(entry(f"gui/{i}.c", "Bo Chen", sha=f"{i}" * 64) for i in range(4)),
             entry("b.c")]
    release(files, tmp_path)
    a = R.Answers.load(tmp_path / "answers.json")
    a.names["Bo Chen"] = MINE
    rep = R.make(files, a.ours)
    a.apply(rep)
    assert [paths(rep, x.at) for x in rep.open] == [["far/p.c"]]


def test_a_library_that_names_two_in_its_licence_is_asked_about():
    """A fork's own licence names whoever made it first beside the owner, and so may that of a library in it."""
    names = ["Jane Maker", "Moon Harbor"]
    files = [entry("touch/c.js", licence={"of": "touch", "names": names}), entry("main.js", licence={
        "of": "", "names": names}), entry("ours/d.js", licence={"of": "ours", "names": ["Moon Harbor"]})]
    rep = R.make(files, ["Moon Harbor"])
    assert lines(rep) == [("licence", "Jane Maker", ["touch/c.js"], None)] and claimed(rep) == ["main.js", "ours/d.js"]


def test_a_folder_question_says_how_much_of_it_nothing_points_at_and_asks_about_that_at_once():
    """One key gave up the project's own code, which lay beside the libraries that it carries."""
    own = {"of": "", "names": ["Moon Harbor"]}
    lib = [entry(f"game/foolib/{i}.c", "Foo Corp") for i in range(18)] + [entry("game/foolib/README", licence=own)]
    net = [entry(f"game/net/{i}.c", "Foo Corp") for i in range(3)]
    mine = [entry(p, licence=own) for p in ("game/main.c", "game/ui/a.c", "game/ui/b.c")]
    files = [*lib, *net, *mine, *(entry(f"docs/{i}.md", licence=own) for i in range(9))]
    rep = R.make(files, ["Moon Harbor"])
    assert R.describe(rep, rep.lines[0]) == ("game/ (25 files)", [
        "21 of them name Foo Corp (21).",
        "4 of them name nobody, and only lie beside the others. Open the question to answer about those by "
        "themselves."])
    pieces = R.split(rep, rep.lines[0])
    assert [(x.kind, x.what, len(x.at)) for x in pieces] == [
        ("folder", "game/foolib", 19), ("files", "game/*", 3), ("folder", "game/net", 3)]
    assert R.describe(rep, pieces[1]) == ("3 files, such as game/main.c", ["No copyright holder was found in them."])
    assert [x.what for x in R.split(rep, pieces[1])] == ["game/ui", "game/*"]          # which opens as any other
    # what is new there, and says nothing, is asked about with the reason why
    a = R.Answers(known=["Moon Harbor"])
    a.apply(rep)
    rep.lines = pieces
    for x, said in zip(pieces, (NOT_MINE, MINE, NOT_MINE)):
        x.answer = said
    a.keep(rep)
    rep = R.make([*files, entry("game/new.c", licence=own)], ["Moon Harbor"])
    a.apply(rep)
    assert [R.describe(rep, x) for x in rep.open] == [("game/new.c", [
        "No copyright holder was found in it.", "It lies in game/, where most files point at somebody else."])]


def test_a_file_that_waits_and_then_names_nobody_but_the_owner_says_so(tmp_path):
    release([entry("a.c", "Bo Chen"), entry("b.c")], tmp_path, {"Bo Chen": NOT_SURE}, ours=["Moon Harbor"])
    rep, _ = release([entry("a.c", "Moon Harbor", sha="1" * 64), entry("b.c")], tmp_path)
    assert [R.describe(rep, x)[1] for x in rep.open] == [[
        "It was asked about before, and you were not sure.", "It names you, and no other copyright holder."]]


def test_mine_goes_with_a_file_that_moves_and_holds_when_its_new_folder_is_not_the_owners(tmp_path):
    """The answer stood at the old path alone. So the next run gave the file up with its new folder."""
    release([entry("lib/g.c", "Ed Fox"), entry("b.c")], tmp_path, {"Ed Fox": MINE})
    files = [entry("kit/g.c", sha=entry("lib/g.c")["sha256"]), entry("kit/a.c", "Bo Chen"), entry("kit/b.c", "Bo Chen"),
             entry("kit/c.c"), entry("b.c"), entry("lib/g.c", "Al Fry", sha="4" * 64)]   # and another one in its place
    a = R.Answers.load(tmp_path / "answers.json")
    rep = R.make(files)
    a.apply(rep)
    for x in rep.open:
        x.answer = NOT_MINE
    while more := a.more(rep):
        rep.lines = [*more, *rep.lines]
        for x in more:
            x.answer = NOT_MINE
    assert claimed(rep) == ["kit/g.c", "b.c"] and [k.wide for k in a.kept] == [False]
    a.keep(rep)
    a.save()
    rep, _ = release(files, tmp_path)
    assert claimed(rep) == ["kit/g.c", "b.c"] and not rep.open


def test_a_mine_that_ended_does_not_keep_a_file_out_of_the_question_about_the_rest(tmp_path):
    """It was claimed, and the same release run again left it out."""
    release([entry("kit/g.c", "Moon Harbor", "Ed Fox"), entry("b.c")], tmp_path, {"Ed Fox": MINE}, ours=["Moon Harbor"])
    files = [entry("kit/g.c", sha="3" * 64), entry("kit/a.c", "Ed Fox"), entry("kit/b.c", "Ed Fox"), entry("b.c")]
    a, rep = R.Answers.load(tmp_path / "answers.json"), None
    rep = R.make(files, a.ours)
    a.apply(rep)
    for x in rep.open:
        x.answer = NOT_MINE
    assert [(x.kind, paths(rep, x.at)) for x in a.more(rep)] == [("folder", ["kit/g.c"])]


def test_fonts_called_by_their_style_alone_are_no_twins_across_folders():
    files = [entry("fonts/ours/Regular.ttf", "Moon Harbor", kind="binary"),
             entry("desktop/Inter-Bold.ttf", "Rasmus Andersson", kind="binary"),
             *(entry(p, font=True) for p in ("fonts/ours/Regular.woff2", "fonts/inter/Regular.woff2",
                                             "web/Inter-Bold.woff2")), *(entry(f"fonts/{n}.css") for n in "ab")]
    rep = R.make(files, ["Moon Harbor"])
    assert sorted(x[2][0] for x in lines(rep) if x[0] == "font") == ["fonts/inter/Regular.woff2"]
    assert ("names", "Rasmus Andersson", ["desktop/Inter-Bold.ttf", "web/Inter-Bold.woff2"], None) in lines(rep)


def test_a_question_shows_the_line_that_names_someone():
    files = [entry("a.sh", line="Copied from https://help.example/", part=True), entry("own.c"),
             entry("b.c", "Bo Chen", line="Copyright 2020 Bo Chen"), entry("x/c.c", "Bo Chen", line="(c) Bo Chen")]
    rep = R.make(files)
    assert R.describe(rep, rep.lines[0])[1] == ["They name Bo Chen (2).", 'b.c says: "Copyright 2020 Bo Chen"']
    assert R.describe(rep, rep.lines[1])[1][-1] == 'It says: "Copied from https://help.example/"'


# ---------------------------------------------------------------- the answers file, after the second reviews
def test_an_id_that_was_moved_to_another_question_is_noticed(tmp_path):
    release([entry("ours/a.c", "Ann Bolt"), entry("theirs/b.c", "Bo Chen")], tmp_path, {"Ann Bolt": MINE,
                                                                                      "Bo Chen": NOT_MINE})
    path = tmp_path / "answers.json"
    doc = json.loads(path.read_text())
    doc["questions"].reverse()                                     # the order says nothing
    path.write_text(json.dumps(doc))
    assert len(R.Answers.load(path).kept) == 2
    one, two = doc["questions"]
    one["id"], two["id"] = two["id"], one["id"]
    path.write_text(json.dumps(doc))
    with pytest.raises(R.AnswersError, match="has the id of another one"):
        R.Answers.load(path)


def test_answers_that_changed_on_disk_are_not_written_over(tmp_path):
    release([entry("a.c", "Ann Bolt"), entry("b.c", "Bo Chen")], tmp_path, {"Ann Bolt": MINE})
    path = tmp_path / "answers.json"
    a = R.Answers.load(path)
    path.write_text(path.read_text().replace('"mine"', '"not mine"', 1))   # corrected in an editor
    a.names["Bo Chen"] = NOT_MINE
    with pytest.raises(R.AnswersError, match="was changed after this command read it"):
        a.save()
    assert '"answer": "not mine"' in path.read_text()
    a = R.Answers.load(path)
    path.unlink()
    a.names["Bo Chen"] = NOT_MINE
    with pytest.raises(R.AnswersError, match="was changed after"):
        a.save()


def test_a_well_known_part_keeps_mine_only_with_its_bytes():
    says = {"SDL2.dll": {"names": [], "sha256": "1" * 64}, "bass.dll": {"names": ["Moon Harbor"], "sha256": "2" * 64}}
    rep = R.make([entry("own.c")], parts=says)
    a = R.Answers(parts={"SDL2.dll": MINE}, part_files={"SDL2.dll": "1" * 16}, known=["Moon Harbor"])
    S.part_names(rep, a, says.__getitem__)
    assert a.is_part("SDL2.dll") and a.is_part("bass.dll") and not a.new_parts(rep) and "bass.dll" not in a.parts
    says["SDL2.dll"] = {"names": ["Sam Lantinga"], "sha256": "3" * 64}
    says["bass.dll"]["names"] = ["Un4seen Developments"]
    a.own_parts.clear()
    S.part_names(rep, a, says.__getitem__)
    assert a.new_parts(rep) == ["SDL2.dll", "bass.dll"] and not a.is_part("SDL2.dll")
    # one that is left out by its name is asked about under another name too, now and at the next release
    a.parts = {"SDL2.dll": NOT_MINE}
    a.keep(rep)
    for files, parts in (([entry("engine.dll", sha="3" * 64)], says), ([entry("engine.dll", sha="3" * 64)], {})):
        rep = R.make(files, parts=parts)
        if parts:
            S.part_names(rep, a, says.__getitem__)
        a.apply(rep)
        assert [(x.kind, x.what) for x in a.more(rep)] == [("copy", "SDL2.dll")]
    alone = R.make([entry("Some/ProjectSettings/x.asset", part=True)])
    assert lines(alone)[0][0] == "part"


# ---------------------------------------------------------------- at a terminal, after the second reviews
def test_a_slip_can_be_taken_back_and_each_key_says_what_it_did():
    files = [entry("a.c", "Ann Bolt"), entry("b.c", "Bo Chen"), entry("c.c", "Cy Diaz")]
    rep, a, shown = talk(files, ["", "y", "b", "m", "n", "b", "b", "n", "m", "u"])
    assert [(x.what, x.answer) for x in rep.lines] == [("Ann Bolt", NOT_MINE), ("Bo Chen", MINE), ("Cy Diaz", NOT_SURE)]
    assert "This is the first question." in shown and [x.answer for x in a.kept] == [NOT_MINE, MINE, NOT_SURE]
    # nor is there a way back from the questions that the answers give rise to
    files = [entry("vendor/a.c"), entry("vendor/e.c", "Ann Bolt"), entry("b.c"),
             entry("c.c", sha=entry("vendor/a.c")["sha256"]), entry("d.c")]
    then = talk(files, ["b", "n", "b", "n"])[2]
    assert then.count("This is the first question. What you said of the names can be changed in the answers file") == 1
    assert then.count("An earlier answer can be changed in the answers file") == 1
    assert shown.count("Kept as yours.") == 2 and shown.count("Left out as not yours.") == 2
    assert "Left out for now." in shown and shown.count("\n1 of 3") == 2 and shown.count("\n2 of 3") == 3


def test_going_back_takes_an_answer_back_at_once():
    """Whoever stops there, or closes the terminal, has not given it again."""
    files = [entry("a.c", "Ann Bolt"), entry("b.c", "Bo Chen")]
    rep, a = R.make(files), R.Answers(names={"Ann Bolt": NOT_MINE, "Bo Chen": NOT_MINE})
    a.apply(rep)
    typed = ["m", "b", "q"]
    with pytest.raises(S.Stopped):
        S.settle(rep, a, lambda said: None, lambda asked: typed.pop(0))
    assert typed == [] and [(x.what, x.answer) for x in a.kept] == [("Ann Bolt", ""), ("Bo Chen", "")]


def test_names_that_were_not_shown_stay_open():
    files = [entry(f"f{i}.c", f"Person{i:03} Smith") for i in range(60)]
    _, a, _ = talk(files, ["", "y", "x"])
    assert len(a.names) == 20 and set(a.names.values()) == {NOT_MINE}


def test_the_parts_of_an_engine_in_one_folder_are_shown_as_one():
    parts = [f"Game/ProjectSettings/{n}.asset" for n in "abcde"] + ["SDL2.dll", "Game/MonoBleedingEdge/etc/mono/config"]
    _, a, shown = talk([entry("own.c")], ["2"], parts=parts)
    assert "Game/ProjectSettings/   5 files" in shown and "Game/MonoBleedingEdge/   1 file" in shown
    assert {p for p, said in a.parts.items() if said == MINE} == set(parts[:5]) and len(a.parts) == 7


def test_what_is_about_to_be_signed_is_said():
    art = [entry(f"art/hero/{i}.png") for i in range(4)] + [entry("art/ui/x.svg"), entry("snd/a.ogg")]
    files = [*art, entry("src/a.c"), entry("lib/b.c", "Bo Chen"), entry("lib/c.c", "Bo Chen"), entry("lib/d.txt")]
    rep, a, _ = talk(files, ["", "y", "m"])
    assert S.about_to_claim(rep, set(R.settled(rep).ours)) == [
        "10 files will be registered as yours, with your signature: 2 are yours as you said and in 8 no copyright "
        "holder was found.",
        "You said that these are yours, though something in them or around them points elsewhere:",
        "  2 files, such as lib/b.c, with the name of Bo Chen",
        "Among the 10 files are 5 pictures and 1 sound: 4 in art/hero/, 1 in art/ui/ and 1 in snd/. What you did not "
        "make, you can leave out with --exclude.",
    ]
    assert S.about_to_claim(rep, {6}) == [
        "1 file will be registered as yours, with your signature. No copyright holder was found in it."]
    assert S.about_to_claim(rep, {6, 9})[0] == (
        "2 files will be registered as yours, with your signature. No copyright holder was found in any of them.")


def test_archives_that_stay_shut_and_who_else_the_licence_names_are_told_before_signing():
    both = {"of": "", "names": ["Matthias Kadenbach", "Moon Harbor"]}
    files = [entry("src/a.go", licence=both), entry("libs.tar.gz", kind="binary", licence=both),
             entry("in.zip", kind="zip"), entry("in.zip!/b.c"), entry("in.zip!/deep.zip", kind="zip"),
             entry("empty.7z", size=0)]
    rep = R.make(files, ["Moon Harbor"])
    assert not rep.lines                       # a fork is asked about by what its files say, not as a whole
    assert S.about_to_claim(rep, set(range(len(files))))[1:] == [
        "2 archives among them are not opened here, so nobody asked about what is in them: libs.tar.gz, "
        "in.zip!/deep.zip.",
        "The licences at the top of the project also name Matthias Kadenbach. A file that is all theirs is not yours "
        "to claim: leave such files out with --exclude."]
    assert len(S.about_to_claim(rep, {3})) == 1
    # and whom the texts name that follow the project's own there, also where it names nobody itself
    names = [f"Maker{chr(65 + i)} Smith" for i in range(9)]
    for more, said in ((["Ann Bolt"], "Ann Bolt"), (["Ann Bolt", "Bo Chen"], "Ann Bolt and Bo Chen"),
                       (names, f"{', '.join(names[:8])} and 1 more")):
        rep = R.make([entry("a.c", licence={"of": "", "names": [], "in": "LICENSE", "also": more})], ["Moon Harbor"])
        assert not rep.lines and f" also name {said}. A file that is all " in S.about_to_claim(rep, {0}, asks=True)[1]


def test_files_that_somebody_registered_first_can_be_told_apart():
    shown, typed = [], ["x", "s", "o", "s", "n", "y", "n"]

    def ask(asked):
        shown.append(asked)
        return typed.pop(0) if typed else None
    assert S.ask_yours(["a", "b", "c\x1b[2J"], shown.append, ask) == {0: False, 1: True, 2: False}
    assert "    b" in shown and "\n3 of 3: c [2J" in shown and "\x1b" not in "".join(shown)
    typed[:] = ["y"]
    assert S.ask_yours(["a", "b"], shown.append, ask) == {0: True, 1: True}
    with pytest.raises(S.Stopped):
        S.ask_yours(["a"], shown.append, ask)


# ---------------------------------------------------------------- what leaves the machine
def test_what_files_say_never_leaves_the_machine(tmp_path):
    (tmp_path / "a.py").write_text("# Copyright 2020 Ann Bolt\n" + "x = 1\n" * 400)
    b = fingerprint(tmp_path, Options(hints=True))
    assert b["files"][0]["local"]
    for sent in (registration_bundle(b), private_bundle(b)):
        assert "local" not in json.dumps(sent) and "Ann" not in json.dumps(sent)


def own(registry, name="Moon Harbor Games"):
    limits = registry["settings"].limits  # these tests register many stamps a minute
    limits.update(dict.fromkeys(limits, 100_000))
    c = make_client(registry, generate_key())
    return c, c.create_owner(name, "a@moon.example", "https://moon.example")["owner"]["id"]


def code(seed: int, head: str = "") -> bytes:
    return (
        head
        + "\n\n".join(
            f"def step_{seed}_{j}(value, other):\n    return (value * {seed * 37 + j} + other) % {9000 + seed * j}"
            for j in range(40)
        )
        + "\n"
    ).encode()


def made(seed, path, head=""):
    return entry_from_bytes(code(seed, head), path, Options(cap=REF_CAP))


R_STAMP = 50  # features that a stamp counts as by itself (store.STAMP_FEATURES)
REPORT = {"digest": "sha256:" + "a" * 64, "questions": 2, "open": 1, "mine": {"names": 1}, "names": 1}


def test_a_file_that_is_shipped_and_not_claimed_is_listed_and_claims_nothing(registry):
    c, _ = own(registry)
    lib = made(2, "lib.py")
    res = c.register({"files": [made(1, "own.py")], "shipped": [lib["sha256"]]}, title="Moonrise", report=REPORT)
    stamp = res["stamp"]
    assert stamp["files"] == 1 and stamp["shipped"] == 1 and "third_party" not in stamp and res["shipped"] == 1
    assert stamp["report"] == REPORT and res["third_party"] == 0
    store = registry["app"].state.store
    row = store.db.one("SELECT stamp_id, sha256 FROM shipped")
    assert dict(row) == {"stamp_id": stamp["id"], "sha256": lib["sha256"]}
    assert store.db.one("SELECT COUNT(*) AS n FROM files WHERE sha256 = ?", (lib["sha256"],))["n"] == 0
    seen = make_client(registry)
    assert seen.check({"files": [entry_from_bytes(code(2), "x.py")]})["verdict"]["band"] == "none"
    assert seen.check({"files": [entry_from_bytes(code(1), "x.py")]})["verdict"]["band"] == "exact"
    # so its own maker can register it
    other, _ = own(registry, "Lib Works")
    assert other.register({"files": [lib]}, title="Lib")["stamp"]
    page = registry["http"].get(f"/s/{stamp['id']}", headers={"accept": "text/html"}).text
    assert "Shipped, not claimed" in page and "answered 2 questions" in page and "1 more question" in page
    plain = c.register({"files": [made(3, "z.py")]}, title="Plain")["stamp"]
    assert not plain.get("report") and not plain.get("shipped")


def test_a_claim_that_says_nonsense_of_a_report_shows_none(registry):
    c, _ = own(registry)
    for i, bad in enumerate(
        (
            {k: v for k, v in REPORT.items() if k != "names"},
            {**REPORT, "names": "1"},
            {**REPORT, "digest": "x"},
            {**REPORT, "questions": -1},
            {**REPORT, "questions": True},
            {**REPORT, "open": None},
            {**REPORT, "mine": {"<b>": 1}},
            {**REPORT, "mine": {"names": "1"}},
            {**REPORT, "mine": {"names": 3}},
            {**REPORT, "mine": {"abc"[i // 26] + chr(97 + i % 26): 0 for i in range(33)}},
            {**REPORT, "mine": []},
            [REPORT],
            "yes",
        )
    ):
        s = c.register({"files": [made(20 + i, "a.py")]}, title="T", report=bad)["stamp"]
        assert not s.get("report"), bad
    most = {**REPORT, "questions": 99, "mine": {k: 1 for k in (*R.KINDS, "files", R.REST)}}   # all that there are
    assert c.register({"files": [made(50, "a.py")]}, title="T", report=most)["stamp"]["report"] == most


@pytest.mark.parametrize(
    "shipped, said",
    [
        ("a" * 64, "shipped"),
        ([1], "shipped"),
        (["A" * 64], "shipped"),
        (["a" * 63], "shipped"),
        ([f"{i:064x}" for i in range(2001)], "2,?000"),
    ],
)
def test_a_list_of_shipped_files_that_is_none_is_refused(registry, shipped, said):
    c, _ = own(registry)
    with pytest.raises(RegistryError, match=said):
        c._request("POST", "/v1/stamps", c_body(c, shipped))
    assert stamps(registry) == 0


def c_body(c, shipped):
    """A registration's first upload with this list, and a claim that says so many."""
    sent = []

    class Stop(Exception):
        pass

    real = c._request

    def watch(method, path, body=None, **kw):
        if method == "POST" and path == "/v1/stamps":
            sent.append(body)
            raise Stop
        return real(method, path, body, **kw)

    c._request = watch
    try:
        c.register({"files": [made(1, "own.py")], "shipped": ["b" * 64]}, title="T")
    except Stop:
        pass
    finally:
        c._request = real
    return {**sent[0], "bundle": {**sent[0]["bundle"], "shipped": shipped}}


def test_a_claim_that_gives_true_for_one_is_refused(registry):
    """To Python they are equal. An audit reads the claim as it is, and then blamed the registry."""
    from grantstamp import claims, tokens

    c, _ = own(registry)
    body = c_body(c, ["b" * 64])
    fields = {k: v for k, v in tokens.peek(body["claim"]).items() if k not in ("act", "iat")}
    for name in ("shipped", "n"):
        odd = claims.sign(c.key, "register", **{**fields, name: True})
        with pytest.raises(RegistryError, match=name):
            c._request("POST", "/v1/stamps", {**body, "claim": odd})
    assert stamps(registry) == 0


def test_the_claim_says_how_many_files_are_listed_as_shipped(registry):
    """So a registry, or anyone between, cannot add to the list or take from it."""
    c, _ = own(registry)
    body = c_body(c, ["b" * 64])
    for wrong in (["b" * 64, "c" * 64], [], ["d" * 64]):
        with pytest.raises(RegistryError, match="claim"):
            c._request("POST", "/v1/stamps", {**body, "bundle": {**body["bundle"], "shipped": wrong}})
    assert stamps(registry) == 0


def test_the_list_holds_no_small_file_and_none_twice():
    """The same bytes of a smaller file make no copy in a check, and its hash says what an empty or a common one
    holds."""
    big, small = entry("lib/a.c"), entry("lib/b.txt", size=R.COPY - 1)
    assert R.shipped([], [big, small, {**big, "path": "lib/c.c"}, entry("lib/d", size=R.COPY)]) == sorted(
        [big["sha256"], R.sha256_hex(b"lib/d")])


def test_an_older_registry_is_not_sent_the_list(registry):
    c, _ = own(registry)
    c._features = c.features() - {"shipped-files"}
    res = c.register({"files": [made(1, "own.py")], "shipped": ["b" * 64]}, title="Moonrise")
    assert res["stamp"]["files"] == 1 and not res["stamp"].get("shipped")


def test_a_withdrawn_stamp_keeps_no_list_once_it_is_purged(registry):
    c, _ = own(registry)
    sid = c.register({"files": [made(1, "own.py")], "shipped": ["b" * 64]}, title="Moonrise")["stamp"]["id"]
    store = registry["app"].state.store
    assert store.db.one("SELECT COUNT(*) AS n FROM shipped")["n"] == 1
    held = store.owner_usage(c.whoami()["id"])["features"]
    store.purge_files(sid)  # as an operator does, though the stamp stays
    assert store.db.one("SELECT COUNT(*) AS n FROM shipped")["n"] == 0
    assert store.owner_usage(c.whoami()["id"])["features"] == R_STAMP < held - 5  # what the stamp itself counts as


def test_a_shipped_file_counts_as_a_file_does_against_the_owners_share(registry):
    """Without features and without a claim, and still a row that the registry keeps."""
    c, oid = own(registry)
    c.register({"files": [made(1, "own.py")]}, title="A")
    store, settings = registry["app"].state.store, registry["settings"]
    used = store.owner_usage(oid)["features"]
    settings.quota_features_unverified = used + 2000
    with pytest.raises(RegistryError, match="fair-use limit"):
        c.register({"files": [made(3, "b.py")], "shipped": [f"{i:064x}" for i in range(2000)]}, title="B")
    settings.quota_features_unverified = 0
    c.register({"files": [made(3, "b.py")], "shipped": [f"{i:064x}" for i in range(100)]}, title="B")
    alone = store.owner_usage(oid)["features"]
    c.register({"files": [made(4, "c.py")]}, title="C")
    assert alone - used > 2 * (store.owner_usage(oid)["features"] - alone)  # a hundred of them are more than a file


def test_an_audit_ties_the_list_and_the_report_to_what_the_owner_signed(registry):
    c, _ = own(registry)
    sid = c.register({"files": [made(1, "a.py")], "shipped": ["b" * 64]}, title="M", report=REPORT)["stamp"]["id"]
    db = registry["app"].state.store.db

    def problems():
        return c.audit([sid], witness=None, check_dns=False)["stamps"][0]["problems"]

    assert problems() == []
    db.execute("UPDATE stamps SET report = NULL")  # as a registry shows that stored the stamp before 0.7.9
    assert problems() == []
    db.execute("UPDATE stamps SET report = ?", (json.dumps({**REPORT, "open": 0}),))
    assert problems() == ["what the stamp says of the owner's report differs from what the owner signed"]
    for odd in (0, 2):
        db.execute("UPDATE stamps SET report = ?, shipped = ?", (json.dumps(REPORT), odd))
        assert problems() == ["the number of files shipped and not claimed differs from what the owner signed"]
    # one that came here before this registry kept such lists, or whose files were purged, says so
    db.execute("UPDATE stamps SET shipped = NULL")
    assert problems() == [] and c.stamp(sid)["shipped"] is None
    assert "Shipped, not claimed" not in registry["http"].get(f"/s/{sid}", headers={"accept": "text/html"}).text
    plain = c.register({"files": [made(2, "b.py")]}, title="Plain")["stamp"]
    assert plain["shipped"] == 0
    real = c.stamp

    def says(value):
        c.stamp = lambda s, **_k: {**real(s), "shipped": value}
        return c.audit([sid], witness=None, check_dns=False)["stamps"][0]["problems"]
    assert says(1) == [] and len(says(True)) == len(says("1")) == 1  # a whole number, and nothing that equals one


def test_the_places_of_files_stay_right_when_a_registry_takes_fewer_at_once(registry, monkeypatch):
    first, _ = own(registry, "Rival Works")
    rival = [made(i, f"r{i}.py") for i in range(3)]
    sid = first.register({"files": rival}, title="Engine")["stamp"]["id"]
    c, _ = own(registry)
    files = [made(50, "a.py"), made(51, "b.py"), rival[0], made(52, "c.py"), rival[2], made(53, "d.py"), rival[1]]
    real = c._request

    def small(method, path, body=None, **kw):
        if method == "POST" and len(body["bundle"]["files"]) > 2:
            raise RegistryError(413, "too much at once")
        return real(method, path, body, **kw)

    monkeypatch.setattr(c, "_request", small)
    got, _, _ = c.registered_before({"files": files}, title="M")
    assert [(x["stamp"], x["places"]) for x in got] == [(sid, [2, 4, 6])]


def test_the_registry_is_asked_with_digests_alone_who_was_first(registry, monkeypatch):
    first, _ = own(registry, "Rival Works")
    rival = [made(i, f"r{i}.py") for i in range(5)]
    sid = first.register({"files": rival[:3]}, title="Engine")["stamp"]["id"]
    sid2 = first.register({"files": rival[3:]}, title="Tools")["stamp"]["id"]
    c, _ = own(registry)
    marked = made(9, "m.py", f"# GRANTSTAMP:1:{sid}\n")
    files = [made(50, "own.py"), rival[0], rival[2], rival[4], marked]
    sent = []
    real = c._request
    monkeypatch.setattr(
        c, "_request", lambda m, p, body=None, **kw: (sent.append((m, p, body)), real(m, p, body, **kw))[1]
    )
    got, rest, _ = c.registered_before({"files": files}, title="Moonrise")
    assert rest is None  # it was asked with digests alone
    assert {x["stamp"]: (x["places"], x["marked"]) for x in got} == {sid: ([1, 2, 4], [4]), sid2: ([3], [])}
    posts = [b for m, _, b in sent if m == "POST"]
    assert posts and all(b["dry_run"] is True for b in posts)
    assert {k for b in posts for e in b["bundle"]["files"] for k in e} == {"path", "size", "kind", "sha256", "markers"}
    assert c.registered_before({"files": files[:1]}, title="Moonrise") == ([], None, {})
    # a stamp that shares its content under the same policy refuses nothing
    pol = {"preset": "standard", "contact": "legal@x.example"}
    shared = made(70, "s.py")
    first.register({"files": [shared]}, title="Shared", policy=pol, exclusive=False)
    assert c.registered_before({"files": [shared]}, title="M", policy=pol, exclusive=False) == ([], None, {})
    assert len(c.registered_before({"files": [shared]}, title="M", policy=pol)[0]) == 1


# ---------------------------------------------------------------- what a tester found who used it for the first time
def test_small_files_of_others_are_asked_about_too():
    """Nearly 300 icons of a few hundred bytes were claimed unasked, though the licence beside them named their maker. A
    check finds such files: only the same bytes alone make no copy under 1 KiB."""
    icons = under("vendor/feather", "Cole Bemis", files=[entry(f"icons/{i}.svg", size=300) for i in range(9)])
    rep, _, _ = talk([*icons, entry("main.js", "Moon Harbor")], ["2", "y", "n"])
    assert [(x.what, len(x.at), x.answer) for x in rep.lines] == [("icons", 9, NOT_MINE)]
    assert claimed(rep) == ["main.js"]
    # and small files that say nothing hide no folder of others' code, nor do they make one
    small = [entry(f"lib/z/t{i}", size=300) for i in range(30)]
    named = [entry(f"lib/z/{i}.c", "Mark Adler") for i in range(4)]
    assert [x[:2] for x in lines(R.make([*named, *small]))] == [("folder", "lib/z")] and R.make(small).lines == []


def test_a_licence_that_names_nobody_points_at_the_files_beside_it():
    """The files under it counted as the owner's, by the project's own licence further up."""
    lib = under("libs/apache", files=[entry(f"libs/apache/{n}.py") for n in "abc"])
    own = under("", "Mira Okafor", files=[entry("src/a.py"), entry("src/b.py")])
    rep = R.make([*lib, *own], ["Mira Okafor"])
    assert lines(rep) == [("folder", "libs/apache", [f"libs/apache/{n}.py" for n in "abc"], None)]
    assert R.describe(rep, rep.lines[0]) == ("libs/apache/ (3 files)", [
        "The licence nearest to them is libs/apache/LICENSE, which names nobody."])
    assert R.describe(R.make(lib[:1]), R.make(lib[:1]).lines[0])[1] == [
        "The licence nearest to it is libs/apache/LICENSE, which names nobody."]


def test_a_library_is_the_folder_above_one_with_an_everyday_name():
    """Its own folder is often called "src". Answers about what lies there left the rest of the library claimed."""
    lib = [entry(f"code/zstuff/src/{n}.c", "Mark Adler") for n in "ab"]
    rest = [entry(f"code/zstuff/{n}") for n in ("src/c.h", "src/d.h", "Makefile", "tool/run.py")]
    rep, _, shown = talk([*lib, *rest, entry("main.c", "Moon Harbor")], ["2", "y", "n", "n"])
    assert "code/zstuff/ (4 of its 6 files)" in shown and claimed(rep) == ["main.c"]
    # but not the owner's program, where a few files in its "src" are somebody else's
    app = [entry(f"code/moonrise/src/{i}.c") for i in range(9)]
    app += [entry(f"code/moonrise/src/x{i}.c", "Bo Chen") for i in "ab"]
    rep, _, shown = talk([*app, entry("code/moonrise/run.py"), entry("main.c", "Moon Harbor")], ["2", "y", "n"])
    assert "lie beside" not in shown and len(claimed(rep)) == 11


def test_mine_for_a_folder_keeps_no_file_that_names_somebody_else(tmp_path):
    """A font and a copied script were claimed with the folder of the owner's pictures that they lay in."""
    art = under("art", "Art House", files=[entry(f"art/{i}.png") for i in range(9)])
    files = [*art, entry("art/noise.js", "Jonas Wagner"), entry("art/title.ttf", "Google")]
    files.append(entry("main.py", "Moon Harbor"))
    rep, a, shown = talk(files, ["4", "y", "m", "n", "n"])
    assert "But not 2 files there that point at somebody else by themselves. They come next." in shown
    assert claimed(rep) == [*(f"art/{i}.png" for i in range(9)), "main.py"]
    assert [(x.kind, x.what, x.answer) for x in rep.lines] == [
        ("folder", "art", MINE), ("names", "Google", NOT_MINE), ("names", "Jonas Wagner", NOT_MINE)]
    # the same when "mine" is written into the file: those two are asked about by themselves
    a, rep = R.Answers(path=tmp_path / "answers.json", known=["Moon Harbor"]), R.make(files, ["Moon Harbor"])
    a.apply(rep)
    a.keep(rep)
    a.save()
    path = a.path
    for said, still in ((MINE, ["art/noise.js", "art/title.ttf"]), (NOT_MINE, [])):
        doc = json.loads(path.read_text())
        for x in doc["questions"]:
            x["answer"] = x["answer"] or said
        path.write_text(json.dumps(doc))
        a, rep = R.Answers.load(path), R.make(files, ["Moon Harbor"])
        a.known = ["Moon Harbor"]
        a.apply(rep)
        assert sorted(paths(rep, [i for x in rep.open for i in x.at])) == still, said
        a.keep(rep)
        a.save()
    assert len(claimed(rep)) == 10
    # where most of the folder names one other person, the question said so, and "mine" is an answer to that
    named = [entry(f"kit/{i}.c", "Bo Chen") for i in range(9)] + [entry("kit/run.sh")]
    rep, _, shown = talk(named, ["", "y", "m"])
    assert "But not" not in shown and len(claimed(rep)) == 10


def test_a_file_that_moved_waits_also_when_something_new_took_its_place(tmp_path):
    old = entry("vendor/z.c")["sha256"]
    release([entry("vendor/z.c"), entry("own.c")], tmp_path)   # and nobody answers
    rep, _ = release([entry("vendor/z.c", sha="2" * 64), entry("src/z.c", sha=old), entry("own.c")], tmp_path)
    assert claimed(rep) == ["own.c"] and "src/z.c" in paths(rep, [i for x in rep.open for i in x.at])


def test_what_the_owner_kept_in_a_folder_stays_theirs_when_a_new_file_there_is_not(tmp_path):
    kit = under("kit", "Kit Works", files=[entry(f"kit/{i}.c") for i in range(9)])
    kit += [entry(f"src/{i}.c") for i in range(9)]
    release(kit, tmp_path, {"kit": MINE})
    two = [*kit, entry("kit/x.c", "Bo Chen")]
    rep, _ = release(two, tmp_path, {"kit": MINE})
    assert [(x.what, len(x.at)) for x in rep.lines if not x.before] == [("kit", 1)]
    three = [*two, entry("kit/y.c", "Cy Diaz")]
    rep, _ = release(three, tmp_path, {"kit": NOT_MINE})
    assert "kit/y.c" not in claimed(rep) and len(claimed(rep)) == 19
    rep, _ = release(three, tmp_path)
    assert not rep.open and len(claimed(rep)) == 19


def test_a_folder_that_is_not_the_owners_stays_so_beside_a_file_of_theirs(tmp_path):
    """"Mine" for one file that the owner had moved into a library's folder ended the "not mine" for that folder. What
    the library brought later was registered, and nobody was told (0.7.9, the fifth trial)."""
    lib = [*(entry(f"lib/fat/{n}.c", "Bo Chen") for n in ("open", "read", "seek", "write")), entry("lib/fat/table.c")]
    own = [entry(f"src/{n}.c") for n in "abcd"]
    release([*lib, *own], tmp_path, {"lib/fat": NOT_MINE})
    disk = entry("lib/fat/disk.c", sha=own[0]["sha256"])   # called src/a.c before
    files = [*lib, disk, *own[1:]]
    a = R.Answers.load(tmp_path / "answers.json")
    rep = R.make(files)
    rep.was_mine = {5: "src/a.c"}
    a.apply(rep)
    assert [(x.kind, x.what, paths(rep, x.at), x.wide) for x in rep.open] == [
        ("before", "lib/fat", ["lib/fat/disk.c"], False)]
    assert R.describe(rep, rep.open[0])[1] == [
        "You registered it before, as src/a.c. Now it lies in lib/fat/, and you said that what is there is not yours."]
    rep.open[0].answer = MINE
    a.keep(rep)
    a.save()
    assert [(x.about, x.answer, x.wide) for x in a.kept] == [
        ("lib/fat/ (5 of its 6 files): open.c, read.c, seek.c and 2 more", NOT_MINE, True),
        ("lib/fat/disk.c", MINE, False)]
    rep, _ = release([*files, entry("lib/fat/unicode.c")], tmp_path)
    assert not rep.open and paths(rep, rep.follow) == ["lib/fat/unicode.c"]
    assert claimed(rep) == ["lib/fat/disk.c", "src/b.c", "src/c.c", "src/d.c"]


def test_mine_for_a_file_beside_others_covers_nothing_that_comes_there(tmp_path):
    """The same without a "not mine" for the folder: its files were answered one by one."""
    gui = [entry(f"gui/{n}.c", "Bo Chen") for n in "abcdefghi"]
    own = [entry(f"src/{n}.c") for n in "abc"]
    rep, a, _ = talk([*gui, *own], ["", "y", "o", *"nnnnnnnnn"], R.Answers(path=tmp_path / "answers.json"))
    assert claimed(rep) == [e["path"] for e in own]
    files = [*gui, *own, entry("gui/mine.c")]
    rep, _ = release(files, tmp_path, {"gui": MINE})
    assert claimed(rep) == [*(e["path"] for e in own), "gui/mine.c"]
    rep, _ = release([*files, entry("gui/new.c")], tmp_path)
    assert [paths(rep, x.at) for x in rep.open] == [["gui/new.c"]] and "gui/new.c" not in claimed(rep)
    assert R.describe(rep, rep.open[0])[1] == [
        "No copyright holder was found in it.", "It lies in gui/, where most files point at somebody else."]


def test_a_name_that_the_owner_kept_and_gave_up_covers_nothing_new(tmp_path):
    """Of the files that name somebody, the owner kept one and gave up others. A new one is asked about."""
    files = [entry(f"{n}.c", "Bo Chen") for n in "xyz"] + [entry(f"{i}.c") for i in range(9)]
    word = frozenset(["names: bo chen"])
    for kept, asked in (([(NOT_MINE, "xy"), (MINE, "z")], [["new.c"]]), ([(NOT_MINE, "xyz")], [])):
        a = R.Answers(path=tmp_path / f"{len(kept)}.json")
        a.kept = [R.Kept("names", "Bo Chen", said, len(some) > 1, {
            f"{n}.c": (R.sha256_hex(f"{n}.c".encode())[:16], word)
                                                                   for n in some}) for said, some in kept]
        rep = R.make([*files, entry("new.c", "Bo Chen")])
        a.apply(rep)
        assert [paths(rep, x.at) for x in rep.open] == asked and paths(rep, rep.follow) == ["new.c"] * (not asked)


def test_a_question_that_a_name_settled_stays_settled(tmp_path):
    """A file that says nothing was asked about for the others in its folder. Their names turned out the owner's."""
    kit = [entry(f"kit/{n}.c", "Cy Diaz") for n in "abe"] + [entry("kit/c.c", "Bo Chen"), entry("kit/w.c")]
    own = [entry(f"src/{i}.c") for i in range(9)]
    rep, _ = release([*kit, *own], tmp_path)   # and nobody answers
    assert "kit/w.c" not in claimed(rep)
    two = [*(entry(f"kit/{n}.c", "Cy Diaz", "Di Evans") for n in "abe"), *kit[3:], entry("kit/x.c"), *own]
    said = {"Di Evans": MINE, "Bo Chen": NOT_MINE}
    rep, _ = release(two, tmp_path, said, ours=["Cy Diaz"])
    assert not rep.open and "kit/w.c" in claimed(rep)
    rep, _ = release(two, tmp_path)
    assert not rep.open and "kit/w.c" in claimed(rep)


def test_the_tool_reads_every_answer_that_it_wrote(tmp_path):
    files = {f"kit/{i}.c": ("0" * 16, frozenset([f"maker: name {i}"])) for i in range(4)}
    a = R.Answers(path=tmp_path / "answers.json", kept=[R.Kept("folder", "kit", MINE, False, files, done=True)])
    a.save()
    assert R.Answers.load(a.path).kept[0].done
    a.kept[0].done = False   # as somebody wrote it there
    a.save()
    with pytest.raises(R.AnswersError, match="cannot be kept in one go"):
        R.Answers.load(a.path)


def test_what_is_taken_out_at_the_end_has_one_answer(tmp_path):
    files = [entry("lib/a.c", "Bo Chen"), entry("lib/b.c", "Bo Chen"), entry("c.c")]
    rep, a, _ = talk(files, ["", "y", "m"], R.Answers(path=tmp_path / "answers.json"))
    assert S.take_out(rep, a, [1], "lib/b.c", set()) == "1 file: lib/b.c"
    assert [(x.answer, paths(rep, x.at)) for x in rep.lines] == [(MINE, ["lib/a.c"]), (NOT_MINE, ["lib/b.c"])]
    assert [sorted(x.files) for x in a.kept] == [["lib/a.c"], ["lib/b.c"]] and claimed(rep) == ["lib/a.c", "c.c"]
    S.take_out(rep, a, [0], "lib/a.c", set())   # and an answer with no file left goes
    assert [x.answer for x in rep.lines] == [NOT_MINE, NOT_MINE] and claimed(rep) == ["c.c"]


# ---------------------------------------------------------------- after the second first-time tester
def test_a_folder_named_at_the_end_covers_what_comes_there_and_where_it_moves(tmp_path):
    """Typed as "lua", the answer held for the 3 files alone. A new one there, and the library's next version, were
    claimed at the next release without a word."""
    lua = [entry(f"src/in/lua/{n}.c") for n in "abc"]
    own = [entry("src/main.c"), entry("src/in/pack/lua/x.c")]
    rep, a, _ = talk([*lua, *own], [], R.Answers(path=tmp_path / "answers.json"))
    at = [i for i, e in enumerate(rep.files) if "/lua/" in e["path"]]
    said = S.take_out(rep, a, at, "lua", {"src/in/lua", "src/in/pack/lua"})
    assert said == "4 files: 3 in src/in/lua/ and 1 in src/in/pack/lua/" and claimed(rep) == ["src/main.c"]
    assert {(x.kind, x.what, x.wide) for x in rep.lines} == {("folder", "src/in/lua", True),
                                                             ("folder", "src/in/pack/lua", True)}
    a.save()
    rep, _ = release([*lua, entry("src/in/lua/new.c"), *own], tmp_path)
    assert claimed(rep) == ["src/main.c"] and paths(rep, rep.follow) == ["src/in/lua/new.c"]
    # the next version lies in a new folder, and two files have the same bytes there. The rest is asked about
    two = [{**lua[0], "path": "src/in/lua-next/a.c"}, {**lua[1], "path": "src/in/lua-next/b.c"},
           entry("src/in/lua-next/c.c"), entry("src/in/lua-next/d.c"), *own]
    rep, _ = release(two, tmp_path)
    assert [(x.kind, x.what, paths(rep, x.at)) for x in rep.open] == [
        ("folder", "src/in/lua-next", ["src/in/lua-next/c.c", "src/in/lua-next/d.c"])]


def _dir(e):
    return e["path"].rpartition("/")[0]


def test_the_rest_of_a_folder_for_libraries_is_asked_about_when_most_of_it_is_not_theirs():
    def after(folder, theirs, silent, more=()):
        files = [*(entry(f"{folder}/{n}/a.c", f"{n} Corp") for n in theirs),
                 *(entry(f"{folder}/{n}/b.c") for n in silent),
                 *(entry(f"src/{i}.c") for i in range(9)), *more]
        rep = R.make(files)
        a = R.Answers()
        a.apply(rep)
        for x in rep.lines:
            x.answer = NOT_MINE
        return [(x.what, paths(rep, x.at)) for x in a.more(rep)]
    assert after("src/lib", ["Lua", "Zlib"], ["regex"]) == [("src/lib", ["src/lib/regex/b.c"])]
    assert after("src/lib", ["Lua", "Zlib"], ["regex", "mine"]) == []     # half of it is not more than half
    assert after("src/lib", ["Lua"], []) == [] and after("src/lib", ["Lua"], ["regex"]) == []
    # nearly all of a folder that is called anything else has to be somebody else's, in five pieces or more
    assert after("src/game", ["Lua", "Zlib"], ["regex"]) == []
    for n, asked in ((5, True), (4, False)):
        old = [entry(f"src/game/{i}/a.c") for i in range(n)]
        a = R.Answers(kept=[R.Kept("folder", _dir(e), NOT_MINE, True, {e["path"]: (e["sha256"][:16], frozenset())})
                            for e in old])
        for new in (["new"], ["new", "mine"]):
            rep = R.make([*old, *(entry(f"src/game/{x}/b.c") for x in new), entry("src/own.c")])
            a.apply(rep)
            assert bool(a.more(rep)) == (asked and len(new) == 1), (n, new)
    # and nothing in it may name the owner
    files = [entry("lib/a/a.c", "Lua Corp"), entry("lib/b/b.c", "Png Corp"), entry("lib/c/c.c"),
             entry("lib/d/d.c", "Moon Harbor")]
    rep = R.make(files, ["Moon Harbor"])
    a = R.Answers(known=["Moon Harbor"])
    a.apply(rep)
    for x in rep.lines:
        x.answer = NOT_MINE
    assert a.more(rep) == []


def test_what_an_engine_made_from_a_file_goes_with_it():
    """Unity and Godot keep a file beside each of a project's. Half of a game's files were such, and were claimed."""
    files = [entry("art/a.ttf", "Kenney", kind="binary"), entry("art/a.ttf.import"), entry("art/b.png"),
             entry("art/b.png.import"), entry("kit.meta"), entry("kit/x.cs", "Bo Chen"), entry("kit/x.cs.meta"),
             entry("SDL2.dll.meta"), entry("own.meta"), entry("own/y.cs"), entry("own/y.cs.meta"), entry("alone.meta")]
    rep = R.make(files, parts=["SDL2.dll"])
    own = ["art/b.png", "art/b.png.import", "own.meta", "own/y.cs", "own/y.cs.meta", "alone.meta"]
    a = R.Answers()
    a.apply(rep)
    assert claimed(rep) == own                     # while nobody has answered
    assert [paths(rep, x.at) for x in rep.open] == [["kit/x.cs"], ["art/a.ttf"]]   # and nobody is asked about them
    for x in rep.open:
        x.answer = NOT_MINE
    assert claimed(rep) == own and "art/a.ttf.import" in paths(rep, R.settled(rep).theirs)
    for x in rep.lines:
        x.answer = MINE
    assert claimed(rep) == [e["path"] for e in files if e["path"] != "SDL2.dll.meta"]
    # a level of a game is not made from the folder with its light, nor is a page from the folder of its pictures
    rep = R.make([entry("maps/dm1.map"), entry("maps/dm1/a.tga", "Bo Chen"), entry("maps/dm1/b.tga", "Bo Chen")])
    assert rep.tied == {} and claimed(rep) == ["maps/dm1.map"]
    # they count for nothing where a folder is weighed, and an opened question puts each with its file
    fonts = [x for n in "abcd" for x in (entry(f"fonts/{n}.ttf", "Kenney"), entry(f"fonts/{n}.ttf.import"))]
    rep = R.make([*fonts, entry("own.c")])
    assert [(x.kind, x.what, len(x.at)) for x in rep.lines] == [("folder", "fonts", 8)]
    assert R.describe(rep, rep.lines[0])[1] == [
        "4 of them name Kenney (4).", "A tool made 4 of them from the others, so they go with those."]
    pieces = R.split(rep, rep.lines[0])
    assert [paths(rep, x.at) for x in pieces] == [[f"fonts/{n}.ttf", f"fonts/{n}.ttf.import"] for n in "abcd"]
    # so what was said of each file holds for both, at the next release too
    for x, said in zip(pieces, (MINE, NOT_MINE, NOT_MINE, MINE)):
        x.answer = said
    rep.lines, a = pieces, R.Answers()
    a.keep(rep)
    assert {p for x in a.kept for p in x.files} == {f"fonts/{n}.ttf" for n in "abcd"}
    again = R.make([*fonts, entry("own.c")])
    a.apply(again)
    assert again.open == [] and claimed(again) == claimed(rep) == [
        "fonts/a.ttf", "fonts/a.ttf.import", "fonts/d.ttf", "fonts/d.ttf.import", "own.c"]
    # a file of theirs with the same bytes as one that a tool made does not wait for the answer about that
    same = [entry("vendor/z/h.c", "Bo Chen", place="vendor"), entry("vendor/z/h.c.meta", place="vendor"),
            entry("lib/j.c", sha=entry("vendor/z/h.c.meta")["sha256"]), entry("own.c")]
    for said in (None, NOT_SURE, NOT_MINE):
        rep = R.make(same)
        rep.lines[0].answer = said
        assert claimed(rep) == ["lib/j.c", "own.c"] and R.Answers().more(rep) == []
    kit = [*(entry(f"kit/{n}.c", "Bo Chen") for n in "ab"), *(entry(f"kit/{n}.c") for n in "xyz")]
    made = entry("kit/x.c.meta")
    rep, a = R.make([*kit, made, entry("j.c", sha=made["sha256"])]), R.Answers()
    a.apply(rep)
    assert claimed(rep) == ["j.c"]                 # what lies beside the two waits with them
    a.keep(rep)
    kept = {p for x in a.kept for p in x.files}
    assert kept == {f"kit/{n}.c" for n in "abxyz"}      # and what goes with another file has no answer to wait for
    # nor does a "mine" for what a tool made say whose such a file is
    theirs = [x for n in "ab" for x in (entry(f"art/{n}.png", "Ed Fox"), entry(f"art/{n}.png.meta"))]
    theirs[1]["sha256"] = kit[2]["sha256"]
    rep = R.make([*theirs, kit[2]])
    a.apply(rep)
    assert [x.what for x in rep.open] == ["art"]
    rep.lines[0].answer = MINE
    assert [paths(rep, x.at) for x in a.more(rep)] == [["kit/x.c"]]
    # an archive in which nothing else is left is not theirs either
    rep = R.make([entry("p.zip", kind="zip"), entry("p.zip!/a.ttf", "Kenney"), entry("p.zip!/a.ttf.import"),
                  entry("p.zip.meta"), entry("own.c")])
    rep.lines[0].answer = NOT_MINE
    assert claimed(rep) == ["own.c"]


def test_who_made_an_add_on_is_asked_about():
    made = {"of": "addons/talk", "names": ["Ada, Bo and more"], "in": "plugin.cfg"}
    files = [*(entry(f"addons/talk/{i}.gd", maker=made) for i in range(3)),
             entry("addons/talk/f.gd", "Cy Diaz", maker=made), entry("project.godot"), entry("own.gd")]
    rep = R.make(files)
    assert lines(rep) == [("folder", "addons/talk", [f"addons/talk/{n}.gd" for n in (0, 1, 2, "f")], None)]
    assert "3 of them are part of an add-on by Ada, Bo and more (3)." in R.describe(rep, rep.lines[0])[1]
    assert list(rep.names) == ["Ada, Bo and more", "Cy Diaz"]
    # one that the owner made is theirs, but for what somebody else made in it. Godot keeps all add-ons in one folder
    rep = R.make(files, ["Ada, Bo and more"])
    assert "They lie in addons, as other people's code often does." in R.describe(rep, rep.lines[0])[1]
    away = [{**e, "path": e["path"].replace("addons/", "kit/")} for e in files]
    assert lines(R.make(away, ["Ada, Bo and more"])) == [("names", "Cy Diaz", ["kit/talk/f.gd"], None)]


def test_a_licence_that_names_the_owner_too_says_so():
    """The question named the others alone, so the owner's own package looked like somebody else's."""
    both = {"of": "packages/a", "names": ["Adobe", "Moon Harbor", "Bo Chen"], "in": "LICENSE"}
    rep = R.make([entry("packages/a/x.ts", licence=both), entry("packages/a/y.ts", licence=both), entry("own.ts")],
                 ["Moon Harbor"])
    head, said = R.describe(rep, rep.lines[0])
    assert head == "packages/a/ (2 files)" and rep.lines[0].shared == 2
    assert said == ["The licence nearest to them is packages/a/LICENSE, which names Adobe and Bo Chen beside you.",
                    "A file that is all theirs is not yours to claim."]
    assert [x.shared for x in R.split(rep, rep.lines[0])] == [1, 1] and R.part_of(rep, rep.lines[0], [0]).shared == 1
    # nothing of that where the project's own licence names the owner, and the folder is what points elsewhere
    root = {"of": "", "names": ["Moon Harbor", "Bo Chen"]}
    own = [entry(f"vendor/{n}.ts", licence=root, place="vendor") for n in "ab"]
    rep = R.make([*own, entry("own.ts")], ["Moon Harbor"])
    assert R.describe(rep, rep.lines[0])[1] == ["They lie in vendor, as other people's code often does."]
    one = R.make([entry("packages/a/x.ts", licence=both), entry("own.ts")], ["Moon Harbor"])
    assert R.describe(one, one.lines[0])[1][0] == (
        "The licence nearest to it is packages/a/LICENSE, which names Adobe and Bo Chen beside you.")


def test_a_question_opens_into_folders_and_what_lies_beside_them():
    """An opened package gave one question for each of package.json, tsconfig.json and README.md."""
    lic = {"of": "packages/a", "names": ["Adobe"]}
    files = [*(entry(f"packages/a/{n}", licence=lic) for n in ("README.md", "package.json", "tsconfig.json", "src/i.ts",
                                                               "src/j.ts")),
             entry("packages/a/form.ts", "Chakra", licence=lic), entry("own.ts")]
    rep = R.make(files)
    got = R.split(rep, rep.lines[0])
    assert [(x.what, paths(rep, x.at)) for x in got] == [
        ("packages/a/*", ["packages/a/README.md", "packages/a/package.json", "packages/a/tsconfig.json"]),
        ("packages/a/src", ["packages/a/src/i.ts", "packages/a/src/j.ts"]),
        ("Chakra", ["packages/a/form.ts"])]
    assert [x.what for x in R.split(rep, got[0])] == [f"packages/a/{n}" for n in ("README.md", "package.json",
                                                                                 "tsconfig.json")]


def test_a_folder_that_nothing_points_at_is_not_said_to_be_full_of_others(tmp_path):
    rep, a, _ = talk([entry("snd/a.ogg"), entry("snd/b.ogg"), entry("own.c")], [], R.Answers(path=tmp_path / "a.json"))
    S.take_out(rep, a, [0, 1], "snd", {"snd"})
    assert R.describe(rep, rep.lines[0]) == ("snd/ (2 files)", [
        "No copyright holder was found in them.", "They lie in snd/ with files that you said are not yours."])


def test_what_the_owner_registered_before_is_asked_about_when_it_moves_to_others(tmp_path):
    """A sound of the owner's, moved to a folder that is not theirs, was left out, as one of 22 files in a list."""
    lib = [entry("snd/a.ogg", "Kenney"), entry("snd/b.ogg", "Kenney")]
    release(lib, tmp_path, {"snd": NOT_MINE})
    moved, new = entry("snd/theme.ogg", sha="5" * 64), entry("snd/c.ogg", sha="6" * 64)

    def then(said=None):
        a = R.Answers.load(tmp_path / "answers.json")
        rep = R.make([*lib, moved, new])
        rep.was_mine = {2: "music/theme.ogg"}
        a.apply(rep)
        for x in rep.open:
            x.answer = said
        a.keep(rep)
        a.save()
        return rep
    rep = then()
    assert [(x.kind, paths(rep, x.at)) for x in rep.open] == [("before", ["snd/theme.ogg"])] and claimed(rep) == []
    assert R.describe(rep, rep.open[0])[1] == [
        "You registered it before, as music/theme.ogg. Now it lies in snd/, and you said that what is there is not "
        "yours."]
    assert paths(rep, rep.follow) == ["snd/c.ogg"]                # what they never registered goes with the others
    assert claimed(then(MINE)) == ["snd/theme.ogg"] and claimed(then()) == ["snd/theme.ogg"]
    rep, _ = release([*lib, moved, new], tmp_path)                # also where no listing is kept
    assert claimed(rep) == ["snd/theme.ogg"] and not rep.open


def test_an_archive_that_was_registered_before_goes_with_what_is_in_it():
    files = [entry("kit/set.zip", kind="zip"), entry("kit/set.zip!/a.c"), entry("kit/b.c")]
    a = R.Answers(kept=[R.Kept("folder", "kit", NOT_MINE, True, {"kit/b.c": (files[2]["sha256"][:16], frozenset())})])
    rep = R.make([*files, entry("own.c")])
    rep.was_mine = {0: "old/set.bin"}
    a.apply(rep)
    assert rep.open == [] and claimed(rep) == ["own.c"]


def test_a_well_known_part_that_moved_is_not_asked_about_again():
    rep = R.make([], parts=["new/SDL2.dll", "new/ogg.dll"])
    a = R.Answers(parts={"old/SDL2.dll": NOT_MINE, "old/mine.dll": MINE}, part_files={
        "old/SDL2.dll": "a" * 16, "old/mine.dll": "b" * 16})
    S.part_names(rep, a, lambda p: {"sha256": {"new/SDL2.dll": "a", "new/ogg.dll": "c"}[p] * 64})
    assert a.parts["new/SDL2.dll"] == NOT_MINE and a.new_parts(rep) == ["new/ogg.dll"]


def test_where_nobody_is_there_somebody_has_to_have_looked_through_the_rest(tmp_path):
    path = tmp_path / "answers.json"
    files = [entry("src/a.c"), entry("src/deep/b.c"), entry("art/x.png"), entry("top.c"), entry("me.c", "Moon Harbor"),
             entry("lib/l.c", "Bo Chen")]

    def then(files, said=None, looks=False):
        a = R.Answers.load(path)
        a.known = ["Moon Harbor"]
        rep = R.make(files, a.ours)
        a.apply(rep)
        rep.lines += [] if rep.open else a.unseen(rep)
        got = [(x.kind, x.what, paths(rep, x.at)) for x in rep.open]
        for x in rep.open:
            x.answer = (said or {}).get(x.what)
        a.keep(rep)
        if looks:
            a.look(rep, R.settled(rep).ours)
        a.save()
        return got
    then(files, {"Bo Chen": NOT_MINE})
    rest = ["src/a.c", "src/deep/b.c", "art/x.png", "top.c"]
    assert then(files) == then(files) == [("rest", "", rest)]     # what names the owner, or was answered, is not in it
    doc = json.loads(path.read_text())
    ask = next(x for x in doc["questions"] if x["kind"] == "rest")
    assert ask["about"] == "4 files in which no copyright holder was found: src/a.c, src/deep/b.c, art/x.png, top.c"
    # "open" gives it folder by folder, and those are questions as any other
    ask["answer"] = "open"
    path.write_text(json.dumps(doc))
    assert then(files, {"src": MINE, "art": NOT_MINE}) == [
        ("folder", "src", ["src/a.c", "src/deep/b.c"]), ("files", "*", ["top.c"]), ("folder", "art", ["art/x.png"])]
    assert then(files, {"*": MINE}) == [("files", "*", ["top.c"])]
    # a folder of which nothing is the owner's was not looked through
    assert then(files, looks=True) == [] and set(R.Answers.load(path).looked) == {"", "src", "src/deep"}
    # then only a new folder is asked about, and not what is new in one that somebody looked through
    more = [*files, entry("src/new.c"), entry("other/n.c"), entry("other/m.c", "Moon Harbor")]
    assert then(more) == [("rest", "", ["other/n.c"])]
    doc = json.loads(path.read_text())
    next(x for x in doc["questions"] if x["kind"] == "rest")["answer"] = "mine"
    path.write_text(json.dumps(doc))
    assert then(more) == [] and "rest" not in path.read_text()
    assert set(R.Answers.load(path).looked) == {"", "src", "src/deep", "other"}
    assert then([*more, entry("tiny/t.txt", size=20)]) == []      # too small to be a copy of anything


def test_a_folder_with_a_file_that_waits_was_not_looked_through():
    rep = R.make([entry("a/x.c"), entry("b/y.c"), entry("b/z.c", "Bo Chen")])
    a = R.Answers()
    a.apply(rep)
    a.look(rep, [0, 1])
    # what was signed there is known, and what comes there later is asked about
    assert a.looked == {"a": {"*": "", R.sha256_hex(b"x.c")[:6]: rep.files[0]["sha256"][:8]},
                        "b": {"*": "", "?": "", R.sha256_hex(b"y.c")[:6]: rep.files[1]["sha256"][:8]}}
    rep = R.make([*rep.files, entry("a/new.c"), entry("b/new.c")])
    a.apply(rep)
    assert [paths(rep, x.at) for x in a.unseen(rep)] == [["b/new.c"]]


# ---------------------------------------------------------------- after the third first-time tester
def lic(of, *names):
    return {"of": of, "names": list(names), "in": "LICENSE"}


def test_a_licence_counts_as_one_whoever_it_names():
    """The licence of one library names six people, so the files under it could not be kept in one go."""
    people = [f"Person{x} Smith" for x in "ABCDEF"]
    one = [entry(f"libs/a/{i}.c", licence=lic("libs/a", *people)) for i in range(3)]
    rep, a, shown = talk([*one, entry("own.c")], ["", "y", "m"])
    assert claimed(rep) == [e["path"] for e in (*one, entry("own.c"))] and "in one go" not in shown
    assert "    The licence nearest to them is libs/a/LICENSE, which names PersonA Smith, PersonB Smith, PersonC " \
           "Smith and 3 more.\n" in shown
    # but four licences do, and so do four names in the files themselves
    four = [entry(f"libs/{x}/a.c", licence=lic(f"libs/{x}", f"Person{x} Smith")) for x in "ABCD"]
    assert R.make([*four, entry("own.c")]).lines[0].mixed and not R.make([*four[1:], entry("own.c")]).lines[0].mixed
    assert not R.make([entry(f"libs/{x}/a.c", licence=lic(f"libs/{x}")) for x in "ABCD"]).lines[0].mixed


def test_a_question_says_which_licences_point_at_its_files():
    """An owner who is told of "a licence" cannot look it up."""
    files = [*(entry(f"libs/a/{i}.c", licence=lic("libs/a", "Ann Bolt", "Moon Harbor")) for i in range(3)),
             entry("libs/b/x.c", licence=lic("libs/b")), entry("own.c")]
    rep = R.make(files)
    assert R.describe(rep, rep.lines[0]) == ("libs/ (4 files)", [
        "The licences nearest to them are libs/a/LICENSE (3, naming Ann Bolt and Moon Harbor) and libs/b/LICENSE (1, "
        "naming nobody)."])
    files[4:4] = [entry(f"libs/c/{i}.c", licence=lic("libs/c", "Bo Chen")) for i in range(2)]
    rep = R.make([*files, entry("libs/d.c", "Cy Diaz")], ["Moon Harbor"])
    assert R.describe(rep, rep.lines[0]) == ("libs/ (7 files)", [
        "One of them names Cy Diaz (1).",
        "The licences nearest to 6 of them are libs/a/LICENSE (3, naming Ann Bolt), libs/c/LICENSE (2, naming Bo Chen) "
        "and 1 more.", "A file that is all theirs is not yours to claim."])
    # and beside the names that an owner is asked about first
    _, _, shown = talk(files, ["", "y", "n"])
    assert "  Ann Bolt          3 files   named in libs/a/LICENSE\n" in shown


def test_the_rest_of_a_folder_called_lib_is_asked_about_when_part_of_each_library_is_theirs():
    """978 files of 32 libraries stayed the owner's: in most of them, a few files name whoever made them."""
    def after(folder, theirs, both, silent):
        """Of libraries, some all somebody else's, some in part, and some that say nothing."""
        files = [*(entry(f"{folder}/{n}/x.c", f"{n} Corp") for n in (*theirs, *both)),
                 *(entry(f"{folder}/{n}/{i}.c") for n in (*both, *silent) for i in range(5)), entry("own.c")]
        a, rep = R.Answers(), R.make(files)
        a.apply(rep)
        for x in rep.lines:
            x.answer = NOT_MINE
        return [(x.what, len(x.at)) for x in a.more(rep)]
    for name in ("lib", "libs", "libraries", "plugins", "fonts", "mods", "Add-ons"):
        assert after(f"src/{name}", "", "AB", "") == [(f"src/{name}", 10)], name
    assert after("src/lib", "", "AB", "C") == [("src/lib", 15)] and after("src/lib", "", "AB", "CD") == []
    # one alone says little, also where it is known by two of its files
    assert after("src/lib", "", "A", "") == []
    files = [*(entry(f"src/lib/kit/{n}.c", "Kit Corp") for n in "ab"), entry("src/lib/kit/c.c"), entry("src/lib/d.c")]
    assert talk([*files, entry("own.c")], ["", "y", "n", "n"])[2].count("beside what you said is not yours.") == 1
    assert claimed(talk([*files, entry("own.c")], ["", "y", "n", "n"])[0]) == ["src/lib/d.c", "own.c"]
    assert "    It lies in src/lib/kit with files that" in talk([*files[:3], entry("own.c")], ["", "y", "n", "n"])[2]
    # five are enough when they are more than a third
    assert after("src/lib", "", "ABCDE", "FGHIJKLMN") == [("src/lib", 70)]
    assert after("src/lib", "", "ABCDE", "FGHIJKLMNO") == []
    # what a project calls packages or modules is often its own, so there each has to be all theirs
    for name in ("packages", "modules", "extension"):
        assert after(f"src/{name}", "", "ABCDE", "") == [], name
        assert after(f"src/{name}", "AB", "", "C") == [(f"src/{name}", 5)], name


def test_the_file_that_stands_for_a_folder_speaks_for_all_of_it():
    """"Not mine" for oauthlib/__init__.py did not lead to the 60 files beside it."""
    rest = [entry(f"code/oauthlib/{n}.py") for n in ("common", "oauth1/a", "oauth2/b")]
    files = [entry("code/oauthlib/__init__.py", "OAuthlib Community"), *rest, entry("code/own.py")]
    rep, _, shown = talk(files, ["", "y", "n", "n"])
    assert "code/oauthlib/ (3 of its 4 files)\n    They lie in code/oauthlib with files that" in shown
    assert claimed(rep) == ["code/own.py"]
    assert claimed(talk(files, ["", "y", "m"])[0]) == [e["path"] for e in files]
    # one that is not called so says nothing of the others, nor does the first file of a folder called "src"
    files[0]["path"] = "code/oauthlib/uri.py"
    assert "beside what" not in talk(files, ["", "y", "n"])[2]
    files = [entry("src/index.js", "Ann Bolt"), entry("src/a.js"), entry("src/b.js"), entry("c.js")]
    assert "beside what" not in talk(files, ["", "y", "n"])[2]
    # nor does one that says nothing of whose it is, and that its owner takes out by its name
    rep, a, _ = talk([entry("kit/index.js"), entry("kit/a.js"), entry("c.js")], [])
    S.take_out(rep, a, [0], "kit/index.js", set())
    assert a.more(rep) == [] and claimed(rep) == ["kit/a.js", "c.js"]


def test_files_that_are_new_since_the_owner_last_looked():
    """Files of others that came into a folder which the owner had looked through were signed, and nobody was told."""
    files = [entry("src/a.c"), entry("src/b.c"), entry("lib/c.c"), entry("me.c", "Me Too"), entry("lib/l.c", "Bo Chen")]
    a, rep = R.Answers(known=["Me Too"]), R.make(files, ["Me Too"])
    a.apply(rep)
    assert S.new_files(rep, a, set(range(4))) == []       # at the first release all of it is
    a.look(rep, range(4))
    # in lib, a file waits for an answer
    assert {d: len(v) - 1 for d, v in a.looked.items()} == {"src": 2, "": 1, "lib": 2} and "?" in a.looked["lib"]
    rep.lines[0].answer = NOT_MINE
    a.keep(rep)
    a.look(rep, range(4))
    assert set(a.looked) == {"src", "", "lib"}

    def then(*more, gone=()):
        rep = R.make([e for e in (*files, *more) if e["path"] not in gone], ["Me Too"])
        a.apply(rep)
        return S.new_files(rep, a, set(R.settled(rep).ours))
    assert then() == []
    assert then(entry("src/new.c"), entry("src/me.c", "Me Too")) == [
        "New since you last looked, and no copyright holder was found in it:", "    src/new.c"]
    assert then(entry("src/new.c"), entry("x/y.c")) == [
        "New since you last looked, and no copyright holder was found in them:", "    src/new.c", "    x/y.c"]
    # one with the bytes of a file that the owner looked at is that one, as in a folder that somebody renamed
    was = {e["path"]: e["sha256"] for e in files}
    assert then(entry("code/a.c", sha=was["src/a.c"]), entry("code/b.c", sha=was["src/b.c"]),
                gone=("src/a.c", "src/b.c")) == []
    # but one that is only called so can be somebody else's, whatever is gone
    for gone in ((), ("src/a.c",)):
        assert then(entry("code/a.c"), gone=gone) == [
            "New since you last looked, and no copyright holder was found in it:", "    code/a.c"]
    # many are shown by their folders
    many = then(*(entry(f"kit/{d}/{i}.c") for d in "ab" for i in range(20)))
    assert many[1:] == ["    kit/a/ (20 files)", "    kit/b/ (20 files)"]


def test_what_the_owner_looked_through_is_kept_by_the_names_and_the_bytes_of_the_files(tmp_path):
    a = R.Answers(path=tmp_path / "a.json", looked={
        "": {"ab12cd": "01234567"}, "src/deep": {"1a2b3c": "89abcdef", "0f0f0f": "00000000"}})
    a.save()
    doc = json.loads(a.path.read_text())
    assert doc["looked_at"] == {".": "ab12cd01234567", "src/deep": "0f0f0f00000000 1a2b3c89abcdef"}
    assert R.Answers.load(a.path).looked == a.looked
    # a file of an earlier test version has a list there, which says too little
    a.path.write_text(json.dumps({**doc, "looked_at": ["src"]}))
    assert R.Answers.load(a.path).looked == {}


def test_a_question_that_was_opened_is_open_again_at_the_next_run(tmp_path):
    """Whoever stopped among its pieces was asked about the whole folder again."""
    files = [entry(f"kit/{d}/{n}.c", "Bo Chen") for d in "abc" for n in "xy"] + [entry("own.c")]
    a, rep, typed = R.Answers(path=tmp_path / "answers.json"), R.make(files), ["", "y", "o", "n", "q"]
    a.apply(rep)
    with pytest.raises(S.Stopped):
        S.settle(rep, a, lambda said: None, lambda asked: typed.pop(0))
    for _ in range(2):
        rep, before = release(files, tmp_path)
        assert before == [("kit/b", None), ("kit/c", None), ("kit/a", NOT_MINE)]
    # and once all are answered, nothing says so any more
    rep, _ = release(files, tmp_path, {"kit/b": MINE, "kit/c": NOT_MINE})
    assert claimed(rep) == ["kit/b/x.c", "kit/b/y.c", "own.c"]
    assert "opened" not in (tmp_path / "answers.json").read_text()


def test_an_answer_for_a_part_of_a_folder_names_its_files(tmp_path):
    """Two entries for one folder were called the same, and a correction in the wrong one was lost."""
    files = [entry(f"kit/{n}.c", "Bo Chen") for n in "abcde"] + [entry("own.c")]
    release(files, tmp_path, {"kit": NOT_MINE})
    files[1] = entry("kit/b.c", "Bo Chen", sha="7" * 64)
    a = R.Answers.load(tmp_path / "answers.json")
    a.kept.append(R.Kept("files", "kit/b.c", MINE, False, {"kit/b.c": ("7" * 16, frozenset(["names: bo chen"]))}))
    a.kept[0].files.pop("kit/b.c")
    rep = R.make(files, a.ours)
    a.apply(rep)
    a.keep(rep)
    assert sorted((x.about, x.answer) for x in a.kept) == [
        ("kit/ (4 of its 5 files): a.c, c.c, d.c and 1 more", NOT_MINE), ("kit/b.c", MINE)]
    # and so does what is left of an answer from before, once some of its files have another one
    files = [*(entry(f"art/{n}.c", licence=lic("art", "Art House")) for n in "abcd"), entry("own.c")]
    release(files, tmp_path, {"art": MINE})
    files = [*(entry(f"art/{n}.c") for n in "abc"), entry("art/d.c", "Cy Diaz"), entry("own.c")]
    release(files, tmp_path, {"Cy Diaz": NOT_MINE})
    kept = R.Answers.load(tmp_path / "answers.json").kept
    assert [(x.about, x.answer) for x in kept if x.what != "kit" and "kit" not in x.about] == [
        ("art/ (3 of its 4 files): a.c, b.c, c.c", MINE), ("art/d.c", NOT_MINE)]


def test_an_answers_file_says_what_has_to_be_opened_first(tmp_path):
    files = [entry(f"libs/{x}/a.c", licence=lic(f"libs/{x}", f"Person{x} Smith")) for x in "ABCD"] + [entry("own.c")]
    release(files, tmp_path)
    path = tmp_path / "answers.json"
    doc = json.loads(path.read_text())
    assert [x.get("open_first") for x in doc["questions"]] == [True]
    doc["questions"][0]["answer"] = MINE       # nothing in the reasons of its files names more than three people
    path.write_text(json.dumps(doc))
    with pytest.raises(R.AnswersError, match='Answer "open" there'):
        R.Answers.load(path)
    doc["questions"][0]["answer"] = "open"
    path.write_text(json.dumps(doc))
    rep, before = release(files, tmp_path, {f"libs/{x}": MINE for x in "ABCD"})
    assert len(before) == 4 and len(claimed(rep)) == 5 and "open_first" not in path.read_text()


def test_the_files_to_register_are_shown_by_folder_and_by_name():
    files = [entry(f"src/{d}/{i}.c") for d in "ab" for i in range(20)] + [
        entry("top.c"), entry("src/me.c", "Me Too"), entry("k/x.c", "Bo Chen"), entry("k/y.c", "Bo Chen")]
    rep = R.make(files, ["Me Too"])
    rep.lines[0].answer = MINE
    ours = set(range(len(files)))
    assert S.files_to_show(rep, ours) == [
        "", "41 files in which no copyright holder was found:",
        "    src/a/ (20 files)", "    src/b/ (20 files)", "    top.c",
        "", "2 files that are yours as you said:", "    k/x.c", "    k/y.c",
        "", "1 file that names you:", "    src/me.c"]
    # a folder is shown one step deeper, with all that is in it
    assert S.files_to_show(rep, ours, "src")[1:4] == [
        "40 files in which no copyright holder was found:", "    src/a/ (20 files)", "    src/b/ (20 files)"]
    assert len(S.files_to_show(rep, ours, "src/a")) == 22 and S.files_to_show(rep, ours, "sr") == []
    # those that a pattern fits, each by itself
    got = S.files_to_show(rep, ours, among={i for i, e in enumerate(files) if e["path"].endswith("1.c")})
    assert got == ["", "4 files in which no copyright holder was found:",
                   "    src/a/1.c", "    src/a/11.c", "    src/b/1.c",
                   "    src/b/11.c"]
    assert "Of those with no holder, 40 are in src/ and 1 in the top folder." in S.about_to_claim(rep, ours)


def test_where_most_of_the_files_with_no_name_lie_is_said():
    files = [entry(f"{d}/{i}.c") for d, n in (("a", 30), ("b", 5), ("c", 4), ("d", 3), ("e", 2), ("f", 1))
             for i in range(n)]
    assert S.about_to_claim(R.make(files), set(range(45)))[1] == (
        "Of those with no holder, 30 are in a/, 5 in b/, 4 in c/, 3 in d/ and 3 elsewhere.")
    # few are quickly looked through, and one folder says nothing
    assert len(S.about_to_claim(R.make(files), set(range(15, 45)))) == 1
    assert len(S.about_to_claim(R.make([entry(f"a/{i}.c") for i in range(45)]), set(range(45)))) == 1


def test_a_picture_that_is_called_as_those_of_a_site_are_is_asked_about():
    files = [entry(f"img/unsplash-hero-{i}.jpg") for i in range(3)] + [entry("snd/174027__robin__door.wav"),
                                                                      entry("img/own.png"), entry("own.c")]
    rep = R.make(files)
    assert [(x.kind, x.what, len(x.at)) for x in rep.lines] == [("source", "Unsplash", 3), ("source", "Freesound", 1)]
    assert R.describe(rep, rep.lines[0])[1] == ["They are called as what comes from Unsplash is."]
    assert R.describe(rep, rep.lines[1])[1] == ["It is called as what comes from Freesound is."]
    # it is said of the file itself, so a "mine" for its folder does not cover it
    files = [*(entry(f"art/{i}.png", licence=lic("art", "Art House")) for i in range(9)),
             entry("art/unsplash-hero-0.jpg", licence=lic("art", "Art House")), *(entry(f"{i}.c") for i in range(9))]
    assert "But not 1 file there that points at somebody else by itself." in talk(files, ["", "y", "m", "n"])[2]


def test_what_is_said_before_signing_is_true():
    """It said that most of 53 pictures lay in a folder that held 11 of them."""
    files = [entry(f"{d}/{i}.png") for d, n in (("a", 3), ("b", 2), ("c", 2), ("d", 1), ("e", 1)) for i in range(n)]
    rep = R.make([*files, entry("own.c")])
    assert "Among the 10 files are 9 pictures: 3 in a/, 2 in b/, 2 in c/ and 2 in 2 more folders." in S.about_to_claim(
        rep, set(range(10)))[1]
    # an author is told of, and no more is said of it
    files = [{**entry(f"css/{n}.css"), "local": {"author": [who]}} for n, who in (
        ("moon", "Achim Staebler"), ("sun", "Achim Staebler"), ("own", "Moon Harbor"))]
    rep = R.make(files, ["Moon Harbor"])
    assert rep.lines == [] and S.about_to_claim(rep, {0, 1, 2})[1:] == [
        "2 files give an author, and no copyright holder: Achim Staebler (2)."]
    # who is asked next can see which, and take them out by that name
    assert S.about_to_claim(rep, {0, 1, 2}, asks=True)[1:] == [
        "2 files give an author, and no copyright holder: Achim Staebler (2). Type s to see which, or an author's name "
        "to leave their files out."]
    assert S.files_to_show(rep, {0, 1, 2})[:4] == [
        "", "2 files that give an author, and no copyright holder:", "    css/moon.css: Achim Staebler",
        "    css/sun.css: Achim Staebler"]
    assert S.files_to_show(rep, {1, 2})[1] == "1 file that gives an author, and no copyright holder:"
    assert S.of_name(rep, [2, 0, 1], "achim staebler") == [1, 2]
    assert S.of_name(rep, [0, 1, 2], "Moon Harbor") == S.of_name(rep, [0, 1, 2], "x") == []   # the owner, and nobody


def test_names_can_be_typed():
    files = [entry("a.c", "Ann Bolt"), entry("b.c", "Bo Chen"), entry("c.c", "Cy Diaz")]
    for typed, mine in (("bo chen", {"Bo Chen"}), ("Cy Diaz, ann bolt", {"Ann Bolt", "Cy Diaz"}),
                        ("1, cy diaz", {"Ann Bolt", "Cy Diaz"}), ("1 2; Cy Diaz", {"Ann Bolt", "Bo Chen", "Cy Diaz"})):
        _, a, _ = talk(files, [typed, "y", *["n"] * (3 - len(mine))])
        assert {n for n, said in a.names.items() if said == MINE} == mine
    for typed in ("none", "0", ""):
        assert set(talk(files, [typed, "y", "n", "n", "n"])[1].names.values()) == {NOT_MINE}
    assert "Type numbers from 1 to 3" in talk(files, ["Nobody Here", "", "y", "n", "n", "n"])[2]


def test_a_question_that_was_opened_can_be_closed_again():
    icons = under("icons", "Lucide", files=[entry(f"icons/{i:03}.svg") for i in range(400)])
    files = [*icons, entry("b.c", "Bo Chen")]
    rep, _, shown = talk(files, ["", "y", "o", "b", "o", "o", "b", "b", "n", "n"])
    assert [(x.what, len(x.at), x.answer) for x in rep.lines] == [("icons", 400, NOT_MINE), ("Bo Chen", 1, NOT_MINE)]
    # a large one is opened into a few parts, by their names, and each part again
    assert "\n1 of 13\n34 files, from icons/000.svg to icons/033.svg\n" in shown and "1 of 401" not in shown
    rep = R.make(files)
    parts = R.split(rep, rep.lines[0])
    assert len(parts) <= R.PIECES and sorted(i for x in parts for i in x.at) == sorted(rep.lines[0].at)
    again = R.split(rep, parts[0])
    assert 1 < len(again) <= R.PIECES and sorted(i for x in again for i in x.at) == parts[0].at
    # after an answer to a part, that answer is taken back first
    rep, _, _ = talk(files, ["", "y", "o", "n", "b", "b", "m", "n"])
    assert [(x.what, x.answer) for x in rep.lines] == [("icons", MINE), ("Bo Chen", NOT_MINE)]


def test_the_line_shown_is_the_one_that_names_somebody_else():
    text = b"/*\n * Copyright (c) 2026 Lucide Icons\n * Copyright (c) 2013 Cole Bemis\n */\nlet a = 1;\n"
    e = entry_from_bytes(text * 30, "a.js", Options(hints=True))
    assert e["local"]["names"] == ["Lucide Icons", "Cole Bemis"]
    for ours, said in ((["Lucide Icons"], "Copyright (c) 2013 Cole Bemis"), ([], "Copyright (c) 2026 Lucide Icons")):
        rep = R.make([e], ours)
        assert R.describe(rep, rep.lines[0])[1][-1] == f'It says: "{said}"', ours


def test_what_was_excluded_before_is_asked_about_once_it_is_not(tmp_path):
    files = [entry("a.c"), entry("docs/x.md"), entry("docs/y.md"), entry("lib/slider.js")]
    a = R.Answers(path=tmp_path / "answers.json", excluded=["/docs", "/lib/slider.js"])
    a.save()

    def again(files, said):
        a, rep = R.Answers.load(a_path), R.make(files)
        rep.was_out = {i: p for p in a.excluded for i, e in enumerate(files) if ("/" + e["path"]).startswith(p)}
        a.apply(rep)
        asked = [(x.kind, x.what, len(x.at)) for x in rep.open]
        for x in rep.open:
            x.answer = said
        a.keep(rep)
        a.save()
        return asked, claimed(rep), R.describe(rep, rep.lines[0]) if rep.lines else None
    a_path = a.path
    asked, own, said = again(files, NOT_SURE)
    assert asked == [("excluded", "/docs", 2), ("excluded", "/lib/slider.js", 1)] and own == ["a.c"]
    assert said == ("2 files, such as docs/x.md", ["They fit --exclude docs, which left files out before."])
    asked, own, _ = again(files, NOT_MINE)
    assert len(asked) == 2 and own == ["a.c"]
    assert again([*files, entry("docs/new.md")], None)[:2] == ([], ["a.c"])   # it covers what is new there
    a_path.unlink()
    a.save()
    assert again(files, MINE)[1] == [e["path"] for e in files] and again(files, None)[0] == []


def test_the_room_that_is_left_is_told_to_the_owner_alone(registry):
    c, _ = own(registry)
    got = c.room()
    assert got["features"]["left"] == got["features"]["most"] == registry["settings"].quota_features_unverified
    c.register({"files": [made(1, "a.py")]}, title="Moonrise")
    now = c.room()
    from grantstamp.client import room_for
    assert got["features"]["left"] - now["features"]["left"] == room_for([made(1, "a.py")], got["counted"])
    assert now["stamps"]["used"] == 1 and now["verified_domain"] is False
    assert registry["http"].get("/v1/room").status_code == 401
    # what all owners without a domain share, and the whole registry's, count too. In round numbers: how much either
    # changes when a stamp lets go of a file would tell everybody which one that was
    used = now["features"]["used"]
    for most in ("quota_features_unverified_total", "quota_features_total"):
        for left, told in ((23_456, 30_000), (20_000, 20_000), (7, 10_000), (0, 0), (-7, 0)):
            setattr(registry["settings"], most, used + left)
            assert c.room()["features"]["left"] == told, (most, left)
        setattr(registry["settings"], most, 0)


def test_a_match_that_no_check_shows_is_not_named(registry):
    """Eight files were named as matching another owner's stamp, and a check found one of them."""
    def story(first, last, more=""):
        words = [R.sha256_hex(b"%d" % i) for i in range(first, last)]
        text = "\n".join(" ".join(h[k : k + 6] for k in range(0, 60, 6)) for h in words)
        return entry_from_bytes((text + more).encode(), f"{first}.txt", Options(cap=REF_CAP))
    rival, _ = own(registry, "Rival Works")
    rival.register({"files": [story(0, 300)]}, title="Engine")
    c, _ = own(registry)
    near, far = story(0, 300, "\nand a line more\n"), story(285, 585)   # and 15 lines of 300
    pre = c.register({"files": [far, near]}, title="Moonrise", dry_run=True)
    assert [x["matched_files"] for x in pre["overlaps"]] == [["#1"]]
    assert [c.check({"files": [x]})["verdict"]["band"] for x in (near, far)] == ["high", "low"]


# ---------------------------------------------------------------- the command
class Killed(BaseException):
    """What the command cannot catch, as when the window is closed."""


class Terminal(io.StringIO):
    def isatty(self) -> bool:
        return True

    def readline(self, *size) -> str:
        line = super().readline(*size)
        if line in ("^C\n", "^K\n"):
            raise KeyboardInterrupt if line == "^C\n" else Killed
        return line


@pytest.fixture()
def shell(registry, tmp_path, monkeypatch, capsys):
    """The command line, with this registry and a project: two files of the owner's, one that names someone else, a
    vendored library and a well-known part. ``run(argv, typed)`` gives the exit code and what was printed."""
    import grantstamp.client as client_mod
    from grantstamp import cli

    asked, last, fail = [], [], {}
    limits = registry["settings"].limits
    limits.update(dict.fromkeys(limits, 100_000))

    class Watched(client_mod.Client):
        def _request(self, method, path, body=None, **kw):
            asked.append((method, path))
            if path in fail:
                raise RegistryError(fail[path], "no")
            return super()._request(method, path, body, **kw)

    monkeypatch.setattr(client_mod, "Client", lambda base, key=None, **kw: Watched(base, key, http=registry["http"]))
    monkeypatch.setenv("GRANTSTAMP_HOME", str(tmp_path / "gs"))
    game = tmp_path / "game"
    for path, data in {
        "src/main.py": code(1, "# Copyright (c) 2026 Moon Harbor Games\n"),
        "src/util.py": code(2),
        "src/c.py": code(3),
        "src/shade.py": code(4, "# Copyright (c) 2019 Lior Halphon\n"),
        "third_party/zlib.c": code(5, "/* Copyright (C) 1995-2022 Mark Adler */\n"),
        "third_party/README.txt": code(6),
        "steam_api64.dll": code(7),
    }.items():
        (game / path).parent.mkdir(parents=True, exist_ok=True)
        (game / path).write_bytes(data)

    def run(*argv, typed=None):
        monkeypatch.setattr(
            sys, "stdin", io.StringIO("") if typed is None else Terminal("".join(t + "\n" for t in typed))
        )
        monkeypatch.setattr(sys.stdout, "isatty", lambda: typed is not None, raising=False)
        asked.clear()
        out = 0
        try:
            cli.main(["--registry", "http://testserver", *argv])
        except SystemExit as exc:
            out = exc.code
        said = capsys.readouterr()
        if got := re.search(r"registered stamp (\S+)", said.out):
            last.append(got[1])
        return out, said.out + said.err

    def owner(home, name):
        monkeypatch.setenv("GRANTSTAMP_HOME", str(tmp_path / home))
        who = ("--name", name, "--contact", "a@moon.example", "--url", "https://moon.example", "--accept-terms")
        run("keygen")
        return run("owner", "create", *who)

    owner("gs", "Moon Harbor Games")
    return {
        "run": run,
        "owner": owner,
        "fail": fail,
        "game": game,
        "asked": asked,
        "last": last,
        "answers": tmp_path / "game.grantstamp-answers.json",
        "cli": cli,
        "home": tmp_path / "gs",
        # the last answer is to "Register them?"
        "register": lambda *more, typed=None, last="y": run(
            "register", str(game), "--title", "Moonrise", *more, typed=None if typed is None else [*typed, last]
        ),
    }


# what a person types for this project: no part is theirs, no name is, and then third_party and shade.py
THEIRS = ["", "", "n", "n"]


def stamps(registry):
    return registry["app"].state.store.db.one("SELECT COUNT(*) AS n FROM stamps")["n"]


def answer(shell, **said):
    """Write answers into the file, by the kind of the question, as whoever asked the owner does."""
    doc = json.loads(shell["answers"].read_text())
    for x in doc["questions"]:
        x["answer"] = said.get(x["kind"], x["answer"])
    shell["answers"].write_text(json.dumps(doc))


def last_stamp(shell, registry):
    return make_client(registry).stamp(shell["last"][-1])


def test_with_nobody_there_open_questions_stop_the_registration_before_anything_is_sent(shell, registry):
    done, out = shell["register"]()
    assert done == 3 and "NOT REGISTERED: 2 questions about files" in out
    assert "src/shade.py" in out and "third_party/ (2 files)" in out
    assert "Which of them are the owner, or people that the owner acts for" in out and "\n    Lior Halphon (1)\n" in out
    assert "An AI agent has to put them to its user" in out and str(shell["answers"]) in out and stamps(registry) == 0
    assert {m for m, _ in shell["asked"]} == {"GET"}  # who the owner is, and nothing else
    doc = json.loads(shell["answers"].read_text())
    assert doc["names"] == {"Lior Halphon": ""} and doc["parts"] == {"steam_api64.dll": ""}
    assert {(x["kind"], x["what"], x["answer"]) for x in doc["questions"]} == {
        ("names", "Lior Halphon", ""),
        ("folder", "third_party", ""),
    }
    answer(shell, folder="not mine", names="mine")
    # and nobody has seen yet what says nothing of whose it is
    done, out = shell["register"]()
    assert done == 3 and "NOT REGISTERED: nobody has looked through these files yet." in out
    assert "2 files in which no copyright holder was found\n    src/c.py\n    src/util.py\n" in out and "--yes" in out
    assert {m for m, _ in shell["asked"]} == {"GET"} and stamps(registry) == 0
    answer(shell, rest="mine")
    done, out = shell["register"]()
    assert done == 0, out
    stamp = last_stamp(shell, registry)
    assert stamp["files"] == 4 and stamp["shipped"] == 2 and "(4 files, and 2 more listed as not claimed, " in out
    listing = json.loads((shell["home"] / "reports" / f"{stamp['id']}.files.json").read_text())
    assert {n: p for n, (p, _) in listing["files"].items()} == {   # by place, as the registry names them
        "#0": "src/c.py", "#1": "src/main.py", "#2": "src/shade.py", "#3": "src/util.py"}
    kept = (shell["home"] / "reports" / f"{stamp['id']}.json").read_bytes()
    digest = "sha256:" + R.sha256_hex(kept)  # as any tool gives it
    assert stamp["report"] == {"digest": digest, "questions": 2, "open": 0, "mine": {"names": 1}, "names": 0}
    assert "1 file stays in as yours, as you said." in out and "2 files are left out as someone else's." in out
    assert "left out without asking:\n  1 file with the name of a well-known part: steam_api64.dll\n" in out
    assert "Keep that file with the project" in out


def test_the_next_release_needs_no_answers_until_something_is_new(shell, registry):
    reg = shell["register"]
    assert reg("--version", "1", typed=["", "", "n", "u"])[0] == 0
    assert reg("--version", "2")[0] == 0  # nobody there, and nothing new
    (shell["game"] / "third_party" / "new.c").write_bytes(code(30))
    done, out = reg("--version", "3")
    assert done == 0 and "1 file that you were not asked about" in out and "third_party/new.c" in out
    assert "1 file that you were not sure about: src/shade.py" in out
    assert "new since" not in reg("--version", "3b")[1]
    (shell["game"] / "src" / "noise.py").write_bytes(code(31, "# Copyright 2021 Ana Lima\n"))
    done, out = reg("--version", "4")
    assert done == 3 and "1 question about files" in out and "Ana Lima" in out and stamps(registry) == 4
    done, out = reg("--version", "4", "--leave-out-open")
    assert done == 0 and "left out, since nobody has answered for it yet: 1 file\n" in out and "src/noise.py" in out
    assert "1 file is left out for now, since nobody has answered." in out
    assert last_stamp(shell, registry)["report"]["open"] == 1
    assert reg("--version", "5")[0] == 3  # it was left out, and not settled


def test_nothing_is_asked_where_nobody_is_there_though_there_is_a_terminal(shell, registry, monkeypatch):
    assert shell["register"]("--batch", typed=[])[0] == 3
    monkeypatch.setenv("CI", "true")  # as build services set it, some of which give a job a terminal
    assert shell["register"](typed=[])[0] == 3
    done, out = shell["run"]("report", str(shell["game"]), "--settle", typed=[])   # so they go into the file
    assert done == 3 and "2 questions about files" in out and "NOT REGISTERED" not in out and "--leave-out" not in out
    monkeypatch.setenv("CI", "false")
    # nor does this sign for what nobody has ever seen
    done, out = shell["register"]("--leave-out-open", typed=[])
    assert done == 3 and "--leave-out-open counts once somebody has looked through" in out
    done, out = shell["register"]("--leave-out-open", "--yes", typed=[])
    assert done == 0 and last_stamp(shell, registry)["files"] == 3


def test_a_well_known_part_that_is_the_owners_own_can_be_taken_back(shell, registry):
    done, out = shell["register"](typed=["1", "", "n", "n"])
    assert done == 0, out
    mine = entry_from_bytes((shell["game"] / "steam_api64.dll").read_bytes(), "x.dll")
    assert make_client(registry).check({"files": [mine]})["verdict"]["band"] == "exact"
    assert "well-known part" not in out.split("Did you make any")[1]
    assert shell["register"]("--version", "2")[0] == 0  # remembered
    # one that names the owner and nobody else is taken back by its own words
    (shell["game"] / "sdl2_moon.dll").write_bytes(code(8, "// Copyright 2026 Moon Harbor Games\n"))
    done, out = shell["register"]("--version", "3")
    assert done == 0 and "sdl2_moon.dll" not in out and last_stamp(shell, registry)["files"] == 5


def test_files_that_someone_registered_first_are_left_out_and_the_rest_registers(shell, registry):
    rival, _ = own(registry, "Rival Works")
    first = [
        entry_from_bytes((shell["game"] / p).read_bytes(), p, Options(cap=REF_CAP)) for p in ("src/util.py", "src/c.py")
    ]
    sid = rival.register({"files": first}, title="Rival engine")["stamp"]["id"]
    reg = shell["register"]
    done, out = reg(typed=[*THEIRS, "y"])
    assert done == 0 and "Someone registered these files before you" in out and "src/c.py, src/util.py" in out
    assert f"to open a case about {sid}" in out
    mine = last_stamp(shell, registry)
    assert mine["files"] == 1 and mine["shipped"] == 3  # main.py, and three listed
    kept = json.loads((shell["home"] / "reports" / f"{mine['id']}.json").read_text())
    assert [(x["stamp"], x["answer"], len(x["files"])) for x in kept["registered_before"]] == [(sid, "mine", 2)]
    done, out = reg("--version", "2")  # nobody there: refused, as before
    assert "NOT REGISTERED: this content is already stamped" in out and stamps(registry) == 2
    done, out = reg("--version", "2", "--leave-out-open")
    assert done == 0 and stamps(registry) == 3
    assert reg("--version", "3", typed=["n"])[0] == 0  # not theirs, then
    assert last_stamp(shell, registry)["shipped"] == 5
    assert reg("--version", "4")[0] == 0 and stamps(registry) == 5  # so it is not asked again


def test_the_proof_of_a_refusal_is_kept_when_nothing_else_is_left(shell, registry):
    from grantstamp import tokens

    rival, _ = own(registry, "Rival Works")
    files = [p for p in shell["game"].rglob("*") if p.is_file()]
    first = [entry_from_bytes(p.read_bytes(), p.name, Options(cap=REF_CAP)) for p in files if p.parent.name == "src"]
    sid = rival.register({"files": first}, title="Rival engine")["stamp"]["id"]
    done, out = shell["register"](typed=[*THEIRS[:3], "m"], last="y")
    assert done == "nothing was registered: no file is left to register" and f"to open a case about {sid}" in out
    path = re.search(r"signed refusal saved to (\S+)", out)[1]
    with open(path) as f:
        assert tokens.peek(f.read().strip())["reason"] == "conflict"
    # nothing of it is kept for whoever says that the files are not theirs
    shell["answers"].unlink()
    done, out = shell["register"](typed=[*THEIRS[:3], "m"], last="n")
    assert "signed refusal" not in out and "to open a case" not in out


def test_whoever_stops_is_told_that_nothing_was_registered(shell, registry, monkeypatch):
    """Ctrl-C at the well-known parts, at the registry's answer or at the last question ended without a word."""
    typed = []

    def stop_at(n):
        typed.clear()

        def ask(question):
            typed.append(question)
            if len(typed) == n:
                raise KeyboardInterrupt
            return THEIRS[len(typed) - 1] if len(typed) <= len(THEIRS) else ""
        return ask
    for n in (1, 2, 3, 5):
        shell["answers"].unlink(missing_ok=True)
        monkeypatch.setattr("builtins.input", stop_at(n))
        done, out = shell["register"](typed=["-"] * 9)
        assert "Stopped. Nothing was registered." in str(done) and stamps(registry) == 0, (n, done, typed)
    assert "Register them?" in typed[-1]
    for n in (1, 5):   # and so was a report
        shell["answers"].unlink(missing_ok=True)
        monkeypatch.setattr("builtins.input", stop_at(n))
        done, out = shell["run"]("report", str(shell["game"]), "--settle", typed=["-"] * 9)
        assert done == "\nStopped. Nothing was sent. Your answers so far are kept.", (n, done, typed)
    assert "Is all of that yours?" in typed[-1]


def test_the_list_of_what_is_not_claimed_is_spoken_of_only_where_it_goes(shell, registry, monkeypatch):
    monkeypatch.setattr(shell["cli"], "MOST_LISTED", 2)
    done, out = shell["register"](typed=THEIRS)
    assert done == 0 and "The stamp will not list the 3 files that you ship and said are not yours, since it can " \
        "list 2 at most." in out and "The SHA-256 of" not in out and last_stamp(shell, registry)["shipped"] == 0
    monkeypatch.setattr(shell["cli"], "MOST_LISTED", 3)
    done, out = shell["register"]("--version", "2", typed=[])
    assert done == 0 and "The SHA-256 of 3 files" in out and last_stamp(shell, registry)["shipped"] == 3
    done, out = shell["register"]("--version", "3", "--no-shipped-list", typed=[])
    assert done == 0 and "The SHA-256 of" not in out and last_stamp(shell, registry)["shipped"] == 0
    real = shell["cli"].client

    def older(*args, **kw):   # a registry of an older release takes no list
        c = real(*args, **kw)
        c._features = c.features() - {"shipped-files"}
        return c
    monkeypatch.setattr(shell["cli"], "client", older)
    done, out = shell["register"]("--version", "4", typed=[])
    assert done == 0 and "The SHA-256 of" not in out and "will not list" not in out


def test_a_dry_run_signs_nothing_that_could_be_used(shell, registry, monkeypatch):
    """Whoever got the signed claim of a dry run, as the registry's operator does, could store a stamp with it."""
    import grantstamp.client as client_mod

    sent, real = [], client_mod.Client

    def watched(base, key=None, **kw):
        c = real(base, key, **kw)
        ask = c._request
        c._request = lambda method, path, body=None, **k: sent.append((path, body)) or ask(method, path, body, **k)
        return c
    monkeypatch.setattr(client_mod, "Client", watched)
    assert shell["register"](typed=THEIRS)[0] == 0
    stamped = [b for p, b in sent if p == "/v1/stamps"]
    assert [b["dry_run"] for b in stamped] == [True, True, False]
    assert [b["claim"] is None for b in stamped] == [True, True, False]


def test_a_changed_copy_that_carries_an_earlier_marker_is_found_too(shell, registry):
    rival, _ = own(registry, "Rival Works")
    each = [R.sha256_hex(b"%d" % i) for i in range(300)]
    story = "\n".join(" ".join(h[k : k + 6] for k in range(0, 60, 6)) for h in each)  # words of its own
    first = entry_from_bytes(story.encode(), "story.txt", Options(cap=REF_CAP))
    sid = rival.register({"files": [first]}, title="Rival story")["stamp"]["id"]
    (shell["game"] / "src" / "story.txt").write_text(f"GRANTSTAMP:1:{sid}\n{story}\n")
    done, out = shell["register"](typed=[*THEIRS, "n"])
    assert done == 0 and "Someone registered this file before you" in out, out
    assert "your files that carry its marker: src/story.txt" in out and last_stamp(shell, registry)["files"] == 3
    # digests, all, all but the one that was found, and the registration. No file's fingerprint goes twice for nothing
    assert shell["asked"].count(("POST", "/v1/stamps")) == 4
    assert shell["register"]("--version", "2")[0] == 0


def test_the_owners_own_suspended_stamp_is_no_one_elses(shell, registry):
    from grantstamp_server import admin

    assert shell["register"](typed=THEIRS)[0] == 0
    store, sid = registry["app"].state.store, shell["last"][-1]
    case = make_client(registry).dispute(sid, "Real Owner", "legal@real.example", "This is ours, see the deed.")
    admin.resolve_dispute(store, case["id"], "upheld", "only the claimant showed proof", without_notice=True)
    for more in ((), ("--leave-out-open",)):
        done, out = shell["register"]("--version", "2", *more)
        assert done != 0 and "suspended" in out and sid in out and "Someone registered" not in out, out
    assert stamps(registry) == 1


def test_an_owner_who_cannot_stamp_yet_is_told_what_is_needed(shell, registry):
    registry["settings"].require_identity = True
    done, out = shell["register"](typed=THEIRS)
    assert "before you can stamp, this owner needs" in str(done) and "an identity on record" in str(done)


def test_files_that_others_signed_are_told_of_once(shell, registry, tmp_path, monkeypatch):
    import pubtools as P

    ca = P.Authority()
    monkeypatch.setenv("GRANTSTAMP_CODESIGN_ROOTS", str(ca.pem(tmp_path / "roots.pem")))
    key, cert = ca.issue("Engine Works Ltd")
    (shell["game"] / "engine.dll").write_bytes(P.sign_pe(P.minimal_pe(code(70)), key, cert, [ca.mid]))
    done, out = shell["register"](typed=THEIRS)
    assert done == 0 and out.count("Engine Works Ltd") == 1
    assert "1 file signed by Engine Works Ltd, with a key that you have not proven" in out
    assert "If a key is yours, prove it first with `grantstamp owner publisher`." in out
    assert "(3 files, and 3 more listed as not claimed, " in out  # what the owner said is not theirs, and no more
    stamp = last_stamp(shell, registry)
    assert stamp["shipped"] == 3 and not stamp.get("third_party")  # nothing of the signed file was sent


def test_a_dry_run_shows_the_questions_and_keeps_and_sends_nothing(shell, registry):
    done, out = shell["register"]("--dry-run", typed=[])
    assert done == 3 and "2 questions about files" in out and "--settle" in out
    assert not shell["answers"].exists() and stamps(registry) == 0
    assert {m for m, _ in shell["asked"]} == {"GET"}
    # it stops where a registration would, since nobody has looked through the files yet
    done, out = shell["register"]("--dry-run", "--leave-out-open")
    assert done == 3 and "\n--leave-out-open counts once somebody has looked through what is registered.\n" in out
    done, out = shell["register"]("--dry-run", "--leave-out-open", "--yes")
    assert done == 0 and "dry run: nothing was registered" in out and stamps(registry) == 0
    assert not shell["answers"].exists()
    shown = json.loads(out[out.index("\n{") : out.rindex("}") + 1])
    assert shown["files"] == 3  # what it would claim
    assert "\n3 files would be registered as yours: 1 names you and in 2 no copyright holder was found.\n" in out


def test_the_report_alone_sends_nothing_and_settles_on_request(shell, registry):
    path = str(shell["game"])
    done, out = shell["run"]("report", path)
    assert done == 0 and shell["asked"] == [] and "Nothing was sent." in out and "Lior Halphon" in out
    assert "steam_api64.dll" in out and not shell["answers"].exists() and "would be registered" not in out
    done, out = shell["run"]("report", path, "--settle", typed=[*THEIRS, "n"])
    assert done == 0 and "Is all of that yours? [y/N, s, or what is not yours]" in out
    assert "Enter  no, and a registration asks again\n" in out   # what was answered stays
    assert "You did not say that these are yours, so a registration asks about them.\n" in out
    assert shell["run"]("report", path, "--settle")[0] == 3   # nobody has looked through the rest, and nobody is there
    done, out = shell["run"]("report", path)
    assert "Nobody has looked through these yet:\n\n" \
           "2 files in which no copyright holder was found\n    src/c.py\n" in out
    done, out = shell["run"]("report", path, "--settle", typed=["y"])
    assert done == 0 and shell["asked"] == [] and "Moon Harbor Games" not in out  # the account's own name
    assert "3 files would be registered as yours: 1 names you and in 2 no copyright holder was found.\n" in out
    assert "will be registered" not in out
    assert json.loads(shell["answers"].read_text())["names"]["Lior Halphon"] == NOT_MINE
    assert shell["run"]("report", path, "--settle")[0] == 0   # with nobody there, and nothing to ask
    done, out = shell["run"]("report", path, "--json")
    assert json.loads(out)["format"] == R.REPORT_FORMAT
    assert [p for p, _ in json.loads(out)["yours"]] == ["src/c.py", "src/main.py", "src/util.py"]
    assert shell["register"]()[0] == 0  # settled ahead of a build job


def test_answers_can_be_kept_elsewhere(shell, registry, tmp_path, monkeypatch):
    assert "there is no folder" in shell["register"]("--answers", str(tmp_path / "no" / "a.json"))[0]
    inside = shell["game"] / "Kept [1].json"
    done, out = shell["register"]("--answers", str(inside), typed=THEIRS)
    assert done == 0 and inside.exists() and not shell["answers"].exists()
    assert shell["register"]("--answers", str(inside), "--version", "2")[0] == 0
    assert last_stamp(shell, registry)["files"] == 3  # and it is no file of the project
    monkeypatch.setenv("HOME", str(tmp_path))
    assert shell["run"]("report", "~/game", "--answers", "~/game/Kept [1].json")[0] == 0


def test_answers_count_for_the_owner_who_gave_them(shell, registry):
    assert shell["register"](typed=THEIRS)[0] == 0
    given = shell["answers"].read_text()
    shell["owner"]("other", "Someone Else")
    done, out = shell["register"]()
    assert done == 3 and "with another owner's key" in out and stamps(registry) == 1
    done, out = shell["run"]("report", str(shell["game"]))
    assert done == 0 and "They do not count here." in out and "3 questions need an answer" in out
    assert shell["answers"].read_text() == given  # nothing was written over
    done, out = shell["register"](typed=["n", "", "", "y", "n", "n", "n"])
    assert "Did you give them?" in out and out.count("Whose is it?") == 3 and shell["answers"].read_text() != given
    # the same person with a new key says so, and is asked nothing else
    shell["owner"]("third", "Moon Harbor")
    done, out = shell["register"](typed=["y"])
    assert "Whose is it?" not in out


@pytest.mark.parametrize("status", [500, 429, 503, 404, 403, 401])
def test_a_registry_that_fails_does_not_make_the_owner_a_stranger(shell, registry, status):
    """Without the account's own names, the owner's files would be asked about, or left out. A gateway before a registry
    can say 403 or 404 too. Only a registry that does not know the key says 401."""
    before = shell["cli"].load_config()
    shell["fail"]["/v1/whoami"] = status
    done, out = shell["register"](typed=[])
    assert done != 0 and "Did you make any of them?" not in out, out  # not even the first question
    assert ("this key has no owner account at http://testserver" in str(done)) is (status == 401)
    assert shell["cli"].load_config() == before and stamps(registry) == 0


def test_the_report_knows_the_keys_that_the_owner_proved(shell, registry, tmp_path, monkeypatch):
    import pubtools as P

    ca = P.Authority()
    monkeypatch.setenv("GRANTSTAMP_CODESIGN_ROOTS", str(ca.pem(tmp_path / "roots.pem")))
    key, cert = ca.issue("Moon Harbor Ltd")
    (shell["game"] / "game.exe").write_bytes(P.sign_pe(P.minimal_pe(code(71)), key, cert, [ca.mid]))
    out = shell["run"]("report", str(shell["game"]))[1]
    assert "1 file signed by Moon Harbor Ltd, with a key that you have not proven" in out
    proven = entry_from_bytes((shell["game"] / "game.exe").read_bytes(), "game.exe")["signed_by"]["key"]
    shell["cli"].save_config({**shell["cli"].load_config(), "codesign_keys": [proven]})
    assert "Moon Harbor Ltd" not in shell["run"]("report", str(shell["game"]))[1]


def test_a_build_machine_that_can_write_nothing_still_registers(shell, registry, monkeypatch):
    assert shell["register"](typed=THEIRS)[0] == 0
    (shell["game"] / "third_party" / "new.c").write_bytes(code(30))
    real = os.replace

    def refuse(a, b):
        if str(b).endswith("answers.json"):
            raise PermissionError(13, "Permission denied")
        real(a, b)

    monkeypatch.setattr(R.os, "replace", refuse)
    done, out = shell["register"]("--version", "2")
    assert done == 0 and "note: the answers cannot be kept in" in out and "third_party/new.c" in out
    (shell["game"] / "src" / "noise.py").write_bytes(code(31, "# Copyright 2021 Ana Lima\n"))
    done, out = shell["register"]("--version", "3")  # but new answers need a place
    assert "Name another file with --answers" in str(done) and stamps(registry) == 2


def test_a_file_name_that_is_no_utf8_stops_nothing(shell, registry):
    odd = os.fsdecode(b"fran\xe7ais.py")
    try:
        (shell["game"] / "third_party" / odd).write_bytes(code(40))
    except (OSError, UnicodeError):
        pytest.skip("this disk takes no such name")
    done, out = shell["register"](typed=["", "", "s", "n", "n"])
    assert done == 0, out
    assert last_stamp(shell, registry)["shipped"] == 4
    assert shell["register"]("--version", "2")[0] == 0
    assert json.loads(shell["run"]("report", str(shell["game"]), "--json")[1])


def test_what_is_typed_to_leave_files_out_works_for_folders_and_capitals(shell, registry):
    (shell["game"] / "Docs").mkdir()
    (shell["game"] / "Docs" / "Guide.md").write_bytes(code(41, "Copyright 2020 Ann Bolt\n"))
    skip = [x for p in ("third_party/", "./src/Shade.py", "Docs") for x in ("--exclude", p)]
    done, out = shell["run"]("report", str(shell["game"]), *skip)
    assert "Nothing needs an answer." in out and "read 3 files." in out


def test_nothing_left_to_register_registers_nothing(shell, registry, tmp_path):
    (tmp_path / "lib").mkdir()
    assert "there is no file to claim" in shell["run"]("register", str(tmp_path / "lib"), "--title", "Z")[0]
    (tmp_path / "lib" / "z.c").write_bytes(code(60, "/* Copyright 2001 Mark Adler */\n"))
    done, out = shell["run"]("register", str(tmp_path / "lib"), "--title", "Z", typed=["", "y", "n"])
    assert "no file is left" in str(done) and stamps(registry) == 0
    # one file by itself, with the name of a well-known part, is asked about too
    (tmp_path / "SDL2.dll").write_bytes(code(61))
    done, out = shell["run"]("register", str(tmp_path / "SDL2.dll"), "--title", "SDL")
    assert done == 3 and "It has the name of a well-known part that many programs ship." in out


# ---------------------------------------------------------------- the command, after the second reviews
def test_a_name_written_into_the_answers_settles_its_files_at_the_next_run(shell, registry):
    """docs/agents.md tells an agent to do this. It exited with 3 again, and --leave-out-open left the files out."""
    for n in "ab":
        (shell["game"] / "src" / f"{n}.py").write_bytes(code(80 + ord(n), "# Copyright 2020 Lior Halphon\n"))
    done, out = shell["register"]()
    assert done == 3 and "3 files, such as src/a.py\n    They name Lior Halphon (3)." in out
    assert 'a.py says: "Copyright 2020 Lior Halphon"' in out
    doc = json.loads(shell["answers"].read_text())
    doc["names"]["Lior Halphon"] = "mine"
    shell["answers"].write_text(json.dumps(doc))
    done, out = shell["register"]("--leave-out-open", "--yes")
    assert done == 0 and "3 files are yours by the names that you chose: Lior Halphon." in out
    assert last_stamp(shell, registry)["files"] == 6
    assert "2 files are left out for now, since nobody has answered." in out
    # and also when the question about them was answered first, and the name is corrected later
    doc = json.loads(shell["answers"].read_text())
    doc["names"]["Lior Halphon"] = "not mine"
    shell["answers"].write_text(json.dumps(doc))
    answer(shell, folder="not mine")
    assert shell["register"]("--version", "2")[0] == 3
    answer(shell, folder="not mine", names="not mine")
    assert shell["register"]("--version", "2")[0] == 3   # nobody has looked through the rest
    answer(shell, rest="mine")
    assert shell["register"]("--version", "2")[0] == 0 and last_stamp(shell, registry)["files"] == 3
    doc = json.loads(shell["answers"].read_text())
    doc["names"]["Lior Halphon"] = "mine"
    shell["answers"].write_text(json.dumps(doc))
    assert shell["register"]("--version", "3")[0] == 0 and last_stamp(shell, registry)["files"] == 6


def test_nothing_is_signed_before_the_owner_has_seen_what(shell, registry):
    (shell["game"] / "art").mkdir()
    (shell["game"] / "art" / "hero.png").write_bytes(code(90))
    done, out = shell["register"](typed=["", "", "n", "m"], last="n")
    assert done == "nothing was registered" and stamps(registry) == 0
    assert "5 files will be registered as yours, with your signature: 1 names you, 1 is yours as you said and in 3 " \
           "no copyright holder was found.\nYou said that these are yours, though something in them or around them " \
           "points elsewhere:\n  src/shade.py, with the name of Lior Halphon\nAmong the 5 files is 1 picture." in out
    assert "The SHA-256 of 2 files that you ship" in out
    done, out = shell["register"](typed=[], last="y")          # the answers were kept, so this is all that is asked
    assert done == 0 and out.count("? [y/N") == 1 and "Register them? [y/N, s, or what is not yours]" in out
    assert "Enter  no, and nothing is registered\n" in out
    done, out = shell["register"]("--version", "2", "--yes", typed=[], last="")
    assert done == 0 and "? [y/N" not in out and "with your signature: " in out


def test_nothing_waits_for_a_person_who_is_not_there(shell, registry, monkeypatch):
    """--batch and --leave-out-open still waited at a terminal, at the question about other owners' stamps."""
    rival, _ = own(registry, "Rival Works")
    each = [R.sha256_hex(b"%d" % i) for i in range(300)]
    story = "\n".join(" ".join(h[k : k + 6] for k in range(0, 60, 6)) for h in each)  # words of its own
    rival.register({"files": [entry_from_bytes(story.encode(), "a.txt", Options(cap=REF_CAP))]}, title="Rival story")
    (shell["game"] / "src" / "story.txt").write_text(story + "\nand a line more\n")
    typed = []
    monkeypatch.setattr("builtins.input", lambda q: typed.append(q) or "")
    assert shell["register"]("--batch", typed=[])[0] == 3
    answer(shell, folder="not mine", names="not mine")
    assert shell["register"]("--batch", typed=[])[0] == 3
    answer(shell, rest="mine")
    for how in ("--batch", "--leave-out-open"):
        done, out = shell["register"](how, "--version", how[2:], typed=[])
        assert done == 0 and typed == [] and "there is nobody to ask, so it registers" in out, out


def test_yes_is_an_answer_too(shell, monkeypatch):
    monkeypatch.setattr(sys.stdout, "isatty", lambda: True, raising=False)
    for typed, said in (("yes", True), (" Y ", True), ("n", False), ("", False), ("yess", False)):
        monkeypatch.setattr(sys, "stdin", Terminal(typed + "\n"))
        assert shell["cli"]._ask("Do you accept the Terms? [y/N] ") is said, typed


def test_a_question_that_nobody_sees_is_not_asked(shell, registry, monkeypatch):
    monkeypatch.setattr(sys, "stdin", Terminal(""))
    assert shell["cli"]._terminal() is False                      # what is written goes to a file or a pipe
    monkeypatch.setattr(sys.stdout, "isatty", lambda: True, raising=False)
    assert shell["cli"]._terminal() is True


def test_the_report_of_a_registration_that_was_cut_off_is_kept(shell, registry, monkeypatch):
    """The claim holds the report's digest, and the report a random salt. So it could be lost for good."""
    assert shell["register"](typed=THEIRS)[0] == 0
    reports, real = shell["home"] / "reports", shell["cli"].client
    before = set(reports.iterdir())

    def cut(after, exc):
        def client(args, role=None, required=True):
            c = real(args, role, required)
            send = c._request

            def request(method, path, *a, **k):
                got = send(method, path, *a, **k)
                if (method, path) == ("POST", "/v1/stamps") and not (a and (a[0] or {}).get("dry_run")) and after:
                    raise exc
                return got
            c._request = request
            return c
        monkeypatch.setattr(shell["cli"], "client", client)
    cut(True, KeyboardInterrupt())
    done, out = shell["register"]("--version", "2")
    assert done != 0 and "The registry may have stored the stamp" in out and stamps(registry) == 2
    path, listing = sorted(set(reports.iterdir()) - before, key=lambda p: len(p.name))
    assert path.name.startswith("unsent-") and str(path) in out and listing == path.with_suffix(".files.json")
    assert json.loads(listing.read_text())["files"]["#0"][0] == "src/c.py"
    db = registry["app"].state.store.db
    said = [make_client(registry).stamp(x["id"])["report"]["digest"] for x in db.query("SELECT id FROM stamps")]
    assert "sha256:" + R.sha256_hex(path.read_bytes()) in said
    # one that was refused leaves nothing behind
    path.unlink()
    listing.unlink()
    monkeypatch.setattr(shell["cli"], "client", real)
    shell["fail"]["/v1/stamps"] = 422
    before = set(reports.iterdir())
    assert shell["register"]("--version", "3")[0] != 0 and set(reports.iterdir()) == before


def test_a_registration_cut_off_by_its_owner_says_what_the_registry_holds(shell, registry, monkeypatch):
    assert shell["register"](typed=THEIRS)[0] == 0
    sid, real = shell["last"][-1], shell["cli"].client

    def client(args, role=None, required=True):
        c = real(args, role, required)

        def register(bundle, keep=None, dry_run=False, **kw):
            if not dry_run:
                keep(sid, 0, {})
                raise KeyboardInterrupt
            return {}
        c.register = register
        return c
    monkeypatch.setattr(shell["cli"], "client", client)
    done, out = shell["register"]("--version", "2")
    assert done != 0 and f"ONLY A PART MAY BE REGISTERED: `grantstamp show {sid}`" in out
    assert not list((shell["home"] / "reports").glob("unsent-*"))


def test_new_files_that_are_left_out_unasked_are_shown_before_the_registry_can_fail(shell, registry):
    assert shell["register"](typed=THEIRS)[0] == 0
    (shell["game"] / "third_party" / "glue.c").write_bytes(code(95))
    (shell["game"] / "src" / "x.py").write_bytes(code(96, "# Copyright 2021 Ana Lima\n"))
    shell["fail"]["/v1/stamps"] = 500
    done, out = shell["register"]("--version", "2", typed=["", "n"])
    assert done != 0 and "left out without asking: 1 file that you were not asked about" in out
    assert "third_party/glue.c" in out
    shell["fail"].clear()
    # nothing was signed, so it is told of again. It was said once, and the release that was signed was silent
    done, out = shell["register"]("--version", "2", typed=[])
    assert done == 0 and "left out without asking: 1 file that you were not asked about" in out
    assert "third_party/glue.c" in out and "not_told" not in json.loads(shell["answers"].read_text())
    # after that it is no longer new, and each release goes on naming it in a line, as it can be the owner's own
    later = "\n  1 file that you were never asked about, as it came later to what you had said is not yours: " \
            "third_party/glue.c\n"
    assert later not in out
    for version in "34":
        done, out = shell["register"]("--version", version, typed=[])
        assert done == 0 and "that you were not asked about" not in out and later in out


def test_what_is_not_theirs_stays_so_and_is_shown_once_it_names_nobody_but_them(shell, registry):
    assert shell["register"](typed=THEIRS)[0] == 0
    (shell["game"] / "src" / "shade.py").write_bytes(code(4, "# Copyright (c) 2026 Moon Harbor Games\n"))
    done, out = shell["register"]("--version", "2", typed=[])
    said = "1 file that you said is not yours, though it names no copyright holder but you now: src/shade.py"
    assert done == 0 and said in out and last_stamp(shell, registry)["files"] == 3


def test_a_terminal_that_closes_loses_no_answer(shell, registry):
    done, out = shell["run"]("register", str(shell["game"]), "--title", "Moonrise", typed=["", "1", "y"])
    assert "Stopped. Nothing was registered." in done and stamps(registry) == 0
    assert "To change one, change it there. Write \"open\" there to answer about its files in smaller pieces. Then " \
           "run the same command again" in done
    assert json.loads(shell["answers"].read_text())["names"] == {"Lior Halphon": "mine"}
    done, out = shell["register"](typed=["n"])                      # the parts and the names are not asked about again
    assert done == 0 and "Which of them are you" not in out and last_stamp(shell, registry)["files"] == 4


def test_nobody_answers_what_cannot_be_kept(shell, registry, monkeypatch):
    from pathlib import Path

    real = Path.write_bytes

    def write(self, data):
        if self.name.startswith(".new-"):
            raise PermissionError(13, "Permission denied")
        return real(self, data)
    monkeypatch.setattr(Path, "write_bytes", write)
    done, out = shell["register"](typed=THEIRS)
    assert done and f"the answers cannot be kept in {shell['answers']}: Permission denied" in f"{done}{out}"
    assert "Name another file with --answers" in f"{done}{out}" and "Did you make any" not in out
    assert {m for m, _ in shell["asked"]} == {"GET"} and stamps(registry) == 0


def test_answers_without_a_key_are_nobodys(shell, registry, monkeypatch, tmp_path):
    """Given with `grantstamp report --settle` before there was a key, they counted for whoever copied the project."""
    monkeypatch.setenv("GRANTSTAMP_HOME", str(tmp_path / "empty"))
    path = str(shell["game"])
    assert shell["run"]("report", path, "--settle", typed=["", "", "y", "n", "m", "m"])[0] == 0
    given = shell["answers"].read_text()
    assert json.loads(given)["key"] == ""
    monkeypatch.setenv("GRANTSTAMP_HOME", str(shell["home"]))
    done, out = shell["register"]()
    assert done == 3 and "were given without a key. They do not count here." in out
    done, out = shell["register"](typed=["n", *THEIRS])
    assert done == 0 and last_stamp(shell, registry)["files"] == 3
    old = shell["answers"].with_name("other.grantstamp-answers.json")
    assert f"are kept as {old}." in out and old.read_text() == given
    done, out = shell["register"]("--version", "2", "--answers", str(old), typed=["y"])
    assert done == 0 and last_stamp(shell, registry)["files"] == 4 and json.loads(old.read_text())["key"]


def test_an_earlier_stamp_that_claims_what_is_not_the_owners_is_told_of(shell, registry):
    done, out = shell["register"](typed=["", "", "n", "m"])
    assert done == 0 and "Earlier stamps of yours" not in out
    first = shell["last"][-1]
    answer(shell, folder="not mine", names="not mine")
    (shell["home"] / "reports" / "odd.files.json").write_text("[1]")
    done, out = shell["register"]("--version", "2")
    assert done == 0 and last_stamp(shell, registry)["files"] == 3
    assert "Earlier stamps of yours claim files that you now say are not yours. A new stamp does not end that." in out
    assert f"\n  Moonrise ({first})  1 file: src/shade.py\n" in out and out.count("  1 file: ") == 1
    assert "`grantstamp disclaim FILE` lets go of single files in all of your stamps:" in out
    # not a file that the owner claims still, though a copy of it lies in a folder that is not theirs
    own = shell["game"] / "src" / "util.py"
    (shell["game"] / "third_party" / "util.py").write_bytes(own.read_bytes())
    done, out = shell["register"]("--version", "3", typed=["m"])
    assert done == 0 and last_stamp(shell, registry)["files"] == 3
    assert "Earlier stamps of yours" in out
    assert not [x for x in out.splitlines() if x.startswith("  Moonrise ") and "util.py" in x]


def test_the_last_lines_count_what_is_registered(shell, registry):
    rival, _ = own(registry, "Rival Works")
    shade = (shell["game"] / "src/shade.py").read_bytes()
    rival.register({"files": [entry_from_bytes(shade, "s.py", Options(cap=REF_CAP))]}, title="Rival engine")
    done, out = shell["register"](typed=["", "", "n", "m", "y"])
    assert done == 0 and "Someone registered this file before you" in out
    assert "stays in as yours, as you said" not in out and "3 files will be registered as yours" in out


def test_with_no_default_excludes_a_well_known_part_is_asked_about(shell, registry):
    done, out = shell["register"]("--no-default-excludes")
    assert done == 3 and "steam_api64.dll\n    It has the name of a well-known part that many programs ship." in out


def test_what_was_not_read_and_what_left_out_nothing_is_said(shell, registry, monkeypatch):
    from grantstamp.fingerprint import bundle

    path = str(shell["game"])
    done, out = shell["run"]("report", path, "--exclude", "thirdparty", "--exclude", f"{path}/third_party")
    assert 'note: --exclude "thirdparty" leaves out nothing' in out and out.count("leaves out nothing") == 1
    assert "third_party" not in out.split("leaves out nothing")[1]
    monkeypatch.setattr(bundle.Options, "max_files", 4)
    real = bundle.Options
    monkeypatch.setattr("grantstamp.fingerprint.Options", lambda **kw: real(max_files=4, **kw))
    done, out = shell["run"]("report", path)
    assert "note: 2 more files were not read. A stamp holds at most 4," in out


def test_the_folders_that_tools_fill_are_passed_over_and_named(shell, registry):
    for name in (".gradle/a.bin", "tools/.tox/b.bin"):
        (shell["game"] / name).parent.mkdir(parents=True)
        (shell["game"] / name).write_bytes(code(97))
    done, out = shell["register"](typed=THEIRS)
    assert done == 0 and last_stamp(shell, registry)["files"] == 3
    assert "note: passed over .gradle/, tools/.tox/, since tools make what is in them. Add --no-default-excludes" in out
    assert "passed over .gradle/" in shell["run"]("report", str(shell["game"]))[1]


def test_the_command_that_a_dry_run_names_has_the_answers_file(shell, registry, tmp_path):
    done, out = shell["register"]("--dry-run", "--answers", str(tmp_path / "a.json"))
    assert done == 3 and f'--settle --answers "{tmp_path / "a.json"}"' in out


# ---------------------------------------------------------------- the command, as that tester used it
def test_the_last_question_shows_the_files_and_takes_one_out(shell, registry):
    (shell["game"] / "art").mkdir()
    for n in ("hero", "tree"):
        (shell["game"] / "art" / f"{n}.png").write_bytes(code(ord(n[0])))
    (shell["game"] / "build").mkdir()
    (shell["game"] / "build" / "hero.png").write_bytes((shell["game"] / "art" / "hero.png").read_bytes())
    done, out = shell["register"](typed=[*THEIRS, "s", "s art", "nothing", "art/hero.png"], last="YES")
    assert done == 0 and last_stamp(shell, registry)["files"] == 4, out
    assert "\n5 files in which no copyright holder was found:\n    art/hero.png\n" in out
    assert "\n1 file that names you:\n    src/main.py\n" in out and "Nothing here is called that." in out
    assert out.count("    art/tree.png\n") == 2 and out.count("    src/util.py\n") == 1       # "s art" shows that alone
    assert "    Left out as not yours: 1 file: art/hero.png.\n" in out
    assert "Left out too, as it holds the same bytes as what is not yours: build/hero.png" in out
    # it is kept as an answer. Given for a folder, it covers what comes there later
    done, out = shell["register"]("--version", "2", typed=["art"])
    assert done == 0 and last_stamp(shell, registry)["files"] == 3
    (shell["game"] / "art" / "new.png").write_bytes(code(77))
    done, out = shell["register"]("--version", "3")
    assert done == 0 and last_stamp(shell, registry)["files"] == 3 and "1 file that you were not asked about" in out
    # nothing left is nothing registered
    done, out = shell["register"]("--version", "4", typed=["src", "."])
    assert done == "nothing was registered: no file is left to register" and stamps(registry) == 3


def test_no_and_quit_can_be_typed_at_the_questions_that_ask_for_numbers():
    """"n" for none of these names was no number, so the question came again and again, and so it did after "q"."""
    files = [entry("a.c", "Ann Bolt"), entry("b.c", "Bo Chen")]
    for typed in ("n", "No", "none", "0", ""):
        a, said, keys = R.Answers(), [], iter([typed, "y"])
        S.ask_names(R.make(files), a, said.append, lambda _: next(keys))
        assert a.names == {"Ann Bolt": NOT_MINE, "Bo Chen": NOT_MINE}, typed
        assert not any("Type numbers" in x for x in said)
    for typed in ("q", "QUIT", None):
        a = R.Answers()
        with pytest.raises(S.Stopped):
            S.ask_names(R.make(files), a, str, lambda _: typed)
        assert a.names == {}


def test_an_authors_name_at_the_last_question_leaves_out_that_authors_files(shell, registry):
    """It said how many files give an author, but not which, and did not know the name when it was typed."""
    for n, who in (("moon", "Achim Staebler"), ("sun", "Achim Staebler"), ("star", "Eva Novak, Inc.")):
        (shell["game"] / f"{n}.css").write_text(f"/*\n * Theme {n}\n * Author: {who}\n */\n" + f"a.{n} {{ }}\n" * 40)
    done, out = shell["register"](typed=[*THEIRS, "s", "s Achim Staebler", "Eva Novak, Inc.", "Bo Nobody"], last="n")
    assert "    moon.css: Achim Staebler\n    sun.css: Achim Staebler\n" in out
    assert out.count("    sun.css\n") == 2 and out.count("    star.css\n") == 1   # "s" and a name shows theirs alone
    assert "    Left out as not yours: 1 file: star.css.\n" in out and "Nothing here is called that." in out
    done, out = shell["register"](typed=["achim staebler, src/util.py"])
    assert done == 0 and "    Left out as not yours: 2 files: moon.css and sun.css.\n" in out
    assert "    Left out as not yours: 1 file: src/util.py.\n" in out and last_stamp(shell, registry)["files"] == 2


def test_what_exclude_left_out_is_not_claimed_later_without_a_word(shell, registry):
    assert shell["register"]("--exclude", "src/util.py", "--exclude", "nowhere", typed=THEIRS)[0] == 0
    assert last_stamp(shell, registry)["files"] == 2
    assert json.loads(shell["answers"].read_text())["excluded"] == ["/src/util.py"]
    done, out = shell["register"]("--version", "2")
    assert done == 3 and "src/util.py\n    It fits --exclude src/util.py, which left files out before." in out
    assert shell["register"]("--version", "2", "--exclude", "src/util.py")[0] == 0
    done, out = shell["register"]("--version", "3", typed=["m"])
    assert done == 0 and last_stamp(shell, registry)["files"] == 3
    assert shell["register"]("--version", "4")[0] == 0


def test_an_earlier_version_that_is_claimed_is_told_of_until_it_is_withdrawn(shell, registry):
    shade = shell["game"] / "src" / "shade.py"
    assert shell["register"](typed=["", "", "n", "m"])[0] == 0
    first = shell["last"][-1]
    shade.write_bytes(shade.read_bytes() + b"# one line more\n")
    answer(shell, folder="not mine", names="not mine")
    done, out = shell["register"]("--version", "2")
    assert done == 0 and "Earlier stamps of this project claim 1 file with other contents, at the same path as " in out
    assert "Earlier stamps of yours" not in out   # none claims the file that is not theirs now
    assert shell["run"]("withdraw", first)[0] == 0
    done, out = shell["register"]("--version", "3")
    assert done == 0 and "Earlier stamps of" not in out


def test_a_project_too_large_for_the_account_is_told_before_any_question(shell, registry, monkeypatch):
    settings = registry["settings"]
    monkeypatch.setattr(settings, "quota_features_unverified", 60)
    done, out = shell["register"](typed=THEIRS)
    told = out.index("note: if all of it is yours, these files take ")
    assert told < out.index("Did you make any of them?") and "grantstamp owner domain" in out
    assert str(done).startswith("nothing was registered: these files take ") and "nothing is asked twice" in str(done)
    assert "They cannot be registered as they are: these files take " in out and "Register them?" not in out
    assert stamps(registry) == 0 and "Whose is it?" not in shell["register"]("--dry-run")[1]
    monkeypatch.setattr(settings, "quota_features_unverified", 20_000)
    done, out = shell["register"]("--yes")   # with the answers from before
    assert done == 0 and "room" not in out
    monkeypatch.setattr(settings, "quota_stamps_unverified", 1)
    done, out = shell["register"]("--version", "2", "--yes")
    assert "this account holds 1 stamps, as many as it can" in str(done) + out and stamps(registry) == 1
    # a registry that does not say it refuses, and that is told in words
    monkeypatch.setattr(shell["cli"], "_room", lambda c: None)
    done, out = shell["register"]("--version", "2", "--yes")
    assert str(done).startswith("NOT REGISTERED: Fair-use limit reached. The account holds 1 of 1 stamps and "), done
    assert "{" not in str(done) and "grantstamp owner domain" in str(done)


def test_where_nobody_is_there_the_names_are_to_be_answered_first(shell, registry):
    done, out = shell["register"]()
    assert done == 3 and "1. Answer about the names first, in " in out
    assert "That settles the files that name nobody else but the owner." in out
    doc = json.loads(shell["answers"].read_text())
    doc["names"] = {"Lior Halphon": "not mine"}
    shell["answers"].write_text(json.dumps(doc))
    done, out = shell["register"]()
    assert done == 3 and "1. Answer about the names first" not in out and "The answers go in " in out
    # what was said of names before is said again, as it settles much
    done, out = shell["run"]("report", str(shell["game"]))
    assert done == 0 and "You said before that Lior Halphon is not yours." in out


def test_output_that_nobody_reads_to_its_end_gives_no_traceback(shell, monkeypatch):
    class Gone(io.StringIO):
        def write(self, text):
            raise BrokenPipeError

        def fileno(self):
            return os.open(os.devnull, os.O_WRONLY)
    monkeypatch.setattr(sys, "stdout", Gone())
    with pytest.raises(SystemExit) as end:
        shell["cli"].main(["report", str(shell["game"])])
    assert end.value.code == 1


def test_a_folder_that_a_package_manager_fills_is_named(shell, registry):
    (shell["game"] / "web" / "node_modules" / "left").mkdir(parents=True)
    (shell["game"] / "web" / "node_modules" / "left" / "index.js").write_bytes(code(5))
    done, out = shell["run"]("report", str(shell["game"]))
    assert "note: passed over web/node_modules/, since a package manager fetches what is in it\n" in out
    done, out = shell["run"]("report", str(shell["game"]), "--no-default-excludes")
    assert "web/node_modules/" in out and "index.js" not in out


# ---------------------------------------------------------------- the command, as the second first-time tester used it
def test_what_is_left_out_at_the_last_question_can_be_taken_back(shell, registry):
    """Typed as "src", 336 files of his own were out, and only the answers file could bring them back."""
    done, out = shell["register"](typed=[*THEIRS, "src/util.py", "b", "src", "b", "main.py, c.py", "nothing, util.py",
                                        "c.py, nothing", "nothing"])
    assert done == 0 and last_stamp(shell, registry)["files"] == 1, out
    assert out.count("    Taken back.\n") == 2 and out.count("? [y/N, s, b, or what is not yours] ") == 5
    assert out.count("\n  b  take back the last thing that you left out here\n") == 1   # the keys are shown once
    assert "\nNothing is left. [b to take the last one back, Enter to stop] " in out   # src was all there is
    assert out.count("\n3 files will be registered as yours") == 3 and "Nothing here is called that." in out
    assert 'Nothing here is called "nothing", so nothing was left out. Type the name of a file or a folder as' in out
    assert 'Nothing here is called "c.py" or "nothing", so nothing was left out. ' in out
    doc = json.loads(shell["answers"].read_text())
    assert {(x["what"], x["answer"]) for x in doc["questions"]} == {
        ("third_party", "not mine"), ("Lior Halphon", "not mine"), ("src/main.py", "not mine"),
        ("src/c.py", "not mine")}
    assert shell["register"]("--version", "2", typed=["q"], last="")[0] == "nothing was registered"


def test_in_a_build_job_only_what_somebody_looked_through_is_signed(shell, registry):
    """A build job signed for 61 files of Lua and stb. No run before it had ever spoken of them."""
    assert shell["register"](typed=THEIRS)[0] == 0
    seen = [R.sha256_hex(n.encode())[:6] + R.sha256_hex((shell["game"] / "src" / n).read_bytes())[:8]
            for n in ("main.py", "util.py", "c.py")]
    assert json.loads(shell["answers"].read_text())["looked_at"] == {"src": " ".join(["*", *sorted(seen)])}
    (shell["game"] / "src" / "more.py").write_bytes(code(50))        # beside what the owner has looked through
    assert shell["register"]("--version", "2")[0] == 0 and last_stamp(shell, registry)["files"] == 4
    for name in ("a", "b"):
        (shell["game"] / "kit" / name).mkdir(parents=True)
        (shell["game"] / "kit" / name / "x.py").write_bytes(code(60 + ord(name)))
    done, out = shell["register"]("--version", "3")
    assert done == 3 and "NOT REGISTERED: nobody has looked through what is new yet." in out and stamps(registry) == 2
    assert "2 files in which no copyright holder was found\n    kit/a/x.py\n    kit/b/x.py\n" in out
    assert "An AI agent has to put them to its user" in out and '"mine" at that question registers them' in out
    done, out = shell["register"]("--version", "3", "--leave-out-open")
    assert done == 0 and last_stamp(shell, registry)["files"] == 4 and "left out, since nobody has answered" in out
    assert shell["register"]("--version", "4")[0] == 3                 # it was left out, and nobody has looked still
    assert shell["register"]("--version", "4", "--yes")[0] == 0 and last_stamp(shell, registry)["files"] == 6
    assert shell["register"]("--version", "5")[0] == 3
    answer(shell, rest="open")
    done, out = shell["register"]("--version", "5")
    assert done == 3 and "kit/a/x.py\n" in out and "kit/b/x.py\n" in out and "questions about files" in out
    # a person sees what is new
    done, out = shell["register"]("--version", "5", typed=["m", "n"])
    assert done == 0 and last_stamp(shell, registry)["files"] == 5, out
    (shell["game"] / "art").mkdir()
    (shell["game"] / "art" / "hero.png").write_bytes(code(70))
    done, out = shell["register"]("--version", "6", typed=[])
    assert done == 0 and "\nNew since you last looked, and no copyright holder was found in it:\n" \
                         "    art/hero.png\n" in out
    assert shell["register"]("--version", "7")[0] == 0
    # what names the owner needs no look, and it is no look at what comes beside it
    (shell["game"] / "net").mkdir()
    (shell["game"] / "net" / "a.py").write_bytes(code(80, "# Copyright 2025 Moon Harbor Games\n"))
    assert shell["register"]("--version", "8")[0] == 0
    (shell["game"] / "net" / "b.py").write_bytes(code(81))
    assert shell["register"]("--version", "9")[0] == 3
    answer(shell, rest="mine")
    assert shell["register"]("--version", "9")[0] == 0
    assert "net" in json.loads(shell["answers"].read_text())["looked_at"]


def test_a_file_that_was_registered_before_is_asked_about_when_it_moves_to_others(shell, registry):
    assert shell["register"](typed=THEIRS)[0] == 0
    (shell["game"] / "src" / "util.py").rename(shell["game"] / "third_party" / "util.py")
    (shell["game"] / "third_party" / "new.c").write_bytes(code(31))
    done, out = shell["register"]("--version", "2")
    assert done == 3 and "third_party/util.py\n    You registered it before, as src/util.py. Now it lies in " \
                         "third_party/, and you said that what is there is not yours.\n" in out, out
    assert "left out without asking: 1 file that you were not asked about" in out
    done, out = shell["register"]("--version", "2", typed=["m"])
    assert done == 0 and last_stamp(shell, registry)["files"] == 3


def test_what_does_not_fit_is_said_at_the_last_question_and_can_be_made_to_fit(shell, registry, monkeypatch):
    """Two hundred files "will be registered", it said, and after the yes that they take 27 times the room."""
    each = [R.sha256_hex(b"%d" % i) for i in range(300)]   # with more features than the rest has
    (shell["game"] / "src" / "big.txt").write_text("\n".join(" ".join(re.findall("......", h)) for h in each))
    assert shell["register"](typed=THEIRS)[0] == 0
    settings = registry["settings"]
    from grantstamp.client import Client
    c = Client("http://testserver", shell["cli"].load_key("owner"), http=registry["http"])
    each = c.room()["features"]["used"]
    monkeypatch.setattr(settings, "quota_features_unverified", 3 * each)
    done, out = shell["register"]("--version", "2", typed=[])
    assert done == 0 and "After this, the account has no room left for another release of this size." not in out
    done, out = shell["register"]("--version", "3", typed=[])
    told = "After this, the account has no room left for another release of this size. An account with a verified " \
           "domain has more room: `grantstamp owner domain example.com` begins that. A stamp that you withdraw gives " \
           "its room back, and claims its files no longer: `grantstamp withdraw <stamp>`.\n"
    assert done == 0 and told in out
    # a build job says it too, as its next run would only fail. And it is true of a stamp that is withdrawn
    c.withdraw(shell["last"][-1])
    assert c.room()["features"]["left"] == each
    done, out = shell["register"]("--version", "3.1")
    assert done == 0 and told in out
    monkeypatch.setattr(settings, "quota_features_unverified", 4 * each - each // 3)
    done, out = shell["register"]("--version", "4", typed=["y", "s"], last="")
    assert "They cannot be registered as they are: these files take 1.5 times the room" in out, out
    assert str(done).startswith("nothing was registered: these files take 1.5 times") and "Register them?" not in out
    assert "\nLeave something out? [Enter to stop, s, or its name] " in out
    assert "That does not fit, so it cannot be registered. Leave something out, or press Enter to stop.\n" in out
    assert "\n  Enter  no, and nothing is registered\n" in out and "  y  yes" not in out    # it is no key here
    assert "3 files in which no copyright holder was found:" in out
    done, out = shell["register"]("--version", "4", typed=["src/big.txt"])
    assert done == 0 and last_stamp(shell, registry)["files"] == 3 and out.count("Register them? [y/N") == 1


def test_a_name_typed_at_the_end_is_taken_as_it_stands(tmp_path):
    """Names in web projects hold brackets, which are a pattern elsewhere, and a terminal puts quotes around a space."""
    from grantstamp.fingerprint.bundle import called

    names = ["src/a.png", "a b/c d.txt", "app/[id]/[id].tsx", "app/i.tsx", "app/d.tsx", "x[1].c"]
    for typed, found in (
        ("[id].tsx", [2]), ("[id]", [2]), ("app/[id]", [2]), ("app\\[id]", [2]), ("x[1].c", [5]), ("[a-d].tsx", [4]),
        ("a b", [1]), ('"a b"', [1]), ("'a b/c d.txt'", [1]), ('"', []), ('""', []), ("[", []), ("*.PNG", [0]),
    ):
        assert called(typed, names, tmp_path) == found, typed


def test_an_archive_is_named_as_it_is_called(shell, registry):
    with zipfile.ZipFile(shell["game"] / "art.zip", "w") as z:
        for i in range(3):
            z.writestr(f"sprites/{i}.txt", code(80 + i))
    done, out = shell["register"](typed=[*THEIRS, "art.zip/sprites/1.txt", "art.zip"])
    assert done == 0 and last_stamp(shell, registry)["files"] == 3, out
    assert "Left out as not yours: 1 file: art.zip!/sprites/1.txt.\n" in out and "Left out as not yours: 3 files" in out


def test_a_match_alone_is_said_to_be_no_reason_for_a_case(shell, registry):
    rival, _ = own(registry, "Rival Works")
    each = [R.sha256_hex(b"%d" % i) for i in range(300)]
    story = "\n".join(" ".join(h[k : k + 6] for k in range(0, 60, 6)) for h in each)
    rival.register({"files": [entry_from_bytes(story.encode(), "a.txt", Options(cap=REF_CAP))]}, title="Rival engine")
    (shell["game"] / "src" / "story.txt").write_text(story + "\nand a line more\n")
    done, out = shell["register"](typed=THEIRS)
    assert done == 0 and "Rival engine" in out and "so it is no reason for a case by itself" in out


# ---------------------------------------------------------------- the command, as the third first-time tester used it
def test_all_files_can_be_looked_through_page_by_page_and_by_pattern(shell, registry):
    """30 of 168 files were shown, and the list never came to the pictures of others among them."""
    for i in range(45):
        (shell["game"] / f"d{i:02}").mkdir()
        (shell["game"] / f"d{i:02}" / "x.py").write_bytes(code(200 + i))
    (shell["game"] / "d07" / "hero.png").write_bytes(code(300))
    done, out = shell["register"](typed=[*THEIRS, "s", "s", "s", "s d07", "s *.png", "s hero.png", "s d0", "s d07/"],
                                  last="n")
    pages = out.split("Register them? [y/N, s, or what is not yours] ")[1:]
    assert done == "nothing was registered" and len(pages) == 9, out
    assert pages[0].startswith(
        "\n48 files in which no copyright holder was found:\n    d07/ (2 files)\n    src/ (2 files)\n")
    assert pages[0].endswith("    d36/ (1 file)\n    and 9 more. Type s again for the next.\n\n")
    assert pages[1].startswith("    d37/ (1 file)\n") and pages[1].endswith("that names you:\n    src/main.py\n\n")
    assert pages[2] == pages[0]                                                # and then from the start
    assert pages[3] == pages[7] == (
        "\n2 files in which no copyright holder was found:\n    d07/hero.png\n    d07/x.py\n\n")
    assert pages[4] == pages[5] == "\n1 file in which no copyright holder was found:\n    d07/hero.png\n\n"
    assert pages[6] == "Nothing here is called that.\n\n"
    # a list that was begun is begun anew once something was left out
    done, out = shell["register"](typed=["s", "*.png", "s"], last="n")
    assert out.count("Type s again for the next.") == 2 and out.count("    d00/ (1 file)\n") == 2


def test_what_was_left_out_at_the_end_is_kept_at_once(shell, monkeypatch):
    """Whoever closed the terminal at the question that followed had to type it again."""
    for name, seed in (("art/a.png", 1), ("art/b.png", 2), ("doc/a.png", 1)):
        (shell["game"] / name).parent.mkdir(exist_ok=True)
        (shell["game"] / name).write_bytes(code(500 + seed))
    typed = iter([*THEIRS, "art"])

    def ask(question):
        got = next(typed, None)
        if got is None:
            raise KeyboardInterrupt
        return got
    monkeypatch.setattr("builtins.input", ask)
    done, out = shell["register"](typed=["-"] * 9)
    assert "Stopped. Nothing was registered." in str(done) and "doc/a.png\n    It is the same, byte for byte" in out
    kept = json.loads(shell["answers"].read_text())["questions"]
    assert ("art", "not mine") in [(x["what"], x["answer"]) for x in kept]


def test_what_takes_the_room_is_said_and_how_to_leave_out_files_of_ones_own(shell, registry, monkeypatch):
    """Whoever typed "tests" there gave them up as somebody else's, for good."""
    monkeypatch.setattr(registry["settings"], "quota_features_unverified", 60)
    done, out = shell["register"](typed=THEIRS)
    assert "Most room is taken by src/ (100%). To leave out files of your own for now, stop here and run this again " \
           "with --exclude, as --exclude tests. You are asked about them later then. What you type here is kept as " \
           "not yours.\n" in out


def test_files_of_others_in_a_folder_that_was_looked_through_are_named(shell, registry):
    """A library that somebody put into the source folder was signed for in a build job, and no word was said."""
    assert shell["register"](typed=THEIRS)[0] == 0
    for i, n in enumerate(("inflate.c", "adler32.c")):
        (shell["game"] / "src" / n).write_bytes(code(400 + i))
    done, out = shell["register"]("--version", "2")
    told = "\nNew since you last looked, and no copyright holder was found in them:\n" \
           "    src/adler32.c\n    src/inflate.c\n"
    assert done == 0 and told in out
    assert told in shell["register"]("--version", "2b", "--dry-run")[1]
    # that was no look, so they are named again until somebody has seen them
    assert told in shell["register"]("--version", "3")[1]
    done, out = shell["register"]("--version", "4", typed=["*32.c"])
    assert done == 0 and told in out and last_stamp(shell, registry)["files"] == 4
    assert "New since" not in shell["register"]("--version", "5")[1]
    # the folder with another name holds nothing new
    (shell["game"] / "src").rename(shell["game"] / "code")
    done, out = shell["register"]("--version", "6", "--yes")
    assert done == 0 and "New since" not in out
    # but one that is called as a file that is gone can be somebody else's, and so can one in a new folder
    (shell["game"] / "code" / "util.py").unlink()
    (shell["game"] / "kit").mkdir()
    (shell["game"] / "kit" / "util.py").write_bytes(code(410))
    done, out = shell["register"]("--version", "7")
    assert done == 3 and "nobody has looked through what is new yet" in out and "\nkit/util.py\n" in out, out


# ---------------------------------------------------------------- after the fourth first-time tester
def test_files_that_say_that_something_comes_from_elsewhere_are_listed_before_signing():
    """Files with "copied from https://..." were signed for, and of all that it said that they hold no name."""
    said = {"from": "Copied from Flutter", "author": ["Bo Chen"]}
    files = [entry("me.c", "Moon Harbor", **{"from": "Taken from https://x.example"}), entry("src/a.dart", **said),
             entry("src/b.c", author=["Ann Bolt"]), entry("src/c.c"), entry("lib/z.c", "Cy Diaz", **said)]
    rep = R.make(files, ["Moon Harbor"])
    assert S.about_to_claim(rep, {0, 1, 2, 3}) == [
        "4 files will be registered as yours, with your signature: 1 names you and in 3 no copyright holder was found.",
        "2 files say that something in them comes from elsewhere:",
        "  src/a.dart: Copied from Flutter",          # those with no holder first
        "  me.c: Taken from https://x.example",
        "1 file gives an author, and no copyright holder: Ann Bolt (1).",   # Bo Chen's is in the list above
    ]
    assert S.about_to_claim(rep, {1})[1:] == [
        "1 file says that something in it comes from elsewhere:", "  src/a.dart: Copied from Flutter"]
    many = R.make([entry(f"src/{i:02}.c", **{"from": f"Copied from Flutter {i}"}) for i in range(14)])
    shown = S.about_to_claim(many, set(range(14)))
    assert len(shown) == 15 and shown[13:] == [
        "  src/11.c: Copied from Flutter 11", "  and 2 more files. `grantstamp report --json` lists them all."]
    assert S.about_to_claim(many, set(range(14)), asks=True)[14] == (
        "  and 2 more files. Type s to see all of them first.")
    listed = S.files_to_show(many, set(range(14)))
    assert listed[:3] == ["", "14 files that say that something in them comes from elsewhere:",
                          "    src/00.c: Copied from Flutter 0"] and listed[17] == (
        "14 files in which no copyright holder was found:")
    assert S.files_to_show(rep, {1, 2}, "src")[:3] == [
        "", "1 file that says that something in it comes from elsewhere:", "    src/a.dart: Copied from Flutter"]
    assert S.elsewhere(rep, [0, 2]) == [("me.c", "Taken from https://x.example")]
    assert not many.lines   # it is often about a part of the file, so nobody is asked about it


def test_a_line_that_many_files_have_in_common_is_shown_once():
    """A port of another project says so at the top of all its files. 148 such lines hid what five files say."""
    head = "Based on Grbl (https://x.example/grbl)"
    port = [entry(f"src/{'ab'[i % 2]}/{i:02}.c", "Moon Harbor", **{"from": head + "." * (i % 2)}) for i in range(40)]
    files = [*port, entry("src/x.c", **{"from": "Copied from https://x.example/x"}),
             *(entry(f"src/y{n}.c", **{"from": "Taken from Flutter"}) for n in range(2))]
    rep = R.make(files, ["Moon Harbor"])
    assert S.about_to_claim(rep, set(range(43)))[1:] == [
        "43 files say that something in them comes from elsewhere:",
        "  src/x.c: Copied from https://x.example/x",
        "  2 files, such as src/y0.c: Taken from Flutter",
        f"  40 files, such as src/a/00.c: {head}"]
    listed = S.files_to_show(rep, set(range(43)))
    assert listed[:8] == [
        "", "43 files that say that something in them comes from elsewhere:",
        "    src/x.c: Copied from https://x.example/x",
        "    src/y0.c: Taken from Flutter", "    src/y1.c: Taken from Flutter",
        f"    40 files, which say: {head}", "        src/a/ (20 files)", "        src/b/ (20 files)"]
    assert S.files_to_show(rep, set(range(43)), "src/a")[2:5] == [
        f"    20 files, which say: {head}", "        src/a/00.c", "        src/a/02.c"]
    lines = [f"Copied from Flutter {i // 2}" for i in range(26)]        # what is left is counted in files
    rep = R.make([entry(f"src/{i:02}.c", **{"from": x}) for i, x in enumerate(lines)])
    assert S.about_to_claim(rep, set(range(26)))[-1] == (
        "  and 2 more files. `grantstamp report --json` lists them all.")


def test_the_projects_own_credits_are_pointed_at_before_signing():
    """It asked who made 60 pictures. The project's own CREDITS.md says it, and nothing pointed there."""
    files = [entry("art/a.png"), entry("docs/deep/AUTHORS"), entry("CREDITS.md"), entry("source/AUTH"),
             entry("a/NOTICE.txt"), entry("me.c", "Moon Harbor")]
    rep = R.make(files, ["Moon Harbor"])
    assert S.about_to_claim(rep, set(range(6)))[-1] == (
        "CREDITS.md, a/NOTICE.txt and source/AUTH may say who made some of them, so look into them first.")
    assert S.about_to_claim(rep, {0, 1})[-1] == (
        "docs/deep/AUTHORS may say who made some of them, so look into it first.")
    assert len(S.about_to_claim(rep, {0, 5})) == 2           # it has none
    assert S.about_to_claim(R.make([entry("NOTICE", "Moon Harbor")], ["Moon Harbor"]), {0})[1:] == []   # all name them


def test_what_the_owner_kept_is_named_with_whom_its_files_name():
    """"source/code/ (2 of its 117 files)" hid that a "mine" was about somebody else's two files."""
    files = [entry("code/a.c", "Bo Chen"), entry("code/b.c", "Cy Diaz"), *(entry(f"code/{n}.c") for n in "defgh"),
             entry("lib/x.c", licence={"of": "lib", "names": ["Ann Bolt"], "in": "LICENSE"}), entry("gradlew")]
    rep = R.make(files, [])
    line = R._line(rep, rep.ours, "folder", "code", [0, 1])
    rest = [x for x in rep.lines if 0 not in x.at and 1 not in x.at]
    rep.lines = [line, *rest]
    for x in rep.lines:
        x.answer = MINE
    shown = S.about_to_claim(rep, set(range(9)))
    assert "  code/ (2 of its 7 files): a.c, b.c, with the names of Bo Chen, Cy Diaz" in shown
    assert "  lib/x.c, with the name of Ann Bolt" in shown and "  gradlew" in shown
    four = R.make([entry("a.c", "Ann Bolt", "Bo Chen", "Cy Diaz", "Di Evans")])
    four.lines[0].answer = MINE
    assert S.about_to_claim(four, {0})[-1].count(", ") == 3 and S.about_to_claim(four, {0})[-1].endswith(" and 1 more")


def test_a_question_tells_files_that_name_only_the_owner_from_those_that_name_both():
    """Of three files that name the owner alone it said "They name you too", and what to do about the others."""
    own = {"of": "lib", "names": ["Bo Chen"], "in": "LICENSE"}
    changed = "A file is yours if it only mentions them. If you changed what they wrote, it is not yours alone."

    def said(*files):
        rep = R.make([*files, *(entry(f"lib/{n}.c", licence=own) for n in "xyz")], ["Moon Harbor"])
        at = [i for i, e in enumerate(rep.files) if e["path"] < "lib/x.c"]
        return R.describe(rep, R._line(rep, rep.ours, "folder", "lib", at))[1]
    me = [entry(f"lib/{n}.c", "Moon Harbor", licence=own) for n in "abc"]
    both = [entry(f"lib/{n}.c", "Moon Harbor", "Bo Chen", licence=own) for n in "de"]
    assert said(*me)[-1] == "They name you, and no other copyright holder."
    assert said(*both)[-2:-1] == [f"They name you too. {changed}"] or said(*both)[-1] == f"They name you too. {changed}"
    assert [x for x in said(*me, *both) if " you" in x] == [
        "3 of them name you, and no other copyright holder.", f"2 of them name you too. {changed}"]
    assert [x for x in said(me[0], *both) if " you" in x] == [
        "One of them names you, and no other copyright holder.", f"2 of them name you too. {changed}"]
    assert said(me[0])[-1] == "It names you, and no other copyright holder."
    assert said(both[0])[-2 if "says" in said(both[0])[-1] else -1].startswith("It names you too. It is yours if ")
    # an author beside the owner is told of too
    assert said(entry("lib/a.c", "Moon Harbor", author=["Moon Harbor", "Ann Bolt"], licence=own))[-2:] == [
        "It names you, and no other copyright holder.", "It gives Ann Bolt as its author."]


def test_what_goes_at_the_last_question_is_named_or_said_by_folder():
    """"14 files" were left out for *.png: half of them were his own, in a folder that he did not think of."""
    files = [entry(f"{d}/{i}.png") for d in ("art", "ui/in") for i in range(7)] + [entry("top.png"), entry("a.c")]

    def out(at, called, folders=()):
        rep = R.make(files, [])
        a = R.Answers()
        a.apply(rep)
        return S.take_out(rep, a, at, called, set(folders))
    assert out(range(15), "*.png") == "15 files: 7 in art/, 7 in ui/in/ and 1 in the top folder"
    assert out(range(7), "art", ["art"]) == "7 files, in art/" and out([0], "art/0.png") == "1 file: art/0.png"
    assert out([0, 7, 14], "x") == "3 files: art/0.png, ui/in/0.png and top.png"
    assert out(range(14), "x", ["art"]) == "14 files: 7 in art/ and 7 in ui/in/"
    files = [entry("a.c"), entry("a.c.meta"), entry("b.c")]
    assert out([0], "a.c") == "2 files: a.c and a.c.meta"         # with what a tool made from it
    files = [entry(f"d{i:02}/x.png") for i in range(12)]
    assert out(range(12), "*.png").endswith(", 1 in d07/ and 4 in other folders")


def test_files_that_exclude_leaves_out_are_counted_by_themselves(shell, registry):
    """Of 108 files that he left out with --exclude it said that they are licence texts and well-known parts."""
    path = str(shell["game"])
    out = shell["run"]("report", path)[1]
    assert "read 6 files. 1 more is left out by name, as licence texts and well-known parts are. Nothing was " in out
    out = shell["run"]("report", path, "--exclude", "third_party")[1]
    assert "read 4 files. 1 more is left out by name, as licence texts and well-known parts are. 2 more are left out " \
           "with --exclude. Nothing was sent.\n" in out
    done, out = shell["register"]("--exclude", "third_party", "--exclude", "*.dll", "--dry-run")
    assert "; 3 more are left out with --exclude; content stays on this machine\n" in out and "by name" not in out
    with zipfile.ZipFile(shell["game"] / "a.zip", "w") as z:
        for n in ("in/a.c", "in/b.c", "c.c", "LICENSE"):
            z.writestr(n, code(len(n)))
    out = shell["run"]("report", path, "--exclude", "in")[1]
    assert ". 2 more are left out by name" in out and " 2 more are left out with --exclude." in out
    for n in range(20):   # and where several processes read them
        (shell["game"] / f"{n}.zip").write_bytes((shell["game"] / "a.zip").read_bytes())
    stats = fingerprint(shell["game"], Options(hints=True, exclude=("in",), workers=2))["stats"]
    assert stats["typed"] == 42 and stats["excluded"] == 42 + 21        # and the licence in each


@pytest.mark.parametrize("rules, said", [
    (".*\n", ".*"), ("# all\n*.json\n", "*.json"), ("/.grantstamp-answers.json  \n", "/.grantstamp-answers.json"),
    (".*\n!.grantstamp-answers.json\n", ""), ("!.grantstamp-answers.json\n.*\n", ".*"), (".*/\nbuild\n", ""),
])
def test_an_answers_file_that_git_passes_over_is_told_of(shell, registry, rules, said):
    """With ".*" in .gitignore the file never came to his build server, and nobody had said so."""
    (shell["game"] / ".git").mkdir()   # in a checkout, the file is kept with the source
    (shell["game"] / ".gitignore").write_text(rules)
    done, out = shell["register"](typed=THEIRS)
    note = "note: git passes over that file, since .gitignore has "
    assert done == 0 and out.count(note) == bool(said)
    if said:
        assert f'{note}"{said}". To keep it with the source, add a line there: !.grantstamp-answers.json\n' in out
        assert note in shell["run"]("report", str(shell["game"]), "--settle", typed=["n"])[1]
        # one that somebody added by hand stays with the source
        (shell["game"] / ".git" / "index").write_bytes(b"DIRC\0\0\0\2.grantstamp-answers.json\0")
        assert note not in shell["register"]("--version", "2")[1]


def test_earlier_stamps_with_what_goes_at_the_last_question_are_named_before_signing(shell, registry):
    """He took out a file that his last release claims, and only the release after this one told him of that."""
    assert shell["register"](typed=THEIRS)[0] == 0
    first = shell["last"][-1]
    done, out = shell["register"]("--version", "2", typed=["src/util.py"], last="")
    told = "\nEarlier stamps of yours claim files that you now say are not yours."
    assert done == "nothing was registered" and stamps(registry) == 1
    assert out.count(told) == 1 and f"\n  Moonrise ({first})  1 file: src/util.py\n" in out
    assert out.index("Left out as not yours: 1 file: src/util.py.") < out.index(told)
    # where nothing earlier claims it, nothing is said
    (shell["game"] / "src" / "new.py").write_bytes(code(50))
    done, out = shell["register"]("--version", "2", typed=["src/new.py"])
    assert done == 0 and out.count(told) == 1 and out.index(told) < out.index("Left out as not yours")


def test_a_report_that_is_settled_and_confirmed_has_told_of_new_files(shell, registry):
    path = str(shell["game"])
    assert shell["register"](typed=THEIRS)[0] == 0
    (shell["game"] / "third_party" / "glue.c").write_bytes(code(95))
    told = "1 file that you were not asked about, as what you said was not yours covers it: third_party/glue.c"
    for typed, again in ((["n"], True), (["y"], False)):
        done, out = shell["run"]("report", path, "--settle", typed=typed)
        assert done == 0 and told in out, out
        assert (told in shell["run"]("report", path, "--settle", typed=["n"])[1]) is again
        assert ("not_told" in json.loads(shell["answers"].read_text())) is again


def test_a_file_too_small_to_be_asked_about_goes_with_its_folder(tmp_path):
    """It was registered at the first release and gone at the next, as the answer about its folder covers it."""
    small = [entry("vendor/a/x.h", size=60, licence={"of": "vendor/a", "names": [], "in": "LICENSE"}),
             entry("vendor/y.h", size=60)]
    files = [*small, entry("vendor/c.c"), *(entry(f"src/{n}.c") for n in "abcdefgh"), entry("src/z.h", size=60)]
    rep = R.make(files)
    assert lines(rep) == [("folder", "vendor", ["vendor/a/x.h", "vendor/y.h", "vendor/c.c"], None)]
    first, _ = release(files, tmp_path, {"vendor": NOT_MINE})
    again, _ = release(files, tmp_path)
    assert claimed(first) == claimed(again) == [e["path"] for e in files if e["path"].startswith("src/")]
    assert not again.follow and not first.follow
    # but not with one file there that is asked about by itself, since its answer is about that file
    alone = R.make([small[0], *files[2:]])
    assert lines(alone) == [("folder", "vendor", ["vendor/c.c"], None)] and not alone.lines[0].wide
    # by themselves they are no question, as next to no check finds one
    assert not R.make([*small, *files[3:]]).lines


def test_what_an_exclude_left_out_is_asked_about_with_its_small_files(tmp_path):
    files = [entry("lib/a.c"), entry("lib/b.h", size=60), entry("own.c"), entry("own.h", size=60)]
    for _ in range(2):   # asked, not answered, and asked again
        a = R.Answers.load(tmp_path / "answers.json")
        a.excluded = ["/lib"]
        rep = R.make(files)
        rep.was_out = {0: "/lib", 1: "/lib"}
        a.apply(rep)
        assert lines(rep) == [("excluded", "/lib", ["lib/a.c", "lib/b.h"], None)]
        a.keep(rep)
        a.save()
    # small files alone are no question here either
    rep = R.make(files)
    rep.was_out = {1: "/lib"}
    R.Answers().apply(rep)
    assert not rep.lines


def test_small_files_go_along_only_where_most_is_left_out(tmp_path):
    files = [entry("vendor/a.c", "Ann Bolt"), entry("vendor/b.c", "Bo Chen"), entry("vendor/c.c", "Cy Diaz")]
    own = [entry(f"src/{n}.c") for n in "abcdefgh"]
    small = [entry("vendor/x.h", size=60), entry("vendor/y.h", size=60)]
    for n, theirs, left in ((2, ["vendor/a.c"], ["vendor/b.c", "vendor/x.h", "vendor/y.h"]),
                            (3, ["vendor/a.c", "vendor/c.c"], ["vendor/b.c"])):
        path = tmp_path / f"{n}"
        path.mkdir()
        a = R.Answers(path=path / "answers.json")
        rep = R.make([*files[:n], *own])
        rep.lines = R.split(rep, rep.lines[0])   # each file by itself
        for x in rep.lines:
            x.answer = NOT_MINE if rep.files[x.at[0]]["path"] in theirs else MINE
        a.keep(rep)
        a.save()
        rep, _ = release([*files[:n], *own, *small], path)
        assert not rep.open and [p for p in claimed(rep) if p[0] == "v"] == left
        assert paths(rep, rep.follow) == ([] if len(left) > 1 else ["vendor/x.h", "vendor/y.h"])
    # what waits with files that the owner is not sure about is not told of as somebody else's
    path = tmp_path / "unsure"
    path.mkdir()
    release([*files, *own], path, {"vendor": NOT_SURE})
    rep, _ = release([*files, *own, *small], path, unsure=True)
    assert not rep.follow and claimed(rep) == [e["path"] for e in own]


def test_an_answer_written_beside_files_that_waited_with_others_holds(tmp_path):
    """What lies beside others' files waits with the question about those, in an entry of its own. A "not mine" that
    was written there was dropped, and the files were claimed."""
    files = [*(entry(f"kit/{n}.c", "Bo Chen") for n in "abc"), entry("kit/own.c"), entry("me.c")]
    files += [entry("vendor/x.c"), {**entry("vendor/x.c"), "path": "src/x.c"}]
    for kind, path in (("beside", "kit/own.c"), ("copy", "src/x.c")):
        for answer in (NOT_MINE, NOT_SURE, MINE, ""):
            at = tmp_path / kind / (answer or "none")
            at.mkdir(parents=True)
            release(files, at)
            doc = json.loads((at / "answers.json").read_text())
            one = next(x for x in doc["questions"] if x["kind"] == kind)
            assert one["waits_with_others"] is True and one["answer"] == "" and "wait" in one["about"]
            one["answer"] = answer
            (at / "answers.json").write_text(json.dumps(doc))
            rep, _ = release(files, at, {"Bo Chen": MINE, "vendor": MINE})   # so that nothing else keeps it out
            assert (path in claimed(rep)) == (answer in (MINE, "")), (kind, answer)
            assert not any(x.unasked and path in x.files for x in R.Answers.load(at / "answers.json").kept)


def test_what_has_the_bytes_of_a_copy_that_stays_out_goes_with_it(tmp_path):
    """A copy stays out as long as the file does that it was a copy of, also when that changes. A new file with the
    bytes of the copy was claimed beside it, and left out at the next release."""
    files = [entry("vendor/x.c"), {**entry("vendor/x.c"), "path": "src/x.c"}, entry("me.c")]
    rep, _ = release(files, tmp_path, {"vendor": NOT_MINE, "vendor/x.c": NOT_MINE})
    assert claimed(rep) == ["me.c"]
    changed = [{**files[0], "sha256": entry("other")["sha256"]}, files[1], {**files[1], "path": "gui/x.c"}, files[2]]
    for _ in range(2):
        rep, _ = release(changed, tmp_path)
        assert claimed(rep) == ["me.c"] and rep.open == []


def test_what_is_left_out_unasked_is_told_of_also_when_it_was_away_or_once_the_owners(tmp_path):
    gui = [entry(f"gui/{n}.c", "Bo Chen") for n in "abcd"]
    own = [entry(f"src/{n}.c") for n in "abcdef"]
    release([*gui, *own], tmp_path, {"gui": NOT_MINE})
    new = entry("gui/new.c")
    rep, _ = release([*gui, *own, new], tmp_path)
    assert paths(rep, rep.follow) == ["gui/new.c"]
    # no release was signed. The file is away at the next run, and then it is back
    rep, _ = release([*gui, *own], tmp_path)
    assert not rep.follow
    R.Answers.load(tmp_path / "answers.json").told(rep)   # which tells of nothing that is not there
    rep, _ = release([*gui, *own, new], tmp_path)
    assert paths(rep, rep.follow) == ["gui/new.c"]
    a = R.Answers.load(tmp_path / "answers.json")
    a.untold.add("no/answer.c")   # the oldest answers about files that are gone end, and then this does too
    a.keep(rep)
    assert a.untold == {"gui/new.c"}
    a.told(rep)
    assert not release([*gui, *own, new], tmp_path)[0].follow
    # a small one that goes along too
    small = entry("gui/x.h", size=60)
    rep, _ = release([*gui, *own, new, small], tmp_path)
    assert paths(rep, rep.follow) == ["gui/x.h"]
    # and what a tool made from a file is told of with it, as an archive is with its files
    made = [entry("gui/y.c"), entry("gui/y.c.meta"), entry("gui/z.zip", kind="zip"), entry("gui/z.zip!/in.c")]
    rep, _ = release([*gui, *own, new, small, *made], tmp_path)
    assert paths(rep, rep.follow) == ["gui/x.h", "gui/y.c", "gui/z.zip!/in.c"]


def test_what_the_owner_took_back_is_not_told_of_later(tmp_path):
    lib = [entry("vendor/a.py", "Bo Chen"), entry("own.py")]
    a = R.Answers(path=tmp_path / "answers.json")
    rep = R.make([*lib, entry("a2.py", sha=lib[0]["sha256"])])
    a.apply(rep)
    rep.lines[0].answer = NOT_MINE
    rep.lines += a.more(rep)
    a.keep(rep)
    assert paths(rep, rep.follow) == ["a2.py"] and a.untold == {"a2.py"}
    rep.lines[1].answer = MINE
    a.keep(rep)
    assert not a.untold


def test_a_file_that_was_the_owners_and_would_go_with_a_folder_now_is_asked_about(tmp_path):
    """A "mine" moved with a file into a folder that is not the owner's. When the file changed, it was left out as the
    folder is. That went unsaid once, and was only told of until 0.7.10."""
    gui = [entry(f"gui/{n}.c", "Bo Chen") for n in "abcd"]
    own = [entry(f"src/{n}.c") for n in "abcdef"]
    was = entry("src/x.c", "Cy Diaz")
    release([*gui, was, *own], tmp_path, {"gui": NOT_MINE, "Cy Diaz": MINE})
    moved = {**was, "path": "gui/x.c"}
    assert "gui/x.c" in claimed(release([*gui, moved, *own], tmp_path)[0])
    rep, _ = release([*gui, entry("gui/x.c", "Di Evans"), *own], tmp_path)
    assert "gui/x.c" not in claimed(rep) and [paths(rep, x.at) for x in rep.open] == [["gui/x.c"]] and not rep.follow
    assert R.describe(rep, rep.open[0]) == ("gui/x.c", [
        "It names Di Evans.", "It is what you said is yours, and other answers of yours would leave it out now."])
    rep, _ = release([*gui, entry("gui/x.c", "Di Evans"), *own], tmp_path, {"Di Evans": MINE})
    assert "gui/x.c" in claimed(rep) and not rep.open
    # a new file there goes with the folder as before, and is told of
    rep, _ = release([*gui, entry("gui/x.c", "Di Evans"), entry("gui/new.c"), *own], tmp_path)
    assert "gui/new.c" not in claimed(rep) and paths(rep, rep.follow) == ["gui/new.c"] and not rep.open


def test_where_nobody_is_there_the_files_from_elsewhere_are_shown_too(shell, registry):
    (shell["game"] / "src" / "util.py").write_bytes(code(2, "# Copied from https://x.example/util.py\n"))
    shell["register"]()
    answer(shell, folder="not mine", names="not mine")
    (shell["game"] / "third_party" / "glue.c").write_bytes(code(95))
    done, out = shell["register"]()
    assert done == 3 and "2 files in which no copyright holder was found\n    src/c.py\n    src/util.py\n\n" \
                         "1 file says that something in it comes from elsewhere:\n" \
                         "  src/util.py: Copied from https://x.example/util.py\n" in out, out
    assert "\nleft out without asking: 1 file that you were not asked about, as what you said was not yours covers " \
           "it: third_party/glue.c.\n" in out
    answer(shell, rest="mine")
    done, out = shell["register"]()
    assert done == 0 and "third_party/glue.c" in out and "src/util.py: Copied from https://x.example/util.py" in out
    out = shell["register"]("--version", "2")[1]
    assert "that you were not asked about" not in out and "that you were never asked about, as it came later" in out


# ---------------------------------------------------------------- after the review of what that tester led to
def test_a_question_shows_that_something_in_a_file_comes_from_elsewhere(shell, registry):
    """Kept with "mine", a copied file was signed for. The question showed its first line, and the list left it out."""
    came = "# Copied from https://x.example/lru\n"
    (shell["game"] / "third_party" / "lru.py").write_bytes(b"import os\n\n" + code(40, came))
    done, out = shell["register"](typed=["", "", "m", "n", "n"])
    assert "third_party/ (3 files)\n" in out
    assert "    One of them says that something in it comes from elsewhere. " \
           "lru.py says: \"Copied from https://x.example/lru\"\n" in out
    assert done == 0 and "1 file says that something in it comes from elsewhere:\n" \
                         "  third_party/lru.py: Copied from https://x.example/lru\n" in out
    doc = json.loads(shell["run"]("report", str(shell["game"]), "--json")[1])
    assert doc["elsewhere"] == [["third_party/lru.py", "Copied from https://x.example/lru"]]
    # a file by itself shows that line, beside the one that names somebody else
    lib = {"from": "Copied from Flutter", "line": "import os"}
    rep = R.make([entry("vendor/a.py", **lib), entry("own.py")])
    assert R.describe(rep, rep.lines[0])[1] == [
        "It lies in vendor, as other people's code often does.", 'It says: "Copied from Flutter"']
    rep = R.make([entry("a.py", "Bo Chen", **{**lib, "line": "By Bo Chen"}), entry("own.py")])
    assert R.describe(rep, rep.lines[0])[1] == [
        "It names Bo Chen.", 'It says: "By Bo Chen"', 'It says: "Copied from Flutter"']
    many = [entry(f"vendor/{n}.py", **lib) for n in "ab"] + [entry("vendor/c.py")]
    rep = R.make([*many, *(entry(f"src/{i}.py") for i in range(9))])
    assert R.describe(rep, rep.lines[0])[1][-1] == (
        '2 of them say that something in them comes from elsewhere. a.py says: "Copied from Flutter"')


def test_a_question_that_comes_back_says_why(tmp_path):
    """It said "It is the same, byte for byte, as vendor/a.py" once, and at the next release that it found nothing."""
    lib = [entry("vendor/a.py"), entry("vendor/b.py")]
    copy = entry("src/a2.py", sha=lib[0]["sha256"])
    own = [entry(f"src/{n}.py") for n in "defghi"]
    files = [*lib, copy, *own]
    same = ["It is the same, byte for byte, as vendor/a.py, which is not yours."]
    a = R.Answers(path=tmp_path / "answers.json")
    rep = R.make(files)
    a.apply(rep)
    rep.lines[0].answer = NOT_MINE
    rep.lines = [*(more := a.more(rep)), *rep.lines]
    assert [R.describe(rep, x) for x in more] == [("src/a2.py", same)]
    more[0].answer = NOT_SURE
    a.keep(rep)
    a.save()
    for _ in range(2):
        rep, before = release(files, tmp_path)
        assert [R.describe(rep, x) for x in rep.open] == [("src/a2.py", same)]
    # the other one turns out to be the owner's, so that is no reason any more
    a = R.Answers.load(tmp_path / "answers.json")
    next(x for x in a.kept if x.answer == NOT_MINE).answer = MINE
    a.save()
    rep, before = release(files, tmp_path)
    assert [R.describe(rep, x) for x in rep.open] == [("src/a2.py", [
        "It was asked about before, and you were not sure.", "No copyright holder was found in it."])]
    # what lay beside a library's files, and what --exclude left out
    lib = [entry(f"lib/pngx/{n}.c", "Cy Diaz") for n in "abc"] + [entry(f"lib/pngx/{n}.c") for n in "xy"]
    many = [*lib, *(entry(f"src/{i}.c") for i in range(20))]
    other = tmp_path / "other"
    other.mkdir()
    a = R.Answers(path=other / "answers.json")
    rep = R.make(many)
    a.apply(rep)
    first = R.split(rep, rep.lines[0]) if len(rep.lines) == 1 and rep.lines[0].kind == "folder" else rep.lines
    rep.lines = [x for x in first if any(rep.files[i]["path"][-3] in "abc" for i in x.at)]
    for x in rep.lines:
        x.answer = NOT_MINE
    more = a.more(rep)
    beside = ["They lie in lib/pngx with files that you said are not yours.",
              "No copyright holder was found in them."]
    assert [R.describe(rep, x)[1] for x in more] == [beside]
    more[0].answer = NOT_SURE
    rep.lines += more
    a.keep(rep)
    a.save()
    rep, _ = release(many, other)
    assert [R.describe(rep, x)[1] for x in rep.open] == [beside]
    # and files that no longer say what they were asked about for
    third = tmp_path / "third"
    third.mkdir()
    release([*(entry(f"src/{n}.c", "Bo Chen") for n in "ab"), *own], third, {"Bo Chen": NOT_SURE})
    rep, _ = release([*(entry(f"src/{n}.c") for n in "ab"), *own], third)
    assert [R.describe(rep, x)[1] for x in rep.open] == [[
        "They were asked about before, and you were not sure.", "No copyright holder was found in them."]]


@pytest.mark.parametrize("kind", ["copy", "beside", "excluded", "typed"])
def test_every_question_can_be_opened_in_the_file(tmp_path, kind):
    """"open" gave the rest of a library, copies, what --exclude left out and what was typed out back as they were."""
    own = [entry(f"src/{n}.c") for n in "defghij"]
    two = [entry("x/a.c"), entry("x/b.c")]
    a = R.Answers(path=tmp_path / "answers.json")
    if kind == "copy":
        lib = [entry("vendor/p.c", sha=two[0]["sha256"]), entry("vendor/q.c", sha=two[1]["sha256"])]
        files = [*lib, *two, *own]
    elif kind == "beside":
        lib = [entry(f"x/{n}.c", "Cy Diaz") for n in "pq"]
        files = [*lib, *two, *own]
    else:
        lib, files = [], [*two, *own]
    if kind == "excluded":
        a.excluded = ["/x"]
    rep = R.make(files)
    rep.was_out = dict.fromkeys(range(2), "/x") if kind == "excluded" else {}
    a.apply(rep)
    if kind == "typed":
        S.take_out(rep, a, [0, 1], "?.c", set())
    else:
        for x in rep.lines:
            x.answer = NOT_MINE if lib else None
        rep.lines = [*(a.more(rep) if lib else []), *rep.lines]
    a.keep(rep)
    a.save()
    a = R.Answers.load(tmp_path / "answers.json")
    asked = [x for x in a.kept if "x/a.c" in x.files]
    assert len(asked) == 1
    asked[0].answer = R.OPEN_IT
    a.save()
    for _ in range(3):   # and the pieces stay apart until they are answered
        a = R.Answers.load(tmp_path / "answers.json")
        rep = R.make(files)
        a.apply(rep)
        while more := a.more(rep):
            rep.lines = [*more, *rep.lines]
        assert {"x/a.c", "x/b.c"} <= {p for x in rep.open if len(x.at) == 1 for p in paths(rep, x.at)}, kind
        why = R.describe(rep, next(x for x in rep.open if paths(rep, x.at) == ["x/a.c"]))[1]
        assert why[0].startswith({"copy": "It is the same, byte for byte, as vendor/p.c",
                                  "beside": "It lies in x with ",
                                  "excluded": "It fits --exclude x, which left files out before",
                                  "typed": "It was asked about before, and has no answer yet."}[kind]), why
        a.keep(rep)
        a.save()


def test_copies_can_be_opened_at_the_terminal(shell, registry):
    """Of two copies of others' files one was his own, and there was nothing smaller to answer about."""
    for n in "ab":
        (shell["game"] / "third_party" / f"{n}.c").write_bytes(code(ord(n)))
        (shell["game"] / "src" / f"{n}2.c").write_bytes(code(ord(n)))
    done, out = shell["register"](typed=["", "", "n", "n", "o", "m", "n"])
    assert done == 0 and "2 files, such as src/a2.c\n    They are copies of files that are not yours" in out, out
    assert "src/a2.c\n    It is the same, byte for byte, as third_party/a.c, which is not yours." in out
    listing = json.loads((shell["home"] / "reports" / f"{shell['last'][-1]}.files.json").read_text())["files"]
    assert {p for p, _ in listing.values()} == {"src/main.py", "src/util.py", "src/c.py", "src/a2.c"}
    assert "not asked about" not in out       # the other one he was asked about
    done, out = shell["register"]("--version", "2")
    assert done == 0 and "not asked about" not in out and last_stamp(shell, registry)["files"] == 4


def test_a_piece_of_a_question_about_copies_covers_the_copies_alone(tmp_path):
    """"Not mine" for the copies in a folder is no answer about what comes there later."""
    lib = [entry(f"vendor/{n}.c") for n in "abcd"]
    copies = [entry(f"{d}/{n}.c", sha=e["sha256"]) for d, n, e in zip(("one", "one", "two", "two"), "pqrs", lib)]
    own = [entry(f"src/{n}.c", "Jane Doe") for n in "efgh"]
    files = [*lib, *copies, *own]
    a = R.Answers(path=tmp_path / "answers.json", known=["Jane Doe"])
    rep = R.make(files, a.ours)
    a.apply(rep)
    rep.lines[0].answer = NOT_MINE
    whole, = a.more(rep)
    pieces = R.split(rep, whole)
    assert [(x.kind, x.what, x.wide, len(x.at)) for x in pieces] == [
        ("copy", "one", False, 2), ("copy", "two", False, 2)]
    assert R.describe(rep, pieces[0])[1] == ["They are copies of files that are not yours, such as vendor/a.c."]
    pieces[0].answer, pieces[1].answer = NOT_MINE, MINE
    rep.lines += pieces
    assert not a.more(rep)
    a.keep(rep)
    a.save()
    a = R.Answers.load(tmp_path / "answers.json")
    a.known = ["Jane Doe"]
    rep = R.make([*files, entry("one/new.c")], a.ours)
    a.apply(rep)
    assert not a.more(rep) and not rep.open
    assert set(claimed(rep)) == {"one/new.c", "two/r.c", "two/s.c", *(f"src/{n}.c" for n in "efgh")}


def test_not_sure_holds_for_a_file_that_is_too_small_to_be_asked_about(tmp_path):
    """Of three files answered one by one, the small one was left out once and signed for at the next release."""
    small = entry("vendor/compat.py", size=20)
    own = [entry(f"src/{i}.py") for i in "abcd"]
    files = [small, entry("vendor/glue.py"), entry("vendor/tween.py", "Cy Diaz"), *own]
    a = R.Answers(path=tmp_path / "answers.json")
    rep = R.make(files)
    pieces = R.split(rep, rep.lines[0])
    rep.lines = [y for x in pieces for y in (R.split(rep, x) if len(x.at) > 1 else [x])]
    said = {"vendor/compat.py": NOT_SURE, "vendor/glue.py": NOT_MINE, "vendor/tween.py": MINE}
    for x in rep.lines:
        x.answer = said[rep.files[x.at[0]]["path"]]
    a.keep(rep)
    a.save()
    for _ in range(2):
        rep, _ = release(files, tmp_path)
        assert paths(rep, [i for x in rep.open for i in x.at]) == ["vendor/compat.py"]
        assert "vendor/compat.py" not in claimed(rep) and "vendor/tween.py" in claimed(rep) and not rep.follow
    # and so where it lies beside others' files, and where nobody answered at all
    for n, answer in enumerate((NOT_SURE, None)):
        lib = [*(entry(f"lib/pngx/{k}.c", "Cy Diaz") for k in "abc"), entry("lib/pngx/x.c"),
               entry("lib/pngx/x.h", size=30), *(entry(f"src/{i}.c") for i in range(20))]
        path = tmp_path / f"{n}"
        path.mkdir()
        a = R.Answers(path=path / "answers.json")
        rep = R.make(lib)
        a.apply(rep)
        rep.lines[0].answer = NOT_MINE
        for x in rep.lines[1:]:
            x.answer = answer
        rep.lines += (more := a.more(rep))
        for x in more:
            x.answer = answer
        a.keep(rep)
        a.save()
        rep, _ = release(lib, path)
        assert not {"lib/pngx/x.c", "lib/pngx/x.h"} & set(claimed(rep))
    # one that nobody said anything about is no question by itself once the others are gone. It goes with the library
    rep, _ = release([e for e in lib if e["path"] != "lib/pngx/x.c"], path)
    assert not rep.open and "lib/pngx/x.h" not in claimed(rep) and paths(rep, rep.follow) == ["lib/pngx/x.h"]


def test_what_a_tool_made_is_said_to_stay_with_its_file(shell, registry):
    """"*.map" gave "Left out as not yours: 0 files: .", and the maps were signed for."""
    (shell["game"] / "dist").mkdir()
    (shell["game"] / "dist" / "app.js").write_bytes(code(70))
    (shell["game"] / "dist" / "app.js.map").write_bytes(code(71))
    done, out = shell["register"](typed=[*THEIRS, "*.map", "b", "dist/app.js.map, src/util.py", "dist"])
    told = "    dist/app.js.map stays, as a tool made it from dist/app.js and it goes with that. --exclude leaves " \
           "it out by itself.\n"
    assert done == 0 and out.count(told) == 2 and "0 files" not in out, out
    assert "Nothing here is called that." in out                         # there is nothing to take back yet
    assert "    Left out as not yours: 1 file: src/util.py.\n" in out
    assert "    Left out as not yours: 2 files, in dist/.\n" in out       # with the file that it was made from
    assert last_stamp(shell, registry)["files"] == 2


def test_new_copies_of_what_is_not_the_owners_are_told_of_until_a_release(shell, registry):
    (shell["game"] / "art").mkdir()
    (shell["game"] / "art" / "icon.py").write_bytes(code(75))
    assert shell["register"](typed=[*THEIRS, "art/icon.py"])[0] == 0
    (shell["game"] / "src" / "icon2.py").write_bytes(code(75))
    told = "1 file that you were not asked about, as what you said was not yours covers it: src/icon2.py"
    done, out = shell["register"]("--version", "2", typed=[], last="")
    assert done == "nothing was registered" and out.count("src/icon2.py") == 1
    assert "Left out too, as it holds the same bytes as what is not yours: src/icon2.py" in out
    done, out = shell["register"]("--version", "2")   # a job, with nobody there
    assert done == 0 and told in out
    assert "icon2" not in shell["register"]("--version", "3")[1]


def test_an_answers_file_inside_the_project_is_not_counted_as_excluded(shell, registry):
    path = shell["game"] / "kept.json"
    for typed in ([*THEIRS, "y"], ["y"]):
        done, out = shell["run"]("report", str(shell["game"]), "--settle", "--answers", str(path), typed=typed)
        assert done == 0 and "read 6 files. 1 more is left out by name" in out
        assert "--exclude" not in out.split("read 6 files")[1]
    out = shell["run"]("report", str(shell["game"]), "--answers", str(path), "--exclude", "kept.json")[1]
    assert 'note: --exclude "kept.json" leaves out nothing' in out
