import os
import random
import zipfile

from grantstamp.fingerprint import Options, entry_from_bytes, fingerprint
from grantstamp.fingerprint import background, cdc, strings, winnow
from grantstamp.fingerprint.bundle import DEFAULT_EXCLUDES, _excluded
from grantstamp.fingerprint.sampling import DOMAIN_STRING, h64, keep, subsample
from grantstamp.markers import find_markers, marker


def test_cdc_survives_insertion():
    rnd = random.Random(7)
    data = bytes(rnd.getrandbits(8) for _ in range(400_000))
    a = set(cdc.chunk_hashes(data, len(data)))
    edited = data[:1000] + b"INSERTED BYTES HERE" + data[1000:]
    b = set(cdc.chunk_hashes(edited, len(edited)))
    assert len(a & b) / len(a) > 0.9


def test_cdc_block_boundary_consistency(monkeypatch):
    rnd = random.Random(3)
    data = bytes(rnd.getrandbits(8) for _ in range(300_000))
    whole = cdc.boundaries(data, len(data))
    monkeypatch.setattr(cdc, "BLOCK", 65_536)  # force many blocks
    assert cdc.boundaries(data, len(data)) == whole


def test_strings_cross_modal_binary_and_source():
    src = b'printf("Docking clearance granted. Welcome to Halcyon Relay, courier.\\n");\nint x = 1;'
    binary = b"\x00\x01Docking clearance granted. Welcome to Halcyon Relay, courier.\x0a\x00\xff"
    code = strings.extract(src, is_code=True, is_text=True)
    binf = strings.extract(binary, is_code=False, is_text=False)
    assert "Docking clearance granted. Welcome to Halcyon Relay, courier." in code
    assert code & binf
    assert not any("printf" in s for s in code)  # code files contribute literals only


def test_strings_utf16_and_normalize():
    data = "Press any key to continue".encode("utf-16-le")
    assert "Press any key to continue" in strings.extract(data, is_code=False, is_text=False)
    assert strings.normalize("   a b ") is None
    assert strings.normalize("%s%s%s%s") is None
    assert strings.normalize("Loading level %s") == "Loading level %s"


def test_winnow_survives_renaming():
    a = "int total = 0; for (int i = 0; i < n; i++) { total += prices[i] * qty[i]; } return total;" * 3
    b = a.replace("total", "sum").replace("prices", "p").replace("qty", "q")
    fa, fb = set(winnow.fingerprints(a)), set(winnow.fingerprints(b))
    assert fa and fa == fb


def test_markers_ascii_and_utf16():
    sid = "stamp_0k3x9m2q7v4r8t6w"
    assert find_markers(b"xx" + marker(sid).encode() + b"yy") == [sid]
    assert find_markers(("zz" + marker(sid) + "zz").encode("utf-16-le")) == [sid]
    assert find_markers(b"GRANTSTAMP:1:stamp_ILLEGALCHARSxxxxx") == []


def test_subsample_is_consistent():
    hs = [h64(DOMAIN_STRING, str(i).encode()) for i in range(20_000)]
    s, kept, n = subsample(hs, 4096)
    assert n == 20_000 and len(kept) <= 4096 and s >= 3
    assert all(keep(h, s) for h in kept)
    s2, kept2, _ = subsample(hs[:10_000], 4096)
    common = max(s, s2)
    assert {h for h in kept2 if keep(h, common)} <= {h for h in kept if keep(h, common)} | set(hs[:10_000])


def test_background_removes_dos_stub():
    h = h64(DOMAIN_STRING, b"This program cannot be run in DOS mode.")
    assert background.is_background("strings", h)
    assert background.filter_layer("strings", [h, 123]) == [123]


def test_entry_kinds():
    assert entry_from_bytes(b"MZ" + b"\x00" * 200, "a.exe")["kind"] == "pe"
    assert entry_from_bytes(b"\x7fELF" + b"\x00" * 200, "a")["kind"] == "elf"
    assert entry_from_bytes(b"int main(void) { return 0; }\n", "main.c")["kind"] == "code"
    assert entry_from_bytes(b"hello world, plain text\n", "notes.txt")["kind"] == "text"


def test_directory_bundle_and_excludes(tmp_path):
    (tmp_path / "bin").mkdir()
    (tmp_path / "bin" / "game.bin").write_bytes(os.urandom(50_000))
    (tmp_path / "bin" / "vcruntime140.dll").write_bytes(os.urandom(5_000))
    (tmp_path / "readme.txt").write_text("Starfall Courier readme with plenty of words in it\n")
    b = fingerprint(tmp_path, Options(exclude=("vcruntime*.dll",)))
    paths = [e["path"] for e in b["files"]]
    assert paths == ["bin/game.bin", "readme.txt"] and b["stats"]["excluded"] == 1


def test_what_a_person_types_to_leave_files_out(tmp_path):
    """Up to 0.7.8, a pattern with a capital letter, or a folder's name alone, left out nothing and said nothing."""
    for name in ("Docs/Guide.md", "docs2/a.md", "src/Main.C", "src/lib/x.h", "deep/src/lib/y.h", "a[1].txt", "b.txt"):
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).write_text(name)

    def left(*typed):
        return sorted(e["path"] for e in fingerprint(tmp_path, Options(exclude=typed))["files"])
    everything = left()
    assert len(everything) == 7 and left("", "./", "/", "/lib") == everything
    for typed, gone in (("Docs", ["Docs/Guide.md"]), ("docs/", ["Docs/Guide.md"]), ("./Docs/*", ["Docs/Guide.md"]),
                        ("*.c", ["src/Main.C"]), ("main.C", ["src/Main.C"]),
                        ("lib", ["src/lib/x.h", "deep/src/lib/y.h"]), ("/src/lib", ["src/lib/x.h"]),
                        ("src\\lib", ["src/lib/x.h"]), ("src/lib", ["src/lib/x.h"]), ("a[[]1].txt", ["a[1].txt"]),
                        ("*.md", ["Docs/Guide.md", "docs2/a.md"]), ("nothing", [])):
        assert left(typed) == sorted(set(everything) - set(gone)), typed


def test_what_a_person_types_works_in_an_archive_and_as_the_path_that_a_shell_completes(tmp_path, monkeypatch):
    """Up to 0.7.8, a pattern left out nothing of an archive, and neither did a path from outside the project. Neither
    said so (0.7.9)."""
    project = tmp_path / "p"
    for name in ("bought/a.txt", "src/bought/b.txt", "c.txt"):
        (project / name).parent.mkdir(parents=True, exist_ok=True)
        (project / name).write_text(name)
    with zipfile.ZipFile(project / "app.jar", "w") as z:
        for name in ("org/apache/A.class", "com/foo/B.class"):
            z.writestr(name, name * 100)
        z.writestr(zipfile.ZipInfo("dir\\on\\windows.txt"), "x" * 100)
    monkeypatch.chdir(tmp_path)

    def left(*typed, workers=1):
        opts = Options(exclude=typed, workers=workers)
        b = fingerprint("p", opts)
        return sorted(e["path"] for e in b["files"]), opts.idle, b["stats"]["excluded"]
    every = left()[0]
    assert "app.jar!/dir/on/windows.txt" in every and len(every) == 7
    for workers in (1, 2):
        got, idle, n = left("org/apache", "p/bought", "nothing", workers=workers)
        assert set(every) - set(got) == {"app.jar!/org/apache/A.class", "bought/a.txt"}
        assert idle == ["nothing"] and n == 2
    assert set(every) - set(left("./p/src/bought/")[0]) == {"src/bought/b.txt"}
    assert set(every) - set(left(str(project / "c.txt"))[0]) == {"c.txt"}
    assert left("p", ".", "..")[0] == every                                     # the project itself, and what holds it
    # in the project's own folder, where a path is as short as a pattern. A name by itself means all that is called so
    (project / "engine" / "bought").mkdir(parents=True)
    (project / "engine" / "bought" / "d.txt").write_text("d")
    monkeypatch.chdir(project)
    every = sorted(e["path"] for e in fingerprint(".", Options())["files"])
    for typed, gone in (("bought/", {"bought/a.txt"}), ("src/bought/b.txt", {"src/bought/b.txt"}),
                        ("bought", {"bought/a.txt", "src/bought/b.txt", "engine/bought/d.txt"})):
        opts = Options(exclude=(typed,))
        assert set(every) - {e["path"] for e in fingerprint(".", opts)["files"]} == gone and opts.idle == [], typed


def test_a_registration_passes_over_what_tools_make_and_a_check_does_not(tmp_path):
    for name in ("Assets/a.cs", "ProjectSettings/AudioManager.asset", "Library/x.dll", "Temp/y", "game/.godot/z.ctex",
                 "ue/Game.uproject", "ue/Intermediate/m.h", "ue/Source/Saved/own.h", "src/Library/own.c",
                 ".grantstamp-answers.json"):
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).write_text(name)
    known = Options(hints=True, known=DEFAULT_EXCLUDES)
    own = ["Assets/a.cs", "src/Library/own.c", "ue/Game.uproject", "ue/Source/Saved/own.h"]
    assert [e["path"] for e in fingerprint(tmp_path, known)["files"]] == own
    assert known.made == ["Library", "Temp", "game/.godot", "ue/Intermediate"]
    assert known.known_paths == ["ProjectSettings/AudioManager.asset"]
    stay = fingerprint(tmp_path, Options(hints=True, known=DEFAULT_EXCLUDES, known_stay=True))["files"]
    assert {e["path"]: e.get("local", {}).get("part") for e in stay} == {
        **dict.fromkeys(own), "ProjectSettings/AudioManager.asset": True}
    assert len(fingerprint(tmp_path, Options())["files"]) == 10
    whole = Options(hints=True, boilerplate=False)   # as --no-default-excludes says
    assert len(fingerprint(tmp_path, whole)["files"]) == 9 and whole.made == []     # all but the answers


def test_the_names_of_well_known_parts_match_as_patterns_do():
    import fnmatch

    known = ("SDL2.dll", "x/SDL2main.lib", "a/b/libFLAC-8.dll", "libopus.dll.a", "MonoBleedingEdge/x/y.dll",
             "steam_api64.so", "libvorbisfile.a", "x.zip!/vcruntime140.dll")
    own = ("main.c", "libopus_glue.c", "sdl2.h", "ogg.py", "mysdl2.dll", "src/ogg.library", "monobleedingedge")
    assert all(_excluded(p, DEFAULT_EXCLUDES) for p in known) and not any(_excluded(p, DEFAULT_EXCLUDES) for p in own)
    for p in (*known, *own):   # one pattern of all of them says what each would
        low, name = p.lower(), p.lower().rsplit("/", 1)[-1]
        each = any(fnmatch.fnmatchcase(name, x) or fnmatch.fnmatchcase(low, x) or fnmatch.fnmatchcase(low, "*/" + x)
                   for x in DEFAULT_EXCLUDES)
        assert _excluded(p, DEFAULT_EXCLUDES) == each, p
    assert not _excluded("a.c", ())


def test_marker_snippets_survive_compilation(tmp_path):
    import shutil
    import subprocess

    from grantstamp.fingerprint import fingerprint
    from grantstamp.markers import snippet

    sid = "stamp_0k3x9m2q7v4r8t6w"
    for lang, cc, ext in (("c", "gcc", "c"), ("cpp", "g++", "cpp")):
        if not shutil.which(cc):
            continue
        src = tmp_path / f"m.{ext}"
        src.write_text(snippet(sid, "https://registry.example", lang, "Studio") + "\nint main(void) { return 0; }\n")
        out = tmp_path / f"m_{lang}"
        subprocess.run([cc, "-O2", "-o", str(out), str(src)], check=True)
        subprocess.run(["strip", str(out)], check=False)
        assert fingerprint(out)["files"][0].get("markers") == [sid], lang


def test_quoted_strings_are_found_as_the_expression_finds_them_in_time_in_step_with_the_run():
    """A run of escaped quotes with no closing one took time that grows with the square of its length (third
    review). The loop finds exactly what the regular expression finds."""
    import random
    import time

    from grantstamp.fingerprint import strings

    rng = random.Random(3)
    for _ in range(20000):
        run = "".join(rng.choice('"\\ab cd"\\\\"x') for _ in range(rng.randint(0, 40)))
        assert strings.literals(run) == [m.group(1) for m in strings.LITERAL.finditer(run)], repr(run)
    start = time.monotonic()
    assert strings.literals('"' + '\\"' * 400000) == []
    assert strings.extract(b'x "' + b'\\"' * 400000, is_code=True, is_text=True) == set()
    assert time.monotonic() - start < 5


def test_winnow_reads_comments_and_strings_as_its_expressions_do_in_time_in_step_with_the_text():
    """Openings with no closing, and quotes with no closing on a long line, took time that grows with the square of
    the text in the winnow layer (fourth review). The scans give what the expressions give."""
    import random
    import time

    from grantstamp.fingerprint import winnow

    rng = random.Random(8)
    alphabet = ['"', "'", "\\", "\n", "/", "*", "a", "b", " ", "x1", "#", "\r", "\u00e9"]
    for _ in range(30000):
        text = "".join(rng.choice(alphabet) for _ in range(rng.randint(0, 80)))
        once = winnow.COMMENT_BLOCK.sub(" ", text)
        assert winnow.strip_block_comments(text) == once, repr(text)
        assert winnow.replace_strings(once) == winnow.STRING_LIT.sub(' "S" ', once), repr(text)
    for text in ('x "' + '\\"' * 200000, "/* " * 200000, "'\\'" * 200000):
        start = time.monotonic()
        winnow.tokens(text)
        assert time.monotonic() - start < 5
