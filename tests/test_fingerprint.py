import os
import random

from grantstamp.fingerprint import Options, entry_from_bytes, fingerprint
from grantstamp.fingerprint import background, cdc, strings, winnow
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
