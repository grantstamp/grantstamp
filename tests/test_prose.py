"""Plain text and winnow (0.7.4).

Winnow suits code: it turns every identifier into one token, so code survives renaming. In plain text most words
are identifiers. On a file the client calls plain text, winnow alone grades a pair low at most, unless strings or
chunks agree on the same pair. Code is matched as before.
"""

import random

from conftest import make_client
from grantstamp.fingerprint import REF_CAP, Options, entry_from_bytes

RANK = {"none": 0, "low": 1, "medium": 2, "high": 3, "exact": 4}
# English words that are also keywords to the code tokenizer, at roughly their share of running text
GLUE = ["in", "for", "if", "and", "or", "not", "as", "with", "is", "from"]


def _word(rng: random.Random) -> str:
    return "".join(rng.choice(["ba", "do", "ke", "li", "mo", "nu", "ra", "si", "te", "vo", "wy", "zan"])
                   for _ in range(rng.randint(1, 3)))


def _prose(seed: int, sentences: int, width: int = 70) -> str:
    """Made-up English-shaped text: sentences of made-up words with commas, wrapped like a printed book."""
    rng = random.Random(seed)
    paras, para = [], []
    for _ in range(sentences):
        words = [rng.choice(GLUE) if rng.random() < 0.15 else _word(rng) for _ in range(rng.randint(5, 18))]
        for i in range(2, len(words) - 2):
            if rng.random() < 0.08:
                words[i] += ","
        para.append(" ".join(words).capitalize() + ".")
        if rng.random() < 0.2:
            paras.append(" ".join(para))
            para = []
    paras.append(" ".join(para))
    lines = []
    for p in paras:
        line = ""
        for w in p.split():
            if line and len(line) + 1 + len(w) > width:
                lines.append(line)
                line = w
            else:
                line = f"{line} {w}" if line else w
        lines += [line, ""]
    return "\n".join(lines)


CODE = "\n".join(
    f"static int step_{i}(int total, const int *prices, int qty) {{\n"
    f"    for (int k = 0; k < qty; k++) {{ total += prices[k] * {i + 3}; if (total > {1000 + i}) break; }}\n"
    f"    return total - qty * {i % 7};\n}}\n" for i in range(40))


def _register(owner, name: str, data: bytes) -> str:
    bundle = {"kind": "file", "files": [entry_from_bytes(data, name, Options(cap=REF_CAP))]}
    return owner["client"].register(bundle, title=name, version="1",
                                    policy={"preset": "standard", "contact": "legal@starfall.example"})["stamp"]["id"]


def _best(client, name: str, data: bytes, sid: str) -> str:
    bundle = {"kind": "file", "files": [entry_from_bytes(data, name)]}
    bands = [m["band"] for m in client.check(bundle)["matches"] if m["stamp"]["id"] == sid]
    return max(bands, key=RANK.get, default="none")


def test_plain_text_needs_more_than_winnow(registry, owner):
    text = _prose(1, 4000)
    sid = _register(owner, "reference.txt", text.encode())
    other = "# Tidepool\n\n" + _prose(2, 14) + "\n## Usage\n\n" + _prose(3, 10)
    for name in ("README.md", "notes.txt"):
        # the owner sees every band, an agent only what counts
        assert RANK[_best(owner["client"], name, other.encode(), sid)] <= RANK["low"]
        assert _best(make_client(registry), name, other.encode(), sid) == "none" \
            or RANK[_best(make_client(registry), name, other.encode(), sid)] <= RANK["low"]


def test_an_excerpt_of_a_registered_text_still_matches(registry, owner):
    text = _prose(1, 4000)
    sid = _register(owner, "reference.txt", text.encode())
    lines = text.splitlines()
    excerpt = "\n".join(lines[2000:2080])
    assert RANK[_best(make_client(registry), "chapter.txt", excerpt.encode(), sid)] >= RANK["medium"]


def test_code_with_renamed_identifiers_still_matches_through_winnow(registry, owner):
    sid = _register(owner, "pricing.c", CODE.encode())
    renamed = CODE.replace("total", "acc").replace("prices", "p").replace("qty", "n").replace("step_", "f")
    assert RANK[_best(make_client(registry), "pricing.c", renamed.encode(), sid)] >= RANK["medium"]
