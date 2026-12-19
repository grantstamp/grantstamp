"""0.3: fingerprint procedures that owners define and agents run."""
import json

import pytest

from conftest import make_client
from grantstamp import recipes
from grantstamp.client import RegistryError
from grantstamp.crypto import generate_key
from grantstamp.fingerprint import REF_CAP, Options, fingerprint

SCRIPT = "\n".join(
    f"{i}\n00:{i:02d}:01.000 --> 00:{i:02d}:04.000\n<i>{line}</i>\n" for i, line in enumerate([
        "The courier never asks what is in the box.", "She only asks where it must not go, and who must not see it.",
        "Rain makes the neon honest, her mother used to say.", "Nobody in Starfall City delivers after midnight any more.",
        "The lift stopped between floors nineteen and twenty.", "Somebody had paid for the cameras to look away tonight.",
        "A parcel that ticks is rarely a clock, kid.", "He counted the stairs twice and got a different number.",
        "The harbour lights went out one district at a time.", "Tell them the box was already open when I found it.",
        "Every map of this city is a polite lie.", "We do not get paid to wonder, we get paid to arrive.",
        "The sender's name was her own, written in a stranger's hand.", "Three rings, a pause, and then the door unlocks itself.",
        "By morning the whole route would be under water.", "She left the engine running and the receipt unsigned.",
    ], 1))
POLICY = {"preset": "standard", "contact": "legal@example.com"}
OWN = {"format": recipes.FORMAT, "name": "spoken-lines",
       "about": "Each spoken line of the script, without timing, markup, case or punctuation.",
       "applies": {"extensions": [".srt", ".txt", ".md"]},
       "steps": [{"op": "decode"}, {"op": "strip", "what": ["markup"]}, {"op": "lower"}, {"op": "split", "by": "lines"},
                 {"op": "strip", "what": ["punctuation", "digits"]}, {"op": "collapse"}, {"op": "drop", "shorter_than": 20}]}


def test_recipes_are_declarative_bounded_and_reproducible():
    doc = recipes.validate(OWN)
    got = recipes.items(doc, SCRIPT.encode())
    assert len(got) == 16 and got[0] == b"the courier never asks what is in the box"
    # reformatted: retimed, upper-cased, markup dropped, lines shuffled. The same items come out.
    lines = [x for x in SCRIPT.split("\n") if x.startswith("<i>")]
    other = "\n".join(f"[{i * 7}] {x[3:-4].upper()}!!" for i, x in enumerate(reversed(lines)))
    assert set(recipes.items(doc, other.encode())) == set(got)
    assert recipes.hashes(doc, SCRIPT.encode()) != recipes.hashes(recipes.STANDARD["lines"], SCRIPT.encode())  # salted
    assert recipes.digest(doc) == recipes.digest(json.loads(json.dumps(OWN)))
    assert recipes.items(recipes.STANDARD["json-pairs"], b'{"a":{"title":"Starfall Courier"},"n":1}') == [b"a.title=Starfall Courier"]

    def bad(**change):
        with pytest.raises(recipes.RecipeError):
            recipes.validate({**OWN, **change})

    bad(steps=[{"op": "exec", "code": "import os"}])                              # no code
    bad(steps=[{"op": "decode"}, {"op": "regex", "pattern": "(a+)+$"}])           # no regular expressions
    bad(steps=[{"op": "decode"}, {"op": "lower"}])                                # must end with items
    bad(steps=[{"op": "lower"}, {"op": "split", "by": "lines"}])                  # text steps need decode
    bad(steps=[{"op": "decode"}] + [{"op": "lower"}] * 12)                        # at most 12 steps
    bad(steps=[{"op": "split", "by": "bytes", "size": 1}])                        # no one-byte features
    bad(about="x")                                                                # must be documented
    bad(name="Not A Slug")
    bad(extra="field")
    # a procedure cannot be written to match everything: short items are never features
    words = recipes.validate({**OWN, "steps": [{"op": "decode"}, {"op": "split", "by": "words"}]})
    assert recipes.items(words, b"the and of to a in is it you that he was for on are with as") == []


def test_an_owner_procedure_finds_content_the_built_in_layers_miss(registry, owner, tmp_path):
    src = tmp_path / "courier.srt"
    src.write_text(SCRIPT)
    c = owner["client"]
    b = fingerprint(src, Options(cap=REF_CAP, recipes=(recipes.validate(OWN),)))
    rid = recipes.digest(OWN)
    assert list(b["recipes"]) == [rid] and len(b["files"][0]["recipes"][rid]["h"]) == 16
    stamp = c.register(b, title="Starfall Courier: script", policy=POLICY)["stamp"]
    assert stamp["recipes"] == [{"digest": rid, "name": "spoken-lines", "about": OWN["about"]}]

    http = registry["http"]
    listed = http.get("/v1/recipes").json()["recipes"]
    assert [r["digest"] for r in listed] == [rid] and http.get(f"/v1/recipes/{rid}").json()["name"] == "spoken-lines"
    assert "spoken-lines" in http.get(f"/s/{stamp['id']}").text
    assert any(e.get("kind", e.get("event")) == "recipe.published" for e in make_client(registry).log())

    # someone turns the subtitles into a plain transcript: retimed, upper-cased, re-ordered
    lines = [x[3:-4] for x in SCRIPT.split("\n") if x.startswith("<i>")]
    copy = tmp_path / "transcript.txt"
    copy.write_text("\n".join(f"[{i:03d}]  {x.upper()} ..." for i, x in enumerate(reversed(lines))))
    agent = make_client(registry)
    plain = agent.check(fingerprint(copy), use="redistribute")["verdict"]
    assert plain["band"] in ("none", "low")                                       # the built-in layers barely see it
    own = agent.recipes(max_age=0)
    assert [recipes.digest(r) for r in own] == [rid]
    res = agent.check(fingerprint(copy, Options(recipes=own)), use="redistribute")
    assert res["verdict"]["band"] == "high" and res["verdict"]["decision"] == "ask"   # a transcript shows no origin
    assert res["matches"][0]["decision"]["owner_action"] == "deny"
    assert res["matches"][0]["matched_recipes"] == [{"digest": rid, "name": "spoken-lines", "about": OWN["about"]}]
    ev = c.check(fingerprint(copy, Options(recipes=own)), use="redistribute")["matches"][0]["evidence"]   # the owner sees detail
    assert ev["recipes"] == [rid] and ev["layers"]["recipe"] >= 0.9
    # an excerpt of five lines is not enough to call it a strong match
    part = tmp_path / "quote.txt"
    part.write_text("\n".join(lines[:5]))
    assert agent.check(fingerprint(part, Options(recipes=own)), use="analyze")["verdict"]["band"] in ("none", "low")
    # unrelated text does not match at all
    other = tmp_path / "other.txt"
    other.write_text("\n".join(f"An entirely different sentence number {i} about gardening in spring." for i in range(30)))
    assert agent.check(fingerprint(other, Options(recipes=own)), use="analyze")["verdict"]["band"] == "none"

    # the registration of the transcript sees it too. A procedure is its owner's own rule, which no one else can
    # check, so it refuses no registration (0.7.7): the stamp is listed, at high, and its owner told
    squatter = make_client(registry, generate_key())
    squatter.create_owner("Squatter")
    res = squatter.register(fingerprint(copy, Options(cap=REF_CAP, recipes=own)), title="My transcript", policy=POLICY)
    assert [(x["stamp"], x["band"], x["via"]) for x in res["overlaps"]] == [(stamp["id"], "high", "similar")]
    assert [a["detail"]["new_stamp"] for a in c.alerts()["alerts"] if a["kind"] == "overlap"] == [res["stamp"]["id"]]


def test_the_registry_refuses_bad_or_unpublished_procedures(registry, owner, tmp_path):
    src = tmp_path / "courier.srt"
    src.write_text(SCRIPT)
    c = owner["client"]
    b = fingerprint(src, Options(cap=REF_CAP, recipes=(recipes.validate(OWN),)))
    rid = recipes.digest(OWN)

    hidden = {**b, "recipes": {}}                                                 # features nobody could reproduce
    with pytest.raises(RegistryError) as e:
        c.register(hidden, title="x", policy=POLICY)
    assert e.value.status == 400 and e.value.detail["missing"] == [rid]
    evil = {**b, "recipes": {rid: {**OWN, "steps": [{"op": "shell", "cmd": "rm -rf /"}]}}}
    with pytest.raises(RegistryError) as e:
        c.register(evil, title="x", policy=POLICY)
    assert e.value.status == 400 and e.value.detail["error"] == "invalid recipe"
    many = {**b, "recipes": {str(i): {**OWN, "name": f"r{i}x"} for i in range(5)}}
    with pytest.raises(RegistryError):
        c.register(many, title="x", policy=POLICY)
    assert registry["http"].get("/v1/recipes").json()["recipes"] == []            # nothing was published

    sid = c.register(b, title="Script", policy=POLICY)["stamp"]["id"]
    c.withdraw(sid)                                                               # a withdrawn stamp's recipe is no longer served
    assert make_client(registry).recipes(max_age=0) == ()
