# SPDX-License-Identifier: AGPL-3.0-only
# Copyright 2026 The Grantstamp Authors
"""Only a copy refuses a registration (0.7.7). A copy is a file that is one of the earlier stamp's files byte for
byte, or that holds 90% of its chunks or strings and they of it, or that holds 90% of the earlier file inside it,
by chunks. Winnow makes no copy. Another owner's stamp that the older layers find high without a copy is listed under
overlaps, and its owner is told. Checks grade as before."""

import random

import pytest

from conftest import make_client
from grantstamp.client import RegistryError
from grantstamp.crypto import generate_key

pytest.importorskip("grantstamp_server")

RNG = random.Random(77)
POOL = [RNG.getrandbits(64) for _ in range(400)]


def _hexes(values):
    return [f"{v:016x}" for v in sorted(set(values))]


def _file(sha: str, *, kind: str = "text", **layers) -> dict:
    e = {"path": "f", "kind": kind, "size": 3000, "sha256": sha}
    for name, values in layers.items():
        e[name] = {"s": 0, "h": _hexes(values)}
    return e


def _newcomer(registry, name: str = "Second owner"):
    c = make_client(registry, generate_key())
    c.create_owner(name, "x@second.example", "https://second.example")
    return c


def _first(owner, files, **kw) -> str:
    return owner["client"].register({"files": files}, title="first", version="1", **kw)["stamp"]["id"]


def test_a_byte_for_byte_copy_is_refused(registry, owner):
    _first(owner, [_file("11" * 32, strings=POOL[:40])])
    with pytest.raises(RegistryError) as exc:
        _newcomer(registry).register({"files": [_file("11" * 32, strings=POOL[:40])]}, title="copy", version="1")
    assert exc.value.status == 409


def test_a_near_copy_is_refused_and_a_similar_file_is_listed(registry, owner):
    sid = _first(owner, [_file("11" * 32, strings=POOL[:40])])
    near = _file("22" * 32, strings=POOL[:38] + POOL[300:302])            # 38 of 40 in common: 95% both ways
    with pytest.raises(RegistryError) as exc:
        _newcomer(registry).register({"files": [near]}, title="near", version="1")
    assert exc.value.status == 409
    similar = _file("33" * 32, strings=POOL[:28] + POOL[300:312])          # 28 of 40: high, and no copy
    other = _newcomer(registry, "Third owner")
    res = other.register({"files": [similar]}, title="similar", version="1")
    assert [(x["stamp"], x["via"]) for x in res["overlaps"]] == [(sid, "similar")]
    told = [a for a in owner["client"].alerts()["alerts"] if a["kind"] == "overlap"]
    assert [a["detail"]["new_stamp"] for a in told] == [res["stamp"]["id"]]
    # checks grade as before: the earlier stamp is still found high in the similar file
    anon = make_client(registry, generate_key())
    found = {m["stamp"]["id"]: m["band"] for m in anon.check({"files": [similar]}, sign=False)["matches"]}
    assert found[sid] == "high"


def test_a_padded_copy_is_still_a_copy(registry, owner):
    _first(owner, [_file("11" * 32, chunks=POOL[:120])])
    padded = _file("44" * 32, chunks=POOL[:120] + POOL[200:380])           # all 120 inside, 40% of the new file
    with pytest.raises(RegistryError) as exc:
        _newcomer(registry).register({"files": [padded]}, title="padded", version="1")
    assert exc.value.status == 409


def test_an_excerpt_is_a_copy_from_100_chunks_and_never_refuses_its_original(registry, owner):
    """One file inside the other is a copy from 100 chunks, whichever is new (ninth review of 0.7.7). An excerpt that
    large is refused at its own registration. A smaller one is listed, and must not then refuse the original's
    owner, who registers the same file again, or a later version of it. With the rule one way only, it did."""
    original = {**_file("11" * 32, kind="binary", chunks=POOL[:150]), "size": 900_000}
    _first(owner, [original])
    big = {**_file("44" * 32, kind="binary", chunks=POOL[:120]), "size": 720_000}     # 120 chunks, all inside
    with pytest.raises(RegistryError) as exc:
        _newcomer(registry).register({"files": [big]}, title="cut", version="1")
    assert exc.value.status == 409 and exc.value.detail["existing"][0]["copy_idx"] == [0]
    small = {**_file("55" * 32, kind="binary", chunks=POOL[:90]), "size": 540_000}    # 90 chunks, all inside
    cut = _newcomer(registry, "Third owner").register({"files": [small]}, title="cut", version="1")["stamp"]["id"]
    res = owner["client"].register({"files": [dict(original)]}, title="first", version="2")
    assert [(x["stamp"], x["via"]) for x in res["overlaps"]] == [(cut, "similar")]
    later = {**_file("66" * 32, kind="binary", chunks=POOL[:140] + POOL[300:310]), "size": 900_000}
    res = owner["client"].register({"files": [later]}, title="first", version="3")
    assert [x["stamp"] for x in res["overlaps"]] == [cut]


def test_a_share_is_read_the_same_way_whichever_file_is_new(registry, owner):
    """A file sent with only features that a higher rate keeps had its share read twice too high when a sampled file
    of another owner was checked against it later. So it refused that owner's own file, registered again, though it
    had registered beside it as only similar (ninth review of 0.7.7). Each side's share is now read the same way
    whichever file is new: such a file is refused at its own registration, and refuses no one later."""
    rng = random.Random(9)

    def kept(n: int) -> list[int]:   # features that a rate of 1 keeps: their first bit clear
        return [rng.getrandbits(63) for _ in range(n)]

    a = kept(32_100)
    first = {**_file("11" * 32, kind="binary"), "size": 2_000_000_000, "chunks": {"s": 1, "h": _hexes(a)}}
    _first(owner, [first])
    trap = {**_file("22" * 32, kind="binary", chunks=a[:111] + kept(111)), "size": 2_000_000}
    with pytest.raises(RegistryError) as exc:
        _newcomer(registry).register({"files": [trap]}, title="trap", version="1")
    assert exc.value.status == 409
    owner["client"].register({"files": [dict(first)]}, title="again", version="2")


def test_lines_that_many_files_share_make_no_copy_inside_another(registry, owner):
    """Strings of plain text are whole lines, and lines that many files share, such as a lock file's entries, can be
    put together into a file that lies inside theirs. So strings make no copy of one file inside another, and such
    a file refuses no one (seventh review of 0.7.7). Both ways, at 90%, they still do."""
    sid = _first(owner, [_file("11" * 32, strings=POOL[:100])])               # 100 common lines, and nothing else
    lock = _file("44" * 32, strings=POOL[:100] + POOL[200:500])              # a lock file that holds them all
    res = _newcomer(registry).register({"files": [lock]}, title="app", version="1")
    assert [(x["stamp"], x["via"]) for x in res["overlaps"]] == [(sid, "similar")]


def test_winnow_alone_makes_no_copy(registry, owner):
    """Winnow reads only structure, which code a tool writes from one template shares in full (fourth review of
    0.7.7). So 119 of 120 winnow features found, in code or in text, list the stamp and refuse nothing."""
    sid = _first(owner, [_file("11" * 32, kind="code", winnow=POOL[:120]), _file("12" * 32, winnow=POOL[200:260],
                                                                                    strings=POOL[300:304])])
    res = _newcomer(registry).register({"files": [_file("21" * 32, kind="code", winnow=POOL[:119])]},
                                       title="code", version="1")
    assert [(x["stamp"], x["via"]) for x in res["overlaps"]] == [(sid, "similar")]
    res = _newcomer(registry, "Third owner").register(
        {"files": [_file("22" * 32, winnow=POOL[200:259], strings=POOL[300:304])]}, title="text", version="1")
    assert [x["stamp"] for x in res["overlaps"]] == [sid]


def test_winnow_makes_no_copy_of_small_code_from_one_template(registry, owner):
    """Code a tool writes from one template shares all its structure, so winnow finds every feature, and few of them.
    Below 100 found, winnow makes no copy: two unrelated apps' migrations register (third review of 0.7.7)."""
    from grantstamp.fingerprint.bundle import entry_from_bytes

    def migration(app: str, model: str, fields: tuple[str, str], size: int) -> bytes:
        return (f"# Generated by Django 4.2 on 2024-01-01\n\nfrom django.db import migrations, models\n\n\n"
                f"class Migration(migrations.Migration):\n\n    initial = True\n\n    dependencies = []\n\n"
                f"    operations = [\n        migrations.CreateModel(\n            name='{model}',\n"
                f"            fields=[\n                ('id', models.BigAutoField(auto_created=True, primary_key=True)),\n"
                f"                ('{fields[0]}', models.CharField(max_length={size})),\n"
                f"                ('{fields[1]}', models.TextField(blank=True)),\n            ],\n        ),\n    ]\n"
                ).encode()

    mine = entry_from_bytes(migration("billing", "Invoice", ("number", "notes"), 32), "billing/migrations/0001_initial.py")
    theirs = entry_from_bytes(migration("birds", "Species", ("latin_name", "habitat"), 200),
                              "birds/migrations/0001_initial.py")
    assert mine["kind"] == theirs["kind"] == "code" and len(theirs.get("winnow", {}).get("h", [])) < 100
    sid = _first(owner, [mine])
    res = _newcomer(registry).register({"files": [theirs]}, title="birds", version="1")
    assert [(x["stamp"], x["via"]) for x in res["overlaps"]] == [(sid, "similar")]   # high through winnow, listed


def test_files_at_medium_that_add_up_refuse_nothing(registry, owner):
    sid = _first(owner, [_file(f"{i:02d}" * 32, strings=POOL[i * 20:i * 20 + 20]) for i in range(1, 4)])
    files = [_file(f"{i + 50:02d}" * 32, strings=POOL[i * 20:i * 20 + 8] + POOL[390 - i:391 - i]) for i in range(1, 4)]
    res = _newcomer(registry).register({"files": files}, title="three mediums", version="1")
    assert [(x["stamp"], x["band"]) for x in res["overlaps"]] == [(sid, "high")]


def test_shared_content_makes_co_owners_only_through_a_copy(registry, owner):
    sid = _first(owner, [_file("11" * 32, strings=POOL[:40])], exclusive=False)
    res = _newcomer(registry).register({"files": [_file("33" * 32, strings=POOL[:28] + POOL[300:312])]},
                                       title="similar", version="1", exclusive=False)
    assert res["co_owners"] == [] and [x["stamp"] for x in res["overlaps"]] == [sid]
    res = _newcomer(registry, "Third owner").register({"files": [_file("11" * 32, strings=POOL[:40])]},
                                                      title="same", version="1", exclusive=False)
    assert [x["stamp"] for x in res["co_owners"]] == [sid]


def test_signed_copies_are_decided_on_the_copies_alone(registry, owner):
    """A newcomer's copies signed with its own proven key count only for copies it signed (0.7.2). A file that is
    only similar refuses nothing, so it does not stop that either: it is listed (0.7.7 review)."""
    store = registry["app"].state.store
    key = "cd" * 32
    sid = _first(owner, [_file("aa" * 32, kind="pe", strings=POOL[:40]), _file("bb" * 32, strings=POOL[100:140])])
    c = make_client(registry, generate_key())
    nid = c.create_owner("Second owner", "x@second.example", "https://second.example")["owner"]["id"]
    store.add_codesign_key(nid, key, "N", None)
    copy = {**_file("aa" * 32, kind="pe", strings=POOL[:40]), "signed_by": {"key": key, "publisher": "N"}}
    similar = _file("cc" * 32, strings=POOL[100:128] + POOL[300:312])      # 28 of 40: high, and no copy
    res = c.register({"files": [copy, similar]}, title="both", version="1", dry_run=True)
    assert res.get("signed_only") == 1
    # listed for the similar file alone, at its own band (second review of 0.7.7)
    assert [(x["stamp"], x["via"], x["band"], x["matched_files"], x.get("signed_copies")) for x in res["overlaps"]] == \
        [(sid, "similar", "high", ["#1"], 1)]
    # the earlier owner hears of both, and the overlap's alert says the signed copy is apart (third review of 0.7.7)
    new = c.register({"files": [copy, similar]}, title="both", version="1")["stamp"]["id"]
    told = {a["kind"]: a for a in owner["client"].alerts()["alerts"] if a["detail"].get("new_stamp") == new}
    assert set(told) == {"signed-only", "overlap"} and told["overlap"]["detail"]["signed_copies"] == 1


def test_a_signed_copy_beside_a_file_at_medium_lists_nothing(registry, owner):
    """The other files are graded on their own, as a stamp is. One at medium is not high, so the stamp is not listed
    and its owner is not told of an overlap with no copy (second review of 0.7.7)."""
    store = registry["app"].state.store
    key = "cd" * 32
    _first(owner, [_file("aa" * 32, kind="pe", strings=POOL[:40]), _file("bb" * 32, strings=POOL[100:140])])
    c = make_client(registry, generate_key())
    nid = c.create_owner("Second owner", "x@second.example", "https://second.example")["owner"]["id"]
    store.add_codesign_key(nid, key, "N", None)
    copy = {**_file("aa" * 32, kind="pe", strings=POOL[:40]), "signed_by": {"key": key, "publisher": "N"}}
    medium = _file("cc" * 32, strings=POOL[100:114] + POOL[300:326])      # 14 of 40: medium, and no copy
    res = c.register({"files": [copy, medium]}, title="both", version="1", dry_run=True)
    assert res.get("signed_only") == 1
    assert not res.get("overlaps")


def test_large_code_from_one_template_is_no_copy(registry, owner):
    """The winnow features of code a tool writes from one template stop growing with its size. Two unrelated apps'
    initial migrations, of 40 and 120 models, hold over 90% of each other's, by more than 100 (fourth review)."""
    import random

    from grantstamp.fingerprint.bundle import entry_from_bytes

    fields = ("models.CharField(max_length={n})", "models.CharField(blank=True, max_length={n})", "models.TextField()",
              "models.TextField(blank=True, null=True)", "models.IntegerField(default=0)",
              "models.PositiveIntegerField(default={n})", "models.BooleanField(default=False)",
              "models.DateTimeField(auto_now_add=True)", "models.DateTimeField(auto_now=True)",
              "models.DateField(blank=True, null=True)", "models.DecimalField(decimal_places=2, max_digits={n})",
              "models.EmailField(max_length=254)", "models.URLField(blank=True)", "models.SlugField(unique=True)",
              "models.JSONField(default=dict)", "models.CharField(max_length={n}, verbose_name='{w}')",
              "models.CharField(help_text='{w}', max_length={n})",
              "models.CharField(choices=[('{w}', '{w}'), ('{w}', '{w}')], default='{w}', max_length={n})",
              "models.CharField(db_index=True, max_length={n})", "models.CharField(max_length={n}, unique=True)",
              "models.IntegerField(validators=[django.core.validators.MinValueValidator(0)])",
              "models.DateTimeField(default=django.utils.timezone.now)", "models.FloatField(default=0.0)",
              "models.FileField(upload_to='{w}/')", "models.ImageField(blank=True, null=True, upload_to='{w}/')",
              "models.UUIDField(default=uuid.uuid4, editable=False, unique=True)")
    words = ("alpha bravo carbon delta echo forest garden harbor island jungle kettle lemon meadow nickel ocean "
             "pepper quartz river saddle timber velvet willow amber basil cedar ember grove heron indigo maple").split()

    def name(rng: random.Random) -> str:
        return rng.choice(words) + "_" + rng.choice(words)

    def migration(seed: int, n: int, app: str) -> bytes:
        rng = random.Random(seed)
        out = ["# Generated by Django 4.2 on 2024-01-01\n\nfrom django.conf import settings\n"
               "from django.db import migrations, models\nimport django.db.models.deletion\n\n\n"
               "class Migration(migrations.Migration):\n\n    initial = True\n\n    dependencies = []\n\n"
               "    operations = [\n"]
        made: list[str] = []
        for _ in range(n):
            model = rng.choice(words).capitalize() + rng.choice(words).capitalize()
            out.append(f"        migrations.CreateModel(\n            name='{model}',\n            fields=[\n"
                       "                ('id', models.BigAutoField(auto_created=True, primary_key=True, serialize=False, "
                       "verbose_name='ID')),\n")
            for _f in range(rng.randrange(3, 9)):
                if made and rng.random() < 0.2:
                    f = (f"models.ForeignKey(on_delete=django.db.models.deletion.CASCADE, related_name='{name(rng)}', "
                         f"to='{app}.{rng.choice(made).lower()}')")
                else:
                    f = rng.choice(fields).format(n=rng.choice((32, 64, 100, 128, 200, 255)), w=name(rng))
                out.append(f"                ('{name(rng)}', {f}),\n")
            out.append("            ],\n")
            if rng.random() < 0.4:
                out.append(f"            options={{\n                'ordering': ['{name(rng)}'],\n            }},\n")
            out.append("        ),\n")
            made.append(model)
        out.append("    ]\n")
        return "".join(out).encode()

    mine = entry_from_bytes(migration(4, 40, "billing"), "billing/migrations/0001_initial.py")
    theirs = entry_from_bytes(migration(104, 120, "birds"), "birds/migrations/0001_initial.py")
    a, b = set(mine["winnow"]["h"]), set(theirs["winnow"]["h"])
    shared = len(a & b)
    assert shared >= 100 and shared / len(a) >= 0.9 and shared / len(b) >= 0.9   # a copy, if winnow made one
    sid = _first(owner, [mine])
    res = _newcomer(registry).register({"files": [theirs]}, title="birds", version="1")
    assert [(x["stamp"], x["via"]) for x in res["overlaps"]] == [(sid, "similar")]


def test_the_copies_of_every_upload_are_kept_when_answers_merge():
    """A registration of many files is sent in uploads, and the client merges their answers. The copies a co-owner's
    entry names are shifted to their places and kept, as the files that match it are (second review of 0.7.7)."""
    from grantstamp.client import _merge_answers

    res = {"co_owners": [{"stamp": "s1", "matched_files": ["#0", "#1"], "matched_idx": [0, 1],
                          "copy_files": ["#0"], "copy_idx": [0]}]}
    more = {"co_owners": [{"stamp": "s1", "matched_files": ["#2000"], "matched_idx": [0],
                           "copy_files": ["#2000"], "copy_idx": [0]},
                          {"stamp": "s2", "matched_files": ["#2001"], "matched_idx": [1],
                           "copy_files": ["#2001"], "copy_idx": [1]}]}
    res["co_owners"][0]["signed_copies"] = 2
    more["co_owners"][0]["signed_copies"] = 3
    _merge_answers(res, more, start=2000)
    one, two = res["co_owners"]
    assert one["signed_copies"] == 5   # each upload's signed copies, added up
    assert one["copy_idx"] == [0, 2000] and one["copy_files"] == ["#0", "#2000"]
    assert one["matched_idx"] == [0, 1, 2000]
    assert two["copy_idx"] == [2001] and two["matched_idx"] == [2001]


def test_a_refusal_names_the_copies_first(registry, owner):
    """Only a copy refuses, so a refusal names its copies, first and apart, whatever else matches (0.7.7 review)."""
    rng = random.Random(1)
    pool = [rng.getrandbits(64) for _ in range(2000)]
    common = pool[:10]
    mine = [_file(f"{i:064x}", strings=common + pool[100 + 30 * i:130 + 30 * i]) for i in range(1, 30)]
    _first(owner, mine + [_file("ff" * 32, strings=pool[1500:1540])])
    theirs = [_file(f"{i + 1000:064x}", strings=common + pool[1600 + 10 * i:1610 + 10 * i]) for i in range(25)]
    theirs.append(_file("ff" * 32, strings=pool[1500:1540]))   # the copy, file 26
    with pytest.raises(RegistryError) as exc:
        _newcomer(registry).register({"files": theirs}, title="second", version="1", dry_run=True)
    x = exc.value.detail["existing"][0]
    assert x["copy_idx"] == [25] and x["matched_idx"][0] == 25
    assert x["copy_files"] == ["#25"] and x["matched_files"][0] == "#25"   # the client sends places, not paths


def test_a_file_under_1_kib_is_no_copy(registry, owner):
    """A copy is a file of 1 KiB or more on both sides, whichever layer shows it, as an exact copy is: so small a
    file says nothing of who owns it (fifth review of 0.7.7). It is listed, and checks find it as before."""
    small = {**_file("11" * 32, strings=POOL[:25]), "size": 609}
    sid = _first(owner, [small])
    res = _newcomer(registry).register({"files": [dict(small)]}, title="small", version="1")
    assert [(x["stamp"], x["via"]) for x in res["overlaps"]] == [(sid, "similar")]
    big = {**_file("22" * 32, strings=POOL[100:125]), "size": 1024}
    _first(owner, [big])
    with pytest.raises(RegistryError):
        _newcomer(registry, "Third owner").register({"files": [dict(big)]}, title="big", version="1")


def test_a_refusal_names_the_files_with_its_marker_apart(registry, owner):
    """A file that carries the earlier stamp's marker refuses when anything else matches, as before. It is no copy,
    so the refusal names it apart, under marker_files, and the client does not call it one (fifth review)."""
    sid = _first(owner, [_file("11" * 32, kind="code", winnow=POOL[:120])])
    code = _file("21" * 32, kind="code", winnow=POOL[:12] + POOL[200:300])      # 12 of 120: low on its own
    readme = {**_file("22" * 32, strings=POOL[300:303]), "markers": [sid]}
    with pytest.raises(RegistryError) as exc:
        _newcomer(registry).register({"files": [code, readme]}, title="marked", version="1", dry_run=True)
    x = exc.value.detail["existing"][0]
    assert (x["copy_idx"], x["marker_idx"], x["marker_files"]) == ([1], [1], ["#1"])
