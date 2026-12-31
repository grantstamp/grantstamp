"""Random stories of owners who register, list, let go, withdraw and are in cases, held against a simple model (0.7.10).
What a check finds, what a registration refuses, what an owner is asked and told, audits and mirrors have to agree with
it. GRANTSTAMP_STORIES=400 plays so many."""

import os
import random

import pytest

from conftest import make_client
from grantstamp import mirror
from grantstamp.client import RegistryError
from test_disclaim import a_week_passes, asked, case, made, own, problems, sha

SEEDS = range(1, 11)
ENTRY = {s: made(s) for s in (*SEEDS, *range(100, 130))}   # the last ones are in one stamp each
OF = {e["sha256"]: s for s, e in ENTRY.items()}
HOLDS = ("noticed", "answered", "appealed", "upheld", "lapsed")


class Model:
    """What there is to know of the stamps: whose each is, its files, those that it let go of, and those it lists."""

    def __init__(self):
        self.stamps, self.barred, self.shown = {}, [], {}
        self.asked = {o: set() for o in range(3)}   # files that an owner was asked about, or shown
        self.told = {o: 0 for o in range(3)}        # alerts

    def of(self, o, *status):
        return [x for x in self.stamps.values() if x["o"] == o and x["status"] in (status or ("active",))]

    def claims(self, x):
        return set(x["files"]) - x["gone"] if x["status"] == "active" else set()

    def holds(self, o):
        return {f for x in self.of(o) for f in self.claims(x)}

    def lists(self, o):
        return {f for x in self.of(o, "active", "suspended") for f in x["ship"] | x["gone"]} | self.went(o)

    def went(self, o):
        """What a stamp of the owner let go of. It holds for good, also after a later claim and after the stamp was
        withdrawn (0.7.10, the last look)."""
        return {f for x in self.of(o, "active", "suspended", "withdrawn") for f in x["gone"]}

    def held(self, o):
        """What the owner took out of a stamp that a case holds."""
        return {f for p, f, x in self.barred if p == o and x["case"] in HOLDS}

    def blocked(self, o):
        """What other owners claim, or claimed until a case, and what this one has in a stamp that is suspended."""
        some = [*self.of(o, "suspended"), *(x for p in range(3) if p != o for x in self.of(p, "active", "suspended")
                                            if x["status"] == "active" or x["case"] in HOLDS)]
        return {f for x in some for f in set(x["files"]) - x["gone"]}

    def refuses(self, o, files):
        return bool(set(files) & (self.blocked(o) | self.held(o)))

    def out(self, x, files):
        """These files go from a stamp. While a case holds it, the owner cannot claim them again."""
        if x["case"] in HOLDS:
            self.barred += [(x["o"], f, x) for f in files]
        self.forget(x["o"])

    def forget(self, o):
        """Nothing is kept of a question about a file that no stamp of the owner holds any more."""
        self.asked[o] &= {f for x in self.of(o, "active", "suspended") for f in set(x["files"]) - x["gone"]}

    def others(self, o):
        """How many other owners list each file, as it stood when the week began."""
        return {f: n for f in SEEDS if (n := sum(f in some for p, some in self.shown.items() if p != o))}

    def week(self):
        self.shown = {o: self.lists(o) for o in range(3)}
        for o in range(3):
            if new := (self.holds(o) & self.others(o).keys()) - self.asked[o]:
                self.asked[o] |= new
                self.told[o] += 1


@pytest.mark.parametrize("seed", range(int(os.environ.get("GRANTSTAMP_STORIES", 6))))
def test_a_random_story_agrees_with_a_simple_model(registry, seed):
    r, store, m, http = random.Random(seed), registry["app"].state.store, Model(), registry["http"]
    s = registry["settings"]
    s.quota_stamps_unverified = s.quota_features_unverified = s.quota_features_unverified_total = 0
    owners = [own(registry, f"O{i}") for i in range(3)]
    acts = r.choice(([5, 3, 6, 1.2, 1.5, 1.5, 2, 2], [7, 2, 5, 3, 5, 1.5, 1, 2]))   # many statements, or many cases
    for step in range(30):   # as many as there are files of one stamp each
        act = r.choices(["register", "add", "let go", "withdraw", "case", "resolve", "list", "week"], acts)[0]
        if act == "week":
            a_week_passes(registry)
            m.week()
            continue
        if act in ("register", "list"):
            o = r.randrange(3)
            files = r.sample(SEEDS, r.randint(1, 5)) if act == "register" else [100 + step]
            files += r.sample(files, r.randint(0, 1))   # a second copy of one
            ship = set(r.sample([x for x in SEEDS if x not in files], r.randint(0, 4)))
            bundle = {"files": [ENTRY[f] for f in files], "shipped": [sha(x) for x in ship]}
            shows = r.random() < 0.5
            try:
                sid = owners[o].register(bundle, title=f"s{step}", listed=r.random() < 0.7, shows_listed=shows)[
                    "stamp"]["id"]
                taken = True
            except RegistryError as e:
                assert e.status == 409, e.detail
                taken = False
            assert taken != m.refuses(o, files), (step, act, o, files)
            if taken:
                before = m.holds(o)
                m.stamps[sid] = {"id": sid, "o": o, "files": files, "gone": set(), "ship": ship, "status": "active",
                                 "case": None, "at": dict.fromkeys(files, step)}   # when it last said so of each file
                m.asked[o] |= (ship & before) | (set(files) & m.others(o).keys() if shows else set())
            continue
        if not m.stamps:
            continue
        sid, x = r.choice(list(m.stamps.items()))
        c, there = owners[x["o"]], set(x["files"]) - x["gone"]
        if act == "add":
            files = r.sample(SEEDS, r.randint(1, 3))
            try:
                c._request("POST", f"/v1/stamps/{sid}/files", {"files": [ENTRY[f] for f in files]}, sign=True)
                x["files"] = x["files"] + files
                x["at"].update(dict.fromkeys(files, step))
                assert x["status"] != "withdrawn" and not set(files) & x["gone"], (step, act, files, x)
                assert not m.refuses(x["o"], files) or x["status"] == "suspended", (step, act, files, x)
                assert not set(files) & m.went(x["o"]), (step, act, files, x)   # an upload with no salt (0.7.10)
            except RegistryError as e:
                assert e.status == 409 and (x["status"] == "withdrawn" or set(files) & x["gone"]
                                            or m.refuses(x["o"], files) or set(files) & m.went(x["o"])), (
                    step, act, e.detail, files, x)
        elif act == "let go":
            files = set(r.sample(sorted(set(x["files"])), r.randint(1, len(set(x["files"])))))
            fits = x["status"] == "active" and not files & x["gone"] and bool(there - files)
            try:
                res = c.disclaim(sid, [sha(f) for f in files])
                assert fits != bool(res.get("repeated")) and (fits or files <= x["gone"]), (step, act, files, x)
            except RegistryError as e:
                assert not fits, (step, act, files, x, e.detail)
                continue
            if fits:
                x["gone"] |= files
                x["at"].update(dict.fromkeys(files, step))
                m.asked[x["o"]] |= files & m.holds(x["o"])
                m.out(x, files)
        elif act == "withdraw" and x["status"] != "withdrawn":
            c.withdraw(sid)
            x["status"] = "withdrawn"
            m.out(x, there)
        elif act == "case" and x["status"] == "active" and not x["case"]:
            x["case"] = r.choice(["open", "noticed", "answered", "upheld"])
            x["did"] = case(store, sid, x["case"])
            if x["case"] == "upheld":   # for good, so that it holds as long as the story goes
                store.db.execute("UPDATE disputes SET resolved = ? WHERE id = ?", (4_000_000_000, x["did"]))
                store.set_stamp_status(sid, "suspended", cause={"case": x["did"]})
                x["status"] = "suspended"
        elif act == "resolve" and x["case"]:
            x["case"] = "rejected"
            store.db.execute("UPDATE disputes SET status = 'rejected' WHERE id = ?", (x["did"],))
            if x["status"] == "suspended":
                store.set_stamp_status(sid, "active", cause={"case": x["did"]})
                x["status"] = "active"
    who = make_client(registry)
    for f in SEEDS:
        want = {sid for sid, x in m.stamps.items() if f in m.claims(x)}
        got = {g["stamp"]["id"] for g in who.check({"files": [ENTRY[f]]}, use="port")["matches"]}
        prefixes = http.get(f"/v1/range/{sha(f)[:5]}").json()["suffixes"]
        assert got == want and (sha(f)[5:] in prefixes) == bool(want), f
    for o, c in enumerate(owners):
        others, mine = m.others(o), m.holds(o)
        said = {OF[q["sha256"]]: q for q in c.questions()}
        for f, q in said.items():
            claim = {sid for sid, x in m.stamps.items() if x["o"] == o and f in m.claims(x)}
            assert (q["owners"], q["own"], q["stamps"]) == (others.get(f, 0), f in m.lists(o), len(claim)), (o, f)
            assert q["stamp"] in claim
        assert said.keys() >= m.asked[o] & mine & (others.keys() | m.lists(o)), o
        assert len(asked(c)) == m.told[o], o
        free = [f for f in SEEDS if f not in m.blocked(o) - m.held(o)]   # a dry run looks past what a case holds
        if not free:
            continue
        dry = c.register({"files": [ENTRY[f] for f in free]}, title="x", dry_run=True)
        listed = {free[int(k)]: n for k, n in dry["listed_by_others"].items()}
        assert listed == {f: n for f, n in others.items() if f in free}, o
        went = m.went(o)
        assert {free[int(k)] for k in dry["let_go_before"]} == went & set(free), o
        assert {free[k] for k in dry["listed_before"]} == (m.lists(o) - mine - went) & set(free), o
        assert {free[k] for k in dry.get("held_by_case", [])} == m.held(o) & set(free), o
    entries = []
    while more := http.get("/v1/log", params={"after": len(entries), "limit": 500}).json()["entries"]:
        entries += more
    for sid, x in m.stamps.items():
        pub, c = who.stamp(sid), owners[x["o"]]
        assert (pub["disclaimed"], pub["files"], pub["status"]) == (len(x["gone"]), len(x["files"]), x["status"])
        assert mirror.record_problems(sid, {"stamp": pub, "proof": who.proof(sid)}, entries) == [] == problems(c, sid)
        if x["status"] != "withdrawn":
            assert all(store.upload_commitment(u["seq"], sid) for u in store.commitments_for([sid]))
            assert sorted(OF[h] for said in c.disclaimers(sid) for h in said["files"]) == sorted(x["gone"])
