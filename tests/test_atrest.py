# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Grantstamp Authors
"""The registry keeps less (0.6.7): no file paths, and private owner data sealed at rest with a key from the
registry key, so a copy of the database alone does not hold them."""

import zipfile

import pytest

from conftest import make_client, sqlite_only
from grantstamp.client import local_path, registration_bundle
from grantstamp.crypto import generate_key
from grantstamp.fingerprint import REF_CAP, Options, fingerprint

try:
    from fastapi.testclient import TestClient
    from grantstamp_server.app import create_app
    from grantstamp_server.atrest import INDEXED, SEALED, AtRest, SealError
    from grantstamp_server.config import Settings
    from grantstamp_server.db import Database
    from grantstamp_server.store import Store
except ImportError:  # pragma: no cover
    create_app = None

pytestmark = pytest.mark.skipif(create_app is None, reason="grantstamp-server not installed")


def _folder(tmp_path):
    root = tmp_path / "Project Falcon (unreleased)"
    (root / "src" / "payments").mkdir(parents=True)
    (root / "src" / "payments" / "acme_bank_client.py").write_text(
        "def charge(account, amount):\n    return post('https://api.internal.example/charge', account, amount)\n" * 40)
    (root / "README.txt").write_text("Launch notes for the Falcon release, for the team only. " * 50)
    with zipfile.ZipFile(root / "assets.zip", "w") as z:
        z.writestr("levels/boss_secret.txt", "The final boss of the Falcon campaign, with its lines. " * 60)
    return root


def test_a_registration_sends_no_file_names(tmp_path):
    b = fingerprint(_folder(tmp_path), Options(cap=REF_CAP))
    sent = registration_bundle(b)
    assert [e["path"] for e in sent["files"]] == [f"#{i}" for i in range(len(b["files"]))]
    assert "Falcon" not in str(sent) and "payments" not in str(sent) and "boss_secret" not in str(sent)
    members = [e for e in sent["files"] if e.get("member")]
    assert len(members) == 1 and "!/" in b["files"][sent["files"].index(members[0])]["path"]
    assert [{k: v for k, v in e.items() if k not in ("path", "member")} for e in sent["files"]] == \
        [{k: v for k, v in e.items() if k != "path"} for e in b["files"]]   # nothing else changes
    paths = [e["path"] for e in b["files"]]
    assert local_path("#1", paths) == paths[1] and local_path("#99", paths) == "#99" and local_path("x", paths) == "x"


def test_the_registry_keeps_no_path_even_from_an_older_client(registry, owner, tmp_path, monkeypatch):
    import grantstamp.client as client_mod
    b = fingerprint(_folder(tmp_path), Options(cap=REF_CAP))
    res = owner["client"].register(b, title="Falcon")
    store = registry["app"].state.store
    rows = store.db.query("SELECT path, size FROM files WHERE stamp_id = ?", (res["stamp"]["id"],))
    assert len(rows) == len(b["files"]) and {r["path"] for r in rows} == {""}
    outside = sum(e["size"] for e in b["files"] if "!/" not in e["path"])
    assert res["stamp"]["bytes"] == outside                                   # an archive's files count once
    assert all(e["path"].startswith("#") for upload in res["sent"] for e in upload["files"])   # what was sent
    monkeypatch.setattr(client_mod, "registration_bundle", lambda bundle: bundle)   # a client before 0.6.7
    older = owner["client"].register(b, title="Falcon, from an older client", exclusive=False)
    kept = store.db.query("SELECT path FROM files WHERE stamp_id = ?", (older["stamp"]["id"],))
    assert len(kept) == len(b["files"]) and {r["path"] for r in kept} == {""}
    assert older["stamp"]["bytes"] == outside


def test_conflicts_name_the_owners_own_files_by_their_paths(capsys):
    from grantstamp import cli
    paths = ["src/payments/acme_bank_client.py", "README.txt"]
    cli._print_owners([{"stamp": "stamp_x", "title": "Other", "band": "high", "registered": 1_800_000_000,
                        "page": "http://testserver/s/stamp_x", "matched_files": ["#1", "#0"]}], paths)
    assert "your files that match it: README.txt, src/payments/acme_bank_client.py" in capsys.readouterr().out


def test_private_owner_data_is_sealed_at_rest(registry, owner):
    store = registry["app"].state.store
    owner["client"].set_webhook(owner["id"], "https://hooks.slack.example/T000/secret", "slack")
    raw = store.db.one("SELECT contact, webhook_url FROM owners WHERE id = ?", (owner["id"],))
    assert raw["contact"].startswith(SEALED) and raw["webhook_url"].startswith(SEALED)
    assert "starfall" not in raw["contact"] and "secret" not in raw["webhook_url"]
    o = store.owner(owner["id"])
    assert o["contact"] == "legal@starfall.example" and o["webhook_url"] == "https://hooks.slack.example/T000/secret"
    store.set_identity(owner["id"], "linkedin", "li-subject-123", "Pat Example", "https://linkedin.example/pat",
                       ["IDENTITY"], note="checked by LinkedIn")
    raw = store.db.one("SELECT subject, name, profile_url, note FROM identities WHERE owner_id = ?", (owner["id"],))
    assert raw["subject"].startswith(INDEXED) and all(raw[f].startswith(SEALED) for f in ("name", "profile_url", "note"))
    [ident] = store.identities(owner["id"])
    assert (ident["name"], ident["profile_url"], ident["note"]) == ("Pat Example", "https://linkedin.example/pat",
                                                                    "checked by LinkedIn")
    assert store.identity_holder("linkedin", "li-subject-123") == owner["id"]
    assert store.has_identity(owner["id"], "linkedin", "li-subject-123")
    assert not store.has_identity(owner["id"], "linkedin", raw["subject"])   # a stored hash passes for nothing
    assert store.identity_holder("linkedin", raw["subject"]) is None


def test_alerts_still_reach_a_sealed_webhook(registry, owner, builds, monkeypatch):
    import grantstamp_server.app as appmod
    sent = []
    monkeypatch.setattr(appmod, "post_webhook", lambda url, payload, headers, dev=False: sent.append(url) or True)
    owner["client"].set_webhook(owner["id"], "https://hooks.slack.example/T000/secret", "slack")
    owner["client"].register(fingerprint(builds["release"], Options(cap=REF_CAP)), title="Starfall Courier")
    make_client(registry).check(fingerprint(builds["release"]), use="port")
    assert registry["app"].state.alerts.idle()
    assert sent and set(sent) == {"https://hooks.slack.example/T000/secret"}


def test_a_sealed_value_opens_only_in_its_own_field_and_row(registry, owner):
    store = registry["app"].state.store
    other = make_client(registry, generate_key()).create_owner("Other", "other@example.org", None)["owner"]["id"]
    mine = store.db.one("SELECT contact FROM owners WHERE id = ?", (owner["id"],))["contact"]
    store.db.execute("UPDATE owners SET contact = ? WHERE id = ?", (mine, other))   # moved to another row
    with pytest.raises(SealError):
        store.owner(other)
    with pytest.raises(SealError):
        store.at_rest().open(mine, field="webhook_url", row=owner["id"])


def test_rows_kept_before_are_sealed_once_at_start(tmp_path):
    db_url = f"sqlite:///{tmp_path}/old.db"
    settings = Settings(db_url=db_url, public_url="http://testserver", dev=True, require_identity=False)
    app = create_app(settings)
    store = app.state.store
    # what a registry before 0.6.7 kept: paths, and private data as plain text
    store.db.execute("INSERT INTO owners (id, name, contact, url, webhook_url, created) VALUES (?, ?, ?, ?, ?, 0)",
                     ("owner_old", "Old", "old@example.org", None, "https://hooks.example/old"))
    store.db.execute("INSERT INTO identities (owner_id, provider, subject, name, profile_url, categories, note, "
                     "verified_at) VALUES ('owner_old', 'linkedin', 'li-old', 'Old Name', 'https://li.example/old', "
                     "'[\"IDENTITY\"]', NULL, 0)")
    store.db.execute("INSERT INTO files (stamp_id, owner_id, path, size, kind, sha256) VALUES "
                     "('stamp_old', 'owner_old', 'secret/plans.txt', 10, 'text', ?)", ("ab" * 32,))
    store.meta_set("at_rest", "")                                              # as if never migrated
    again = create_app(settings).state.store                                   # the next start
    raw = again.db.one("SELECT contact, webhook_url FROM owners WHERE id = 'owner_old'")
    assert raw["contact"].startswith(SEALED) and raw["webhook_url"].startswith(SEALED)
    assert again.owner("owner_old")["contact"] == "old@example.org"
    assert again.identity_holder("linkedin", "li-old") == "owner_old"
    assert again.identities("owner_old")[0]["name"] == "Old Name"
    assert again.db.one("SELECT path FROM files WHERE stamp_id = 'stamp_old'")["path"] == ""
    sealed = dict(raw)
    third = create_app(settings).state.store                                   # and only once
    assert dict(third.db.one("SELECT contact, webhook_url FROM owners WHERE id = 'owner_old'")) == sealed


def test_a_value_that_only_looks_sealed_is_sealed_too_and_one_that_does_not_open_breaks_nothing(tmp_path, owner,
                                                                                                registry):
    store = registry["app"].state.store
    # kept before sealing began: a contact that happens to start like a sealed value
    store.db.execute("INSERT INTO owners (id, name, contact, url, created) VALUES ('owner_odd', 'Odd', ?, NULL, 0)",
                     (SEALED + "not really",))
    store.meta_set("at_rest", "")
    again = create_app(registry["settings"]).state.store
    assert again.owner("owner_odd")["contact"] == SEALED + "not really"
    # a value that does not open, however it got there, stops nothing but what needs it
    again.db.execute("UPDATE owners SET contact = ?, webhook_url = ? WHERE id = ?",
                     (SEALED + "AAAA", SEALED + "AAAA", owner["id"]))
    http = TestClient(create_app(registry["settings"]))
    assert http.get("/v1/stamps").status_code == 200 and http.get(f"/v1/owners/{owner['id']}").status_code == 200
    assert again.owner_public(owner["id"])["name"] == "Starfall Studio"
    with pytest.raises(SealError):
        again.owner(owner["id"])


def test_rows_an_older_registry_writes_during_a_deploy_are_sealed_by_the_sweep(registry):
    store = registry["app"].state.store
    store.db.execute("INSERT INTO owners (id, name, contact, url, webhook_url, created) VALUES (?, ?, ?, ?, ?, 0)",
                     ("owner_late", "Late", "late@example.org", None, "https://hooks.example/late"))
    store.db.execute("INSERT INTO identities (owner_id, provider, subject, name, profile_url, categories, note, "
                     "verified_at) VALUES ('owner_late', 'linkedin', 'li-late', 'Late Name', NULL, "
                     "'[\"IDENTITY\"]', NULL, 0)")
    store.db.execute("INSERT INTO files (stamp_id, owner_id, path, size, kind, sha256) VALUES "
                     "('stamp_late', 'owner_late', 'late/plans.txt', 10, 'text', ?)", ("cd" * 32,))
    store.db.execute("INSERT INTO disputes (id, stamp_id, claimant, contact, reason, evidence, status, created) "
                     "VALUES ('dsp_late', 'stamp_late', 'Claire Claimant', 'claire@example.org', 'mine', '[]', 'open', 0)")
    store.db.execute("INSERT INTO agents (id, name, url, contact, trust, created) VALUES "
                     "('agt_late', 'Late Agent', NULL, 'ops@agent.example', 'registered', 0)")
    assert store.identity_holder("linkedin", "li-late") is None                # as an older registry left it
    done = store.keep_less()                                                   # what the sweep runs
    assert done == {"paths": 1, "owners": 1, "identities": 1, "cases": 1, "agents": 1}
    raw = store.db.one("SELECT contact, webhook_url FROM owners WHERE id = 'owner_late'")
    assert raw["contact"].startswith(SEALED) and raw["webhook_url"].startswith(SEALED)
    assert store.identity_holder("linkedin", "li-late") == "owner_late"
    case = store.db.one("SELECT claimant, contact FROM disputes WHERE id = 'dsp_late'")
    assert case["claimant"].startswith(SEALED) and case["contact"].startswith(SEALED)
    assert store.dispute("dsp_late")["contact"] == "claire@example.org"
    assert store.agent("agt_late", private=True)["contact"] == "ops@agent.example"
    assert "contact" not in store.agent("agt_late")                            # not where it is not needed
    assert store.keep_less() == {"paths": 0, "owners": 0, "identities": 0, "cases": 0, "agents": 0}   # nothing left


@sqlite_only
def test_the_first_sealing_leaves_no_plain_copy_in_the_database_file(tmp_path):
    db_url = f"sqlite:///{tmp_path}/old.db"
    settings = Settings(db_url=db_url, public_url="http://testserver", dev=True, require_identity=False)
    store = create_app(settings).state.store
    for i in range(40):
        store.db.execute("INSERT INTO owners (id, name, contact, url, webhook_url, created) VALUES (?, ?, ?, ?, ?, 0)",
                         (f"owner_{i}", "Old", f"person{i}@example.org", None, f"https://hooks.example/t{i}"))
        store.db.execute("INSERT INTO files (stamp_id, owner_id, path, size, kind, sha256) VALUES "
                         "('stamp_old', 'owner_old', ?, 10, 'text', ?)", (f"secret/plans{i}.txt", "ab" * 32))
    store.meta_set("at_rest", "")
    create_app(settings)
    data = b"".join(p.read_bytes() for p in tmp_path.glob("old.db*"))
    assert b"example.org" not in data and b"hooks.example" not in data and b"secret/plans" not in data


def test_operator_commands_wait_until_the_registry_has_sealed(tmp_path, monkeypatch):
    from grantstamp.cli import main
    from grantstamp.crypto import private_key_to_pem
    pem = private_key_to_pem(generate_key()).decode()
    db_url = f"sqlite:///{tmp_path}/r.db"
    store = create_app(Settings(db_url=db_url, public_url="http://testserver", dev=True, require_identity=False,
                                registry_key_pem=pem)).state.store
    store.db.execute("DELETE FROM meta WHERE k = 'at_rest_check'")                # as before 0.6.7 first started
    monkeypatch.setenv("GRANTSTAMP_DB", db_url)
    monkeypatch.setenv("GRANTSTAMP_REGISTRY_KEY", private_key_to_pem(generate_key()).decode())   # a wrong key
    with pytest.raises(SystemExit, match="not sealed this database yet"):
        main(["admin", "stats"])


def test_a_case_keeps_the_claimant_sealed_and_an_agent_its_contact(registry, owner, builds):
    from grantstamp.fingerprint import REF_CAP, Options, fingerprint
    from grantstamp_server import admin
    store = registry["app"].state.store
    sid = owner["client"].register(fingerprint(builds["release"], Options(cap=REF_CAP)), title="Courier")["stamp"]["id"]
    r = registry["http"].post("/v1/disputes", json={"stamp_id": sid, "claimant": "Claire Claimant",
                                                    "contact": "claire@example.org", "reason": "it is mine"})
    assert r.status_code in (200, 201), r.text
    did = r.json()["id"]
    raw = store.db.one("SELECT claimant, contact FROM disputes WHERE id = ?", (did,))
    assert raw["claimant"].startswith(SEALED) and raw["contact"].startswith(SEALED)
    assert [c["contact"] for c in admin.list_disputes(store) if c["id"] == did] == ["claire@example.org"]
    aid = make_client(registry, generate_key()).create_agent("Agent", None, "ops@agent.example")["agent"]["id"]
    assert store.db.one("SELECT contact FROM agents WHERE id = ?", (aid,))["contact"].startswith(SEALED)
    assert admin.trust_agent(store, aid)["contact"] == "ops@agent.example"
    assert "contact" not in registry["http"].get(f"/v1/agents/{aid}").json()


def test_a_contact_must_be_text(registry):
    from grantstamp.crypto import public_jwk
    for bad in (5, ["a"], {"a": 1}, True):
        r = registry["http"].post("/v1/owners", json={"name": "X", "contact": bad, "jwk": public_jwk(generate_key())})
        assert r.status_code == 400, bad


def test_a_stored_copy_of_the_registry_key_is_named_at_start_and_can_be_dropped(tmp_path, monkeypatch, caplog):
    from grantstamp.cli import main
    from grantstamp.crypto import private_key_to_pem
    db_url = f"sqlite:///{tmp_path}/r.db"
    base = dict(db_url=db_url, public_url="http://testserver", require_identity=False)
    store = create_app(Settings(**base, dev=True)).state.store                  # first started without the setting
    pem = store.meta_get("registry_key_pem")
    caplog.clear()
    create_app(Settings(**base, registry_key_pem=pem))                         # then given it
    assert "also holds the registry key" in caplog.text
    monkeypatch.setenv("GRANTSTAMP_DB", db_url)
    monkeypatch.delenv("GRANTSTAMP_REGISTRY_KEY", raising=False)
    with pytest.raises(SystemExit, match="GRANTSTAMP_REGISTRY_KEY"):
        main(["admin", "drop-stored-key"])
    monkeypatch.setenv("GRANTSTAMP_REGISTRY_KEY", pem)
    main(["admin", "drop-stored-key"])
    assert store.meta_get("registry_key_pem") is None
    caplog.clear()
    create_app(Settings(**base, registry_key_pem=pem))
    assert "holds" not in caplog.text and "kept in the database" not in caplog.text
    from grantstamp_server.store import NoRegistryKey
    with pytest.raises(NoRegistryKey):                                         # and without it, it stops
        create_app(Settings(**base))
    assert store.meta_get("registry_key_pem") is None                          # without making a key of its own


def test_a_registry_started_with_another_key_stops_before_it_seals_anything(tmp_path):
    from grantstamp.crypto import private_key_to_pem
    db_url = f"sqlite:///{tmp_path}/r.db"
    create_app(Settings(db_url=db_url, public_url="http://testserver", dev=True, require_identity=False))
    other = private_key_to_pem(generate_key()).decode()
    with pytest.raises(SealError):
        create_app(Settings(db_url=db_url, public_url="http://testserver", dev=True, require_identity=False,
                            registry_key_pem=other))


def test_operator_commands_open_what_the_registry_sealed(tmp_path, monkeypatch, capsys):
    """Operator commands run apart from the web service. They take the registry key from the same settings, and
    never make a key of their own: one made there would seal what the registry cannot open."""
    from grantstamp.cli import main
    from grantstamp.crypto import public_jwk, private_key_to_pem
    pem = private_key_to_pem(generate_key()).decode()
    db_url = f"sqlite:///{tmp_path}/r.db"
    store = create_app(Settings(db_url=db_url, public_url="http://testserver", dev=True, require_identity=False,
                                registry_key_pem=pem)).state.store
    oid = store.create_owner("Starfall", "legal@starfall.example", None, public_jwk(generate_key()))["id"]
    monkeypatch.setenv("GRANTSTAMP_DB", db_url)
    monkeypatch.delenv("GRANTSTAMP_REGISTRY_KEY", raising=False)
    for cmd in (["admin", "stats"], ["admin", "owner-edit", oid, "--contact", "x@example.org"]):
        with pytest.raises(SystemExit, match="GRANTSTAMP_REGISTRY_KEY"):
            main(cmd)
    assert store.meta_get("registry_key_pem") is None                          # no key made on the way
    monkeypatch.setenv("GRANTSTAMP_REGISTRY_KEY", private_key_to_pem(generate_key()).decode())
    with pytest.raises(SystemExit, match="another registry key"):
        main(["admin", "export-owner", oid])
    monkeypatch.setenv("GRANTSTAMP_REGISTRY_KEY", pem)
    capsys.readouterr()
    main(["admin", "export-owner", oid])
    assert "legal@starfall.example" in capsys.readouterr().out
    main(["admin", "owner-edit", oid, "--contact", "new-legal@starfall.example"])
    assert store.owner(oid)["contact"] == "new-legal@starfall.example"         # the registry opens it


def test_the_operator_changes_a_private_contact_sealed(registry, owner):
    from grantstamp_server import admin
    store = registry["app"].state.store
    admin.edit_owner(store, owner["id"], contact="new-legal@starfall.example")
    raw = store.db.one("SELECT contact FROM owners WHERE id = ?", (owner["id"],))["contact"]
    assert raw.startswith(SEALED) and store.owner(owner["id"])["contact"] == "new-legal@starfall.example"
    assert not [e for e in store.log_entries(0, 1000) if e["kind"] == "owner.updated"]   # never logged


def test_at_rest_keys_come_from_the_registry_key_alone():
    k = generate_key()
    a, b = AtRest(k), AtRest(k)
    v = a.seal("x@example.org", field="contact", row="owner_1")
    assert v != a.seal("x@example.org", field="contact", row="owner_1")       # a fresh nonce each time
    assert b.open(v, field="contact", row="owner_1") == "x@example.org"
    assert a.index("s", field="linkedin") == b.index("s", field="linkedin") != a.index("s", field="attested")
    assert a.open("plain, kept before sealing", field="contact", row="r") == "plain, kept before sealing"
    assert a.seal(None, field="contact", row="r") is None and a.seal("", field="contact", row="r") == ""
    with pytest.raises(SealError):
        AtRest(generate_key()).open(v, field="contact", row="owner_1")
