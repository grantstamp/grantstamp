# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Grantstamp Authors
"""The registry keeps less (0.7): no file paths, and private owner data sealed at rest with a key from the
registry key, so a copy of the database alone does not hold them."""

import zipfile

import pytest

from conftest import make_client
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
    monkeypatch.setattr(client_mod, "registration_bundle", lambda bundle: bundle)   # a client before 0.7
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
    # what a registry before 0.7 kept: paths, and private data as plain text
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
