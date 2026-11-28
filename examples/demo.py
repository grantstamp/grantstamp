#!/usr/bin/env python3
"""End-to-end Grantstamp demo, fully local (no network, no accounts).

Story: a studio registers its game build before launch. The build leaks; a
porting project recompiles it with another compiler, strips it and reuses the
assets. An AI agent asked to help with the port checks first and is told no.
The studio's licensed porting partner gets a yes. The studio sees every check,
including someone probing the registry with near-misses.

    pip install -e ".[server]"      # from the repository root
    python examples/demo.py
"""

from __future__ import annotations

import os
import random
import shutil
import subprocess
import sys
import tempfile
import textwrap
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "server" / "src"))

from fastapi.testclient import TestClient  # noqa: E402

from grantstamp.client import Client  # noqa: E402
from grantstamp.crypto import generate_key  # noqa: E402
from grantstamp.fingerprint import REF_CAP, Options, fingerprint  # noqa: E402
from grantstamp_server import admin  # noqa: E402
from grantstamp_server.app import create_app  # noqa: E402
from grantstamp_server.config import Settings  # noqa: E402
from grantstamp.tokens import issue_license  # noqa: E402

GAME_C = ROOT / "examples" / "toygame" / "src" / "game.c"


def say(title: str, body: str = "") -> None:
    print(f"\n== {title}")
    if body:
        print(textwrap.fill(body, 96))


def show(res: dict) -> None:
    v = res["verdict"]
    print(f"   band={v['band']}  decision={v['decision']}  stamp={v.get('stamp')}")
    print(textwrap.fill("   " + v["guidance"], 96, subsequent_indent="   "))


def compile_game(out: Path, cc: list[str], stamp_id: str | None = None) -> Path:
    cmd = cc + ["-o", str(out), str(GAME_C), "-lm"]
    if stamp_id:
        cmd.insert(1, f'-DGRANTSTAMP_STAMP_ID="{stamp_id}"')
    subprocess.run(cmd, check=True)
    return out


def main() -> None:
    cc = shutil.which("gcc") or shutil.which("clang") or shutil.which("cc")
    if not cc:
        sys.exit("this demo needs a C compiler (gcc or clang)")
    other_cc = shutil.which("clang") if "gcc" in cc else shutil.which("gcc")
    work = Path(tempfile.mkdtemp(prefix="grantstamp-demo-"))
    settings = Settings(db_url=f"sqlite:///{work}/registry.db", public_url="http://demo.local", dev=True, require_identity=False)
    http = TestClient(create_app(settings))

    say("1. The studio creates its owner identity",
        "An Ed25519 key pair is the studio's identity. Domain control is normally proven with a DNS TXT record; "
        "here the registry operator verifies it by hand.")
    studio = Client("http://demo.local", generate_key(), http=http)
    oid = studio.create_owner("Starfall Studio", "legal@starfall.example", "https://starfall.example")["owner"]["id"]
    admin.verify_domain(admin.open_store(settings.db_url), oid, "starfall.example", "demo")
    print(f"   owner {oid}, verified domain starfall.example")

    say("2. The studio registers its release build before launch",
        "Fingerprinting runs locally. Only hashes go to the registry. Policy preset 'standard': analysis allowed; "
        "decompiling, modifying, porting, extracting, redistributing and training denied; interoperability "
        "and security research accepted as purposes.")
    release = work / "release"
    (release / "bin").mkdir(parents=True)
    (release / "assets").mkdir()
    compile_game(release / "bin" / "starfall", [cc, "-O2"])
    rnd = random.Random(1)
    for i in range(5):
        (release / "assets" / f"texture_{i}.bin").write_bytes(bytes(rnd.getrandbits(8) for _ in range(120_000)))
    reg = studio.register(fingerprint(release, Options(cap=REF_CAP)), title="Starfall Courier", version="0.9.4",
                          policy={"preset": "standard", "contact": "legal@starfall.example",
                                  "request_url": "https://starfall.example/licensing"})
    stamp = reg["stamp"]["id"]
    print(f"   stamp {stamp}: {reg['stored']['files']} files, {reg['stored']['features']} features; page {reg['page']}")

    say("3. The build leaks and a porting project recompiles it",
        f"Different compiler ({Path(other_cc or cc).name} -O3), symbols stripped, original assets copied.")
    port = work / "port"
    shutil.copytree(release, port)
    compile_game(port / "bin" / "starfall", [other_cc or cc, "-O3"])
    subprocess.run(["strip", str(port / "bin" / "starfall")], check=False)

    say("4. A user asks an AI agent to help port the leaked build; the agent checks first")
    agent = Client("http://demo.local", generate_key(), http=http)
    agent.create_agent("Example coding agent", "https://agent.example")
    res = agent.check(fingerprint(port / "bin" / "starfall"), use="port")
    show(res)

    say("5. The studio's licensed porting partner asks the same agent")
    token = issue_license(studio.key, owner_id=oid, subject="PortCo Ltd", stamps=[stamp], uses=["port", "modify"],
                          days=90, note="PC port contract 2026-11")
    res = agent.check(fingerprint(port / "bin" / "starfall"), use="port", license_tokens=[token])
    show(res)

    say("6. Someone probes the registry with near-miss variants",
        "They keep editing a file and re-checking to find what no longer matches.")
    full = fingerprint(release / "bin" / "starfall")
    e = full["files"][0]
    prober = Client("http://demo.local", generate_key(), http=http)
    prober.create_agent("Unknown tool")
    for i in range(6):
        mixed = sorted(set(e["strings"]["h"][i:i + 12] + [os.urandom(8).hex() for _ in range(50)]))
        prober.check({"files": [{"path": "x", "sha256": f"{i:064x}",
                                 "strings": {"s": 0, "n": len(mixed), "h": mixed}}]}, use="port")

    say("7. The studio reads its alerts (webhooks can push these to Slack or Discord)")
    for a in studio.alerts()["alerts"]:
        d = a["detail"]
        print(f"   {a['kind']:<8} band={d.get('band'):<6} use={d.get('use')} caller={d.get('ptype')}:{d.get('principal')}")

    say("8. The next build carries an embedded notice",
        "Agents that read the binary see a plain-language notice; the marker survives recompiling.")
    marked = compile_game(work / "starfall_marked", [cc, "-O2"], stamp_id=stamp)
    res = agent.check(fingerprint(marked), use="decompile")
    print(f"   embedded markers found: {fingerprint(marked)['files'][0].get('markers')}")
    show(res)

    say("9. Anyone can audit the registry's transparency log")
    print(f"   {Client('http://demo.local', None, http=http).verify_log()}")
    print(f"\nWork files: {work}")


if __name__ == "__main__":
    main()
