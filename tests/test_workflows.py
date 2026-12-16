# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Grantstamp Authors
"""The jobs that hold a token, a key or a publishing credential install only what is pinned by hash, and keep
the token away from everything but the steps that push. A plain check of the files, so it runs anywhere."""

import os
import re
import shutil
import subprocess
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
FLOWS = sorted((ROOT / ".github" / "workflows").glob("*.yml"))
TESTS_ONLY = {"ci.yml"}           # runs the tests: no secrets, nothing written
CLOCKED = {"cosign.yml": "cosign", "pages.yml": "build"}   # the timer starts these. GitHub's schedule is the backup.


def commands(flow: Path) -> list[str]:
    """The shell lines of a workflow, with lines continued by a backslash joined into one."""
    out, cur = [], ""
    for line in flow.read_text().splitlines():
        if line.strip().startswith("#"):
            continue
        cur += line.rstrip("\\") + " " if line.rstrip().endswith("\\") else line
        if not line.rstrip().endswith("\\"):
            out.append(cur)
            cur = ""
    return out + ([cur] if cur else [])


def test_every_install_is_pinned_by_hash():
    for flow in FLOWS:
        if flow.name in TESTS_ONLY:
            continue
        for line in commands(flow):
            for install in re.findall(r"pip install[^;&|]*", line):
                assert "--require-hashes" in install and "--only-binary :all:" in install, (flow.name, install)
                rest = re.sub(r"(-r|--requirement) \.github/[a-z-]+-requirements\.txt|--?[a-z-]+(?: :all:)?|pip install",
                              "", install)
                assert not rest.strip(), (flow.name, "installs something not in a pinned list:", rest.strip())


PINNED = r"^[A-Za-z0-9_.-]+==[0-9][^ ]* (--hash=sha256:[0-9a-f]{64} ?)+$"
KIT = ROOT / "integrations" / "join"


def test_the_pinned_lists_pin_every_line():
    lists = sorted((ROOT / ".github").glob("*-requirements.txt"))
    assert {p.name for p in lists} >= {"tools-requirements.txt", "anchor-requirements.txt", "build-requirements.txt",
                                       "site-requirements.txt"}
    for p in lists + [KIT / "requirements.txt"]:
        for line in p.read_text().splitlines():
            if line.strip() and not line.startswith("#"):
                assert re.match(PINNED, line), (p.name, line)


# Where each library a grantstamp module may import comes from, by the name it is imported under
DISTRIBUTIONS = {"httpx": "httpx", "cryptography": "cryptography", "rbcl": "rbcl", "numpy": "numpy", "mcp": "mcp",
                 "asn1crypto": "asn1crypto", "mscerts": "mscerts", "PIL": "pillow"}


def _imported_on_import(mod):
    """What a grantstamp module imports as it is itself imported: its top-level imports, leaving out the optional
    ones in try blocks and those under TYPE_CHECKING. Yields ("own", module) or ("lib", top-level name)."""
    import ast
    src = ROOT / "src" / "grantstamp"
    parts = mod.split(".")
    path, package = src.joinpath(*parts).with_suffix(".py"), parts[:-1]
    if not path.exists():
        path, package = src.joinpath(*parts, "__init__.py"), parts
    for node in ast.parse(path.read_text()).body:
        if isinstance(node, ast.Import):
            for alias in node.names:
                top = alias.name.split(".")[0]
                yield ("own", alias.name.split(".", 1)[1]) if top == "grantstamp" else ("lib", top)
        elif isinstance(node, ast.ImportFrom):
            if node.level == 0:
                top = node.module.split(".")[0]
                yield ("own", node.module.split(".", 1)[1]) if top == "grantstamp" else ("lib", top)
                continue
            base = package[:len(package) - (node.level - 1)]
            if node.module:
                yield ("own", ".".join(base + node.module.split(".")))
            else:
                for alias in node.names:
                    name = ".".join(base + [alias.name])
                    if src.joinpath(*name.split(".")).with_suffix(".py").exists() or src.joinpath(*name.split(".")).is_dir():
                        yield ("own", name)


def test_the_pinned_tools_cover_what_the_mirror_imports():
    """The pages job runs grantstamp mirror from the checkout, with only tools-requirements.txt installed. In 0.7 the
    mirror began copying the check map, whose blinding needs rbcl. The job then failed after writing the records and
    before the checkpoint, so grantstamp.io/registry lost its checkpoint while every run still passed. Every library
    that the command, the mirror and the check map import is pinned there."""
    import sys
    pinned = {line.split("==")[0].lower() for line in (ROOT / ".github" / "tools-requirements.txt").read_text().splitlines()
              if line.strip() and not line.startswith("#")}
    seen, todo, libs = set(), ["__main__", "cli", "mirror", "checkmap"], set()
    while todo:
        mod = todo.pop()
        if mod in seen:
            continue
        seen.add(mod)
        for kind, name in _imported_on_import(mod):
            if kind == "own":
                todo.append(name)
            elif name not in sys.stdlib_module_names:
                libs.add(name)
    assert {"checkmap", "oprf"} <= seen                # the check map, and the blinding it reads, are covered
    for lib in sorted(libs):
        assert lib in DISTRIBUTIONS, f"{lib}: add where it comes from to DISTRIBUTIONS"
        assert DISTRIBUTIONS[lib] in pinned, f"the mirror imports {lib}, but .github/tools-requirements.txt does not pin it"
    assert "barriers" in pinned                        # what rbcl needs, or pip refuses the list


def test_every_workflow_file_reads_as_yaml():
    """GitHub refuses a file it cannot read, and then nothing runs. A colon and a space in a plain line is enough."""
    import yaml

    for flow in FLOWS + sorted(KIT.glob("*.yml")):
        doc = yaml.safe_load(flow.read_text())
        assert isinstance(doc, dict) and doc.get("jobs") and (True in doc or "on" in doc), flow.name   # YAML reads "on" as True


def test_a_fork_of_the_kit_runs_only_what_its_owner_pinned():
    """What others run. The project must not be able to change it by publishing a release."""
    pinned = [line for line in (KIT / "requirements.txt").read_text().splitlines() if line.startswith("grantstamp==")]
    assert len(pinned) == 1, pinned
    for name in ("witness.yml", "mirror.yml"):
        lines = commands(KIT / name)
        installs = [(i, x) for i, line in enumerate(lines) for x in re.findall(r"pip install[^;&|]*", line)]
        assert installs, name
        for at, install in installs:
            assert install.split() == "pip install -q --require-hashes --only-binary :all: -r requirements.txt".split(), (name, install)
            assert any("uses: actions/checkout" in line for line in lines[:at]), (name, "the list is read before the checkout")
        import yaml

        steps = [s for job in yaml.safe_load((KIT / name).read_text())["jobs"].values() for s in job["steps"]]
        runs = [s["run"].strip() for s in steps if "pip install" in s.get("run", "")]
        assert runs == ["pip install -q --require-hashes --only-binary :all: -r requirements.txt"], (name, runs)


def test_the_tests_job_holds_nothing_to_steal():
    text = (ROOT / ".github" / "workflows" / "ci.yml").read_text()
    assert "secrets." not in text and "write" not in text.split("jobs:")[0]


def test_a_job_that_pushes_gives_its_token_only_to_the_push():
    pushing = [f for f in FLOWS if any("git push" in line for line in commands(f))]
    assert {f.name for f in pushing} >= {"cosign.yml", "witness.yml"}
    for flow in pushing:
        text = flow.read_text()
        assert text.count("uses: actions/checkout") == text.count("persist-credentials: false"), flow.name
        for line in commands(flow):
            if "git push" in line:
                assert "x-access-token:${GH_TOKEN}" in line, (flow.name, line.strip())


def job(flow: Path, name: str) -> list[str]:
    """The lines of one job, from its name to the next job."""
    lines = flow.read_text().splitlines()
    start = lines.index(f"  {name}:")
    end = next((i for i in range(start + 1, len(lines)) if re.match(r"^  [a-z][a-z0-9_-]*:\s*$", lines[i])), len(lines))
    return lines[start:end]


def clock_script(flow: Path) -> str:
    """The shell script of the clock job, as GitHub hands it to bash."""
    lines = job(flow, "clock")
    run = next(i for i, line in enumerate(lines) if line.strip() == "run: |")
    indent = len(lines[run]) - len(lines[run].lstrip()) + 2
    body = []
    for line in lines[run + 1:]:
        if line.strip() and len(line) - len(line.lstrip()) < indent:
            break
        body.append(line[indent:])
    return "\n".join(body).strip() + "\n"


def test_the_backup_clock_holds_a_token_that_can_only_read_actions():
    for name in CLOCKED:
        lines = job(ROOT / ".github" / "workflows" / name, "clock")
        perms = lines.index("    permissions:")
        granted = []
        for line in lines[perms + 1:]:
            if not line.startswith("      "):
                break
            granted.append(line.strip())
        assert granted == ["actions: read"], (name, granted)
        text = "\n".join(lines)
        for banned in ("secrets.", "uses:", "pip install", "git push"):
            assert banned not in text, (name, banned)


def test_the_work_waits_for_the_clock():
    for name, first in CLOCKED.items():
        lines = [line.strip() for line in job(ROOT / ".github" / "workflows" / name, first)]
        assert "needs: clock" in lines and "if: needs.clock.outputs.due == 'true'" in lines, name
    assert "needs: cosign" in [line.strip() for line in job(ROOT / ".github" / "workflows" / "cosign.yml", "anchor")]
    assert "needs: build" in [line.strip() for line in job(ROOT / ".github" / "workflows" / "pages.yml", "publish")]


def test_both_clocks_follow_one_rule_on_one_tick():
    flows = [ROOT / ".github" / "workflows" / name for name in CLOCKED]
    assert len({clock_script(f) for f in flows}) == 1
    for f in flows:   # each asks about its own runs
        assert f"actions/workflows/{f.name}/runs?event=workflow_dispatch&per_page=1" in f.read_text(), f.name
    assert {tuple(re.findall(r'- cron: "([^"]+)"', f.read_text())) for f in flows} == {("*/30 * * * *",)}


def _gnu_date() -> bool:
    return shutil.which("bash") is not None and subprocess.run(
        ["date", "-d", "2026-01-01T00:00:00Z", "+%s"], capture_output=True).returncode == 0


@pytest.mark.skipif(not _gnu_date(), reason="needs bash and GNU date, as on GitHub's runners")
def test_a_scheduled_run_steps_aside_only_while_the_timer_works(tmp_path):
    script = tmp_path / "clock.sh"
    script.write_text(clock_script(ROOT / ".github" / "workflows" / "cosign.yml"))
    stub = tmp_path / "bin"
    stub.mkdir()
    (stub / "gh").write_text('#!/bin/sh\necho "$*" >> "$GH_CALLS"\n[ "$GH_FAIL" = 1 ] && exit 1\n'
                             'printf "%s\\n" "$GH_ANSWER"\n')
    # The clock reads ten past midnight. There an empty answer, read as a date, would look like a recent run.
    (stub / "date").write_text(f'#!/bin/sh\nif [ "$#" = 1 ] && [ "$1" = "+%s" ]; then echo "$NOW"; exit 0; fi\n'
                               f'exec {shutil.which("date")} "$@"\n')
    for tool in ("gh", "date"):
        (stub / tool).chmod(0o755)
    now = int(datetime.now(timezone.utc).replace(hour=0, minute=10, second=0, microsecond=0).timestamp())
    runs = "repos/o/r/actions/workflows/cosign.yml/runs?event=workflow_dispatch&per_page=1"

    def ago(minutes: int) -> str:
        return datetime.fromtimestamp(now - 60 * minutes, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    def due(event: str, answer: str = "", fail: bool = False) -> tuple[bool, str]:
        out, calls = tmp_path / "out", tmp_path / "calls"
        out.write_text("")
        calls.write_text("")
        env = {**os.environ, "PATH": f"{stub}{os.pathsep}{os.environ['PATH']}", "TZ": "UTC", "NOW": str(now),
               "EVENT": event, "RUNS": runs, "GITHUB_OUTPUT": str(out), "GH_CALLS": str(calls), "GH_ANSWER": answer,
               "GH_FAIL": "1" if fail else "0", "GH_TOKEN": "not-a-token"}
        subprocess.run(["bash", "--noprofile", "--norc", "-eo", "pipefail", str(script)], env=env, check=True,
                       capture_output=True)
        written = out.read_text().split()
        assert written and written[-1] in ("due=true", "due=false"), written
        return written[-1] == "due=true", calls.read_text()

    # a run the timer started, or a push, always does the work, without asking anything
    assert due("workflow_dispatch") == (True, "")
    assert due("push") == (True, "")
    # a scheduled run while the timer works: it steps aside
    works, asked = due("schedule", ago(10))
    assert not works and asked.startswith(f"api {runs} ")
    assert due("schedule", ago(40))[0] is False
    # the timer has gone quiet, or nothing can be told: the backup does the work
    assert due("schedule", ago(50))[0] is True
    assert due("schedule", "")[0] is True              # no run from the timer yet
    assert due("schedule", fail=True)[0] is True       # GitHub did not answer
    assert due("schedule", "not a time")[0] is True    # an answer that is not a time


def step_script(flow: Path, name: str) -> str:
    """The shell script of the step with this name, as GitHub hands it to bash."""
    lines = flow.read_text().splitlines()
    at = next(i for i, line in enumerate(lines) if line.strip() == f"- name: {name}")
    run = next(i for i in range(at + 1, len(lines)) if lines[i].strip() == "run: |")
    indent = len(lines[run]) - len(lines[run].lstrip()) + 2
    body = []
    for line in lines[run + 1:]:
        if line.strip() and len(line) - len(line.lstrip()) < indent:
            break
        body.append(line[indent:])
    return "\n".join(body).strip() + "\n"


def _stubs(tmp_path: Path) -> Path:
    """gh, curl and sleep that only say what they were asked, and a clock that reads $NOW."""
    stub = tmp_path / "bin"
    stub.mkdir(exist_ok=True)
    (stub / "gh").write_text('#!/bin/sh\necho "$*" >> "$GH_CALLS"\n[ "$GH_FAIL" = 1 ] && exit 1\n'
                             'printf "%s\\n" "$GH_ANSWER"\n')
    (stub / "curl").write_text('#!/bin/sh\necho "$*" >> "$CURL_CALLS"\n[ "$CURL_FAIL" = 1 ] && exit 22\n'
                               'printf "%s" "$CURL_ANSWER"\n')
    (stub / "sleep").write_text('#!/bin/sh\necho "$1" >> "$SLEPT"\n')
    (stub / "date").write_text(f'#!/bin/sh\nif [ "$#" = 1 ] && [ "$1" = "+%s" ]; then echo "$NOW"; exit 0; fi\n'
                               f'exec {shutil.which("date")} "$@"\n')
    for tool in ("gh", "curl", "sleep", "date"):
        (stub / tool).chmod(0o755)
    return stub


@pytest.mark.skipif(not _gnu_date() or shutil.which("jq") is None, reason="needs bash, GNU date and jq, as on GitHub's runners")
def test_while_the_registry_rests_a_backup_run_waits_and_a_late_run_leaves_the_work_to_the_next_tick(tmp_path):
    stub = _stubs(tmp_path)
    now = int(datetime.now(timezone.utc).replace(hour=10, minute=7, second=0, microsecond=0).timestamp())
    opens = now + 23 * 60                                          # 10:30
    quiet = datetime.fromtimestamp(now - 3600, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")   # the timer is quiet

    def run(script: str, event: str, answer: str, fail: bool = False) -> tuple[str, str, str]:
        files = {k: tmp_path / k for k in ("out", "gh", "curl", "slept")}
        for f in files.values():
            f.write_text("")
        env = {**os.environ, "PATH": f"{stub}{os.pathsep}{os.environ['PATH']}", "TZ": "UTC", "NOW": str(now),
               "EVENT": event, "RUNS": "repos/o/r/actions/workflows/x.yml/runs", "REGISTRY": "https://registry.example",
               "GITHUB_OUTPUT": str(files["out"]), "GH_CALLS": str(files["gh"]), "GH_ANSWER": quiet, "GH_FAIL": "0",
               "GH_TOKEN": "not-a-token", "CURL_CALLS": str(files["curl"]), "CURL_ANSWER": answer,
               "CURL_FAIL": "1" if fail else "0", "SLEPT": str(files["slept"])}
        path = tmp_path / "script.sh"
        path.write_text(script)
        subprocess.run(["bash", "--noprofile", "--norc", "-eo", "pipefail", str(path)], env=env, check=True,
                       capture_output=True)
        return files["out"].read_text(), files["curl"].read_text(), files["slept"].read_text()

    resting = '{"ok": true, "resting": {"until": %d}}' % opens
    clock = clock_script(ROOT / ".github" / "workflows" / "cosign.yml")
    out, asked, slept = run(clock, "schedule", resting)            # a backup run waits for the opening
    assert out.split()[-1] == "due=true" and slept.split() == [str(opens - now + 10)]
    assert asked.split()[-1] == "https://registry.example/v1/status"
    out, _, slept = run(clock, "workflow_dispatch", resting)       # a run from the timer that came too late
    assert out.split()[-1] == "due=false" and slept == ""
    for answer in ('{"ok": true, "resting": null}', '{"ok": true}', "not json",
                   '{"resting": {"until": %d}}' % (now - 60), '{"resting": {"until": "soon"}}'):
        out, _, slept = run(clock, "workflow_dispatch", answer)    # open, or nothing to go by: the work goes on
        assert out.split()[-1] == "due=true" and slept == "", answer
    out, _, slept = run(clock, "schedule", resting, fail=True)     # the registry did not answer
    assert out.split()[-1] == "due=true" and slept == ""
    out, asked, _ = run(clock, "push", resting)                    # a push does its work and asks nothing
    assert out.split()[-1] == "due=true" and asked == ""

    wait = step_script(ROOT / ".github" / "workflows" / "witness.yml", "Wait while the registry rests")
    assert run(wait, "schedule", resting)[2].split() == [str(opens - now + 10)]
    assert run(wait, "schedule", '{"resting": {"until": %d}}' % (now + 99999))[2].split() == ["1900"]   # at most a tick
    assert run(wait, "schedule", '{"resting": null}')[2] == ""
    assert run(wait, "schedule", resting, fail=True)[2] == ""


def test_the_daily_witness_waits_before_it_reads_the_registry():
    steps = [line.strip() for line in (ROOT / ".github" / "workflows" / "witness.yml").read_text().splitlines()
             if line.strip().startswith("- name:")]
    assert steps.index("- name: Wait while the registry rests") < steps.index("- name: Fetch signed log head")


def _bash(tmp_path: Path, stub: Path, script: str, *, stdout: bool = False, **env: str) -> tuple:
    """Run a step's script as GitHub would, with ${{ }} expressions filled in. Its exit code and its outputs, and
    with stdout=True also what it printed, where GitHub reads warnings."""
    out = tmp_path / "out"
    out.write_text("")
    path = tmp_path / "step.sh"
    path.write_text(re.sub(r"\$\{\{[^}]*\}\}", "https://registry.example", script))
    full = {**os.environ, "PATH": f"{stub}{os.pathsep}{os.environ['PATH']}", "TZ": "UTC", "GITHUB_OUTPUT": str(out),
            "RUNNER_TEMP": str(tmp_path), **env}
    r = subprocess.run(["bash", "--noprofile", "--norc", "-eo", "pipefail", str(path)], env=full, capture_output=True)
    return (r.returncode, out.read_text(), r.stdout.decode()) if stdout else (r.returncode, out.read_text())


@pytest.mark.skipif(not _gnu_date() or shutil.which("jq") is None, reason="needs bash, GNU date and jq, as on GitHub's runners")
def test_a_run_started_by_hand_can_wait_and_no_wait_is_longer_than_a_tick(tmp_path):
    stub = _stubs(tmp_path)
    now = int(datetime.now(timezone.utc).replace(hour=10, minute=7, second=0, microsecond=0).timestamp())
    clock = clock_script(ROOT / ".github" / "workflows" / "cosign.yml")
    for flow in ("cosign.yml", "pages.yml"):
        text = (ROOT / ".github" / "workflows" / flow).read_text()
        assert "WAIT: ${{ inputs.wait || false }}" in text and "type: boolean" in text, flow
    base = {"NOW": str(now), "RUNS": "x", "REGISTRY": "https://registry.example", "GH_CALLS": str(tmp_path / "gh"),
            "GH_ANSWER": "", "GH_FAIL": "0", "GH_TOKEN": "not-a-token", "CURL_CALLS": str(tmp_path / "curl"),
            "CURL_FAIL": "0", "SLEPT": str(tmp_path / "slept")}

    def run(event: str, wait: str, opens: int) -> tuple[str, str]:
        (tmp_path / "slept").write_text("")
        code, out = _bash(tmp_path, stub, clock, EVENT=event, WAIT=wait,
                          CURL_ANSWER='{"resting": {"until": %d}}' % opens, **base)
        assert code == 0
        return out.split()[-1], (tmp_path / "slept").read_text().strip()

    assert run("workflow_dispatch", "true", now + 600) == ("due=true", str(610))     # by hand, with wait
    assert run("workflow_dispatch", "false", now + 600) == ("due=false", "")         # from the timer
    assert run("schedule", "false", now + 99999) == ("due=true", "1900")             # never longer than a tick


def test_a_step_that_finds_the_registry_closed_leaves_its_work_to_the_next_run(tmp_path):
    stub = _stubs(tmp_path)
    (stub / "python").write_text('#!/bin/sh\nexit "$PY_RC"\n')
    (stub / "python").chmod(0o755)
    flow = ROOT / ".github" / "workflows" / "cosign.yml"
    cosign = step_script(flow, "Check and cosign (not handed in yet)")
    submit = step_script(flow, "Hand the cosignature to the registry")
    assert _bash(tmp_path, stub, cosign, PY_RC="75") == (0, "closed=true\n")       # nothing cosigned, nothing saved
    assert _bash(tmp_path, stub, cosign, PY_RC="0") == (0, "")
    assert _bash(tmp_path, stub, cosign, PY_RC="1")[0] == 1                        # a real failure still shows red
    assert _bash(tmp_path, stub, submit, PY_RC="75")[0] == 0
    assert _bash(tmp_path, stub, submit, PY_RC="2")[0] == 2
    lines = [line.strip() for line in flow.read_text().splitlines()]
    for name in ("Save the state when the log grew", "Hand the cosignature to the registry"):
        at = lines.index(f"- name: {name}")
        assert lines[at + 1] == "if: steps.cosign.outputs.closed != 'true'", name
    anchor = step_script(flow, "Anchor the log to Bitcoin, at most once an hour")
    assert 'python -m grantstamp anchor "$registry" --dir .anchors --policy "$policy" || rc=$?' in anchor
    assert re.search(r'if \[ "\$rc" -eq 75 \]; then echo "::warning::[^"]+"; exit 0; fi', anchor)
    for script in (cosign, submit):                                  # a skipped step shows, so stale work is seen
        assert "::warning::The registry was resting." in script
    feed = step_script(flow, "Hand the registry new Bitcoin headers")     # never fails the witness, but shows
    assert 'python -m grantstamp bitcoin feed "${{' in feed
    said = {rc: _bash(tmp_path, stub, feed, stdout=True, PY_RC=rc) for rc in ("0", "1", "75")}
    assert all(r[0] == 0 for r in said.values())
    assert "::warning::" not in said["0"][2]
    assert "::warning::No Bitcoin headers were handed in." in said["1"][2]
    assert "::warning::The registry was resting." in said["75"][2] and "No Bitcoin headers" not in said["75"][2]
    at = lines.index("- name: Hand the registry new Bitcoin headers")      # it runs even after a failed witness step
    assert lines[at + 1].startswith("if: ${{ !cancelled() && steps.cosign.outputs.closed != 'true' }}")
    kit = ROOT / "integrations" / "join" / "witness.yml"             # what others run: the same handling
    (stub / "grantstamp").write_text('#!/bin/sh\nexit "$PY_RC"\n')
    (stub / "grantstamp").chmod(0o755)
    k_cosign = step_script(kit, "Check and cosign (not handed in yet)")
    k_submit = step_script(kit, "Hand the cosignature to the registry")
    assert _bash(tmp_path, stub, k_cosign, PY_RC="75") == (0, "closed=true\n")
    assert _bash(tmp_path, stub, k_cosign, PY_RC="1")[0] == 1
    assert _bash(tmp_path, stub, k_submit, PY_RC="75")[0] == 0
    kit_lines = [line.strip() for line in kit.read_text().splitlines()]
    for name in ("Save the state when the log grew", "Hand the cosignature to the registry"):
        at = kit_lines.index(f"- name: {name}")
        assert kit_lines[at + 1] == "if: steps.cosign.outputs.closed != 'true'", name


def _age_check(tmp_path, cosigned_at: list[float]) -> subprocess.CompletedProcess:
    """Run the mirror kit's own age check on a checkpoint whose cosignatures carry these times."""
    import base64
    import yaml

    steps = yaml.safe_load((KIT / "mirror.yml").read_text())["jobs"]["copy"]["steps"]
    script = next(s["run"] for s in steps if s.get("name") == "Fail when the copy is old")
    lines = ["registry.example/log", "139", base64.b64encode(bytes(32)).decode(), ""]
    lines.append("\u2014 registry.example/log " + base64.b64encode(bytes(68)).decode())   # the log's own signature
    for i, t in enumerate(cosigned_at):
        raw = bytes(4) + int(t).to_bytes(8, "big") + bytes(64)
        lines.append(f"\u2014 witness{i}.example/w " + base64.b64encode(raw).decode())
    (tmp_path / "site").mkdir(parents=True)
    (tmp_path / "site" / "checkpoint").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return subprocess.run(["bash", "-e", "-c", script], cwd=tmp_path, capture_output=True, text=True)


def test_a_mirror_whose_copy_falls_behind_fails_and_says_so(tmp_path):
    """Until 0.6.9, mirror jobs that could not read the registry published their old copy again and stayed green
    for two days. The kit now fails once the newest cosignature in its copy is more than six hours old."""
    import time

    now = time.time()
    fresh = _age_check(tmp_path / "a", [now - 7 * 3600, now - 1200])
    assert fresh.returncode == 0 and "0.3 hours old" in fresh.stdout
    old = _age_check(tmp_path / "b", [now - 7 * 3600])
    assert old.returncode == 1 and "::error::This copy has fallen behind" in old.stdout
    assert _age_check(tmp_path / "c", []).returncode == 1      # no cosignature at all
    copy = next(s["run"] for s in __import__("yaml").safe_load((KIT / "mirror.yml").read_text())["jobs"]["copy"]["steps"]
                if s.get("name") == "Copy and check")
    assert "::warning::" in copy and "GITHUB_STEP_SUMMARY" in copy   # a fallback is said, not hidden


def test_only_the_jobs_that_publish_may_write_to_pages():
    """0.7, Section 10: the website's build job, and the mirror kit's copy job, hold only what they need."""
    yaml = pytest.importorskip("yaml")
    for flow in (ROOT / ".github" / "workflows" / "pages.yml", KIT / "mirror.yml"):
        doc = yaml.safe_load(flow.read_text())
        assert doc["permissions"] == {"contents": "read"}, flow.name
        for name, spec in doc["jobs"].items():
            granted = spec.get("permissions", doc["permissions"])
            writes = {k for k, v in granted.items() if v == "write"}
            assert writes == ({"pages", "id-token"} if name == "publish" else set()), (flow.name, name, granted)
        assert "deploy-pages" in json_dump(doc["jobs"]["publish"]) and "deploy-pages" not in json_dump(
            {k: v for k, v in doc["jobs"].items() if k != "publish"})


def json_dump(obj) -> str:
    import json

    return json.dumps(obj)


def test_the_registry_image_installs_only_files_pinned_by_hash_and_they_cover_both_packages():
    """0.7, Section 10. scripts/pin_image.py writes the list. This fails when a dependency changes without it."""
    tomllib = pytest.importorskip("tomllib")
    from packaging.requirements import Requirement
    from packaging.utils import canonicalize_name

    docker = (ROOT / "Dockerfile").read_text()
    assert "--require-hashes --only-binary :all: -r image-requirements.txt" in docker
    assert "--no-deps --no-build-isolation . ./server && pip check" in docker
    assert docker.index("image-requirements.txt") < docker.index("COPY src")   # dependencies first, then the code
    pinned = {}
    for line in (ROOT / "server" / "image-requirements.txt").read_text().splitlines():
        if not line or line.startswith("#"):
            continue
        spec, *hashes = line.split()
        name, version = spec.split("==")
        assert hashes and all(re.fullmatch(r"--hash=sha256:[0-9a-f]{64}", h) for h in hashes), line
        pinned[canonicalize_name(name)] = version
    wanted = []
    for path, extra in ((ROOT / "pyproject.toml", "images"), (ROOT / "server" / "pyproject.toml", "postgres")):
        project = tomllib.loads(path.read_text())["project"]
        wanted += project["dependencies"] + project["optional-dependencies"][extra]
    wanted.append("hatchling>=1.24")
    for dep in wanted:
        req = Requirement(dep)
        if canonicalize_name(req.name) == "grantstamp":
            continue   # from the checkout itself
        name = canonicalize_name(req.name)
        assert name in pinned, f"{req.name} is not pinned: run python scripts/pin_image.py"
        assert req.specifier.contains(pinned[name], prereleases=True), (req, pinned[name])
        for extra in req.extras:   # psycopg[binary], uvicorn[standard]: their extras' packages are pinned too
            assert extra != "binary" or "psycopg-binary" in pinned
