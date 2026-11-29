import re
import shlex
from pathlib import Path

import click
from click.testing import CliRunner

from bccm import __version__
from bccm.cli import main

ROOT = Path(__file__).resolve().parents[1]
RUNBOOK = ROOT / "docs" / "aws-runbook.md"


def _text() -> str:
    return RUNBOOK.read_text(encoding="utf-8")


def test_version_is_0_2_0():
    assert __version__ == "0.2.0"
    assert 'version = "0.2.0"' in (ROOT / "pyproject.toml").read_text()
    assert re.search(r"^## 0\.2\.0 — 2026-11-29$", (ROOT / "CHANGELOG.md").read_text(), re.M)


def test_runbook_mentions_redacted_only_and_signature_check():
    t = _text()
    assert "--redacted" in t and "release verify" in t
    assert "redacted outputs only" in t.lower()


def test_runbook_states_required_caveats():
    t = _text().lower()
    for needle in [
        "nat gateway",
        "us-east-1",
        "unverified copy",
        "has not been built in ci",
        "scheduled commercial bank",
        "provisional",
        "compliance posture portal",
        "evidence.jsonl",
    ]:
        assert needle in t, needle


def test_no_forbidden_wording():
    for f in [RUNBOOK, ROOT / "README.md", ROOT / "CHANGELOG.md"]:
        t = f.read_text(encoding="utf-8").lower()
        assert "is compliant" not in t and "ensures compliance" not in t, f


def _bccm_commands() -> list[str]:
    cmds = []
    for block in re.findall(r"```[a-z]*\n(.*?)```", _text(), re.S):
        joined = block.replace("\\\n", " ")
        for line in joined.splitlines():
            line = line.strip()
            if line.startswith("bccm "):
                cmds.append(line)
    return cmds


def test_every_runbook_command_exists_with_its_options():
    cmds = _bccm_commands()
    assert len(cmds) >= 6
    for line in cmds:
        argv = shlex.split(line.split("#")[0])[1:]
        group, path = main, []
        while argv and isinstance(group, click.Group):
            tok = argv[0]
            if tok.startswith("-"):
                argv = argv[1:]
                continue
            assert tok in group.commands, f"{line}: unknown subcommand {tok}"
            group = group.commands[tok]
            path.append(tok)
            argv = argv[1:]
        assert path, line
        assert not isinstance(group, click.Group), f"{line}: incomplete subcommand path"
        known = {o for p in group.params for o in getattr(p, "opts", [])}
        for tok in argv:
            if tok.startswith("-"):
                assert tok.split("=")[0] in known, f"{line}: unknown option {tok}"
        out = CliRunner().invoke(main, [*path, "--help"]).output
        assert "Usage" in out
