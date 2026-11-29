import hashlib
import shutil
import stat
import tarfile
from pathlib import Path

import pytest
from bccm import release as rel
from click.testing import CliRunner

from bccm import __version__
from bccm.cli import main
from bccm.release import build_release, keygen, sign_release, verify_release

MINI = Path(__file__).parent / "fixtures" / "mini_repo"


@pytest.fixture
def repo(tmp_path):
    dst = tmp_path / "repo"
    shutil.copytree(MINI, dst)
    (dst / "CHANGELOG.md").write_text(f"# Changelog\n\n## {__version__} - 2026-01-01\n- Notes here.\n\n## 0.0.1\n- old\n")
    (dst / "pyproject.toml").write_text("[project]\nname='x'\n")
    (dst / "README.md").write_text("readme\n")
    for d in ["src", "schemas", "registers", "controls", "overlays", "mappings", "checks", "deploy",
              "profiles/examples", "portal/samples", "docs"]:
        (dst / d).mkdir(parents=True, exist_ok=True)
        (dst / d / "keep.txt").write_text("x\n") if not any((dst / d).iterdir()) else None
    for f in ["portal/template.html", "portal/logic.js", "portal/build.py", "docs/change-watch.md", "Dockerfile"]:
        (dst / f).parent.mkdir(parents=True, exist_ok=True)
        if not (dst / f).exists():
            (dst / f).write_text("x\n")
    (dst / "tests").mkdir()
    (dst / "tests" / "t.py").write_text("x")
    return dst


def _sha(p):
    return hashlib.sha256(Path(p).read_bytes()).hexdigest()


def test_build_is_deterministic(repo, tmp_path):
    a = build_release(repo, tmp_path / "a")
    b = build_release(repo, tmp_path / "b")
    assert _sha(a) == _sha(b)
    with tarfile.open(a) as t:
        members = t.getmembers()
    assert [m.name for m in members] == sorted(m.name for m in members)
    assert all(m.mtime == 0 and m.uid == 0 and m.gid == 0 and m.uname == "" for m in members)
    assert not any(m.name.startswith("tests") for m in members)
    notes = (tmp_path / "a" / "RELEASE_NOTES.md").read_text()
    assert "Notes here." in notes and "old" not in notes
    sums = (tmp_path / "a" / "SHA256SUMS").read_text()
    assert f"{_sha(a)}  {a.name}" in sums and "RELEASE_NOTES.md" in sums


def test_sign_and_verify(repo, tmp_path):
    out = tmp_path / "o"
    build_release(repo, out)
    keygen(tmp_path / "k.key", tmp_path / "k.pub")
    assert stat.S_IMODE((tmp_path / "k.key").stat().st_mode) == 0o600
    sign_release(out, tmp_path / "k.key")
    verify_release(out, tmp_path / "k.pub")


def test_tampered_archive_fails_verify(repo, tmp_path):
    out = tmp_path / "o"
    archive = build_release(repo, out)
    keygen(tmp_path / "k.key", tmp_path / "k.pub")
    sign_release(out, tmp_path / "k.key")
    archive.write_bytes(archive.read_bytes() + b"x")
    with pytest.raises(ValueError, match="hash mismatch"):
        verify_release(out, tmp_path / "k.pub")


def test_wrong_key_fails_verify(repo, tmp_path):
    out = tmp_path / "o"
    build_release(repo, out)
    keygen(tmp_path / "k.key", tmp_path / "k.pub")
    keygen(tmp_path / "j.key", tmp_path / "j.pub")
    sign_release(out, tmp_path / "k.key")
    with pytest.raises(ValueError, match="signature"):
        verify_release(out, tmp_path / "j.pub")


def test_build_refuses_invalid_repo(repo, tmp_path):
    ctl = next((repo / "controls").rglob("*.yaml"))
    ctl.write_text(ctl.read_text().replace("RBI-OUT-01", "RBI-OUT-98"))
    with pytest.raises(ValueError):
        build_release(repo, tmp_path / "o")


def test_build_fails_without_changelog_section(repo, tmp_path):
    (repo / "CHANGELOG.md").write_text("# Changelog\n\n## 9.9.9\n- x\n")
    with pytest.raises(ValueError, match="CHANGELOG"):
        build_release(repo, tmp_path / "o")


def test_cli_roundtrip(repo, tmp_path):
    r = CliRunner()
    out, k, p = tmp_path / "o", tmp_path / "k.key", tmp_path / "k.pub"
    assert r.invoke(main, ["--repo", str(repo), "release", "build", "-o", str(out)]).exit_code == 0
    assert r.invoke(main, ["release", "keygen", "--private", str(k), "--public", str(p)]).exit_code == 0
    assert r.invoke(main, ["release", "sign", str(out), "--key", str(k)]).exit_code == 0
    assert r.invoke(main, ["release", "verify", str(out), "--pubkey", str(p)]).exit_code == 0
    (out / "RELEASE_NOTES.md").write_text("tampered")
    assert r.invoke(main, ["release", "verify", str(out), "--pubkey", str(p)]).exit_code == 1


@pytest.fixture
def signed(repo, tmp_path):
    out = tmp_path / "o"
    archive = build_release(repo, out)
    keygen(tmp_path / "k.key", tmp_path / "k.pub")
    return out, archive, tmp_path / "k.key", tmp_path / "k.pub"


def _resign(signed, text):
    out, _, key, pub = signed
    (out / "SHA256SUMS").write_text(text)
    sign_release(out, key)
    with pytest.raises(ValueError):
        verify_release(out, pub)


def test_empty_manifest(signed):
    _resign(signed, "")


def test_manifest_without_archive(signed):
    out = signed[0]
    n = out / "RELEASE_NOTES.md"
    _resign(signed, f"{_sha(n)}  RELEASE_NOTES.md\n")


def test_traversal_name(signed):
    out, archive = signed[0], signed[1]
    n = out / "RELEASE_NOTES.md"
    _resign(signed, f"{_sha(archive)}  {archive.name}\n{_sha(n)}  ../x\n")


def test_duplicate_entry(signed):
    out, archive = signed[0], signed[1]
    n = out / "RELEASE_NOTES.md"
    line = f"{_sha(archive)}  {archive.name}\n"
    _resign(signed, line + line + f"{_sha(n)}  RELEASE_NOTES.md\n")


def test_malformed_line(signed):
    out, archive = signed[0], signed[1]
    n = out / "RELEASE_NOTES.md"
    _resign(signed, f"{_sha(archive)} {archive.name}\n{_sha(n)}  RELEASE_NOTES.md\n")


def test_listed_file_missing(signed):
    out, archive, key, pub = signed
    sign_release(out, key)
    (out / "RELEASE_NOTES.md").unlink()
    with pytest.raises(ValueError):
        verify_release(out, pub)


def test_sums_edited_after_signing(signed):
    out, archive, key, pub = signed
    sign_release(out, key)
    s = out / "SHA256SUMS"
    s.write_text(s.read_text() + "\n")
    with pytest.raises(ValueError, match="signature"):
        verify_release(out, pub)


def test_truncated_sig(signed):
    out, archive, key, pub = signed
    sig = sign_release(out, key)
    sig.write_bytes(sig.read_bytes()[:10])
    with pytest.raises(ValueError):
        verify_release(out, pub)


def test_non_ed25519_public_key(signed):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    out, archive, key, pub = signed
    sign_release(out, key)
    rsa_pub = rsa.generate_private_key(65537, 2048).public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    pub.write_bytes(rsa_pub)
    with pytest.raises(ValueError):
        verify_release(out, pub)


def test_symlink_in_repo_rejected(repo, tmp_path):
    secret = tmp_path / "secret.txt"
    secret.write_text("s")
    (repo / "schemas" / "link.txt").symlink_to(secret)
    with pytest.raises(ValueError, match="link.txt"):
        build_release(repo, tmp_path / "o")


def test_symlinked_toplevel_rejected(repo, tmp_path):
    (repo / "Dockerfile").unlink()
    (repo / "Dockerfile").symlink_to(tmp_path / "x")
    with pytest.raises(ValueError, match="Dockerfile"):
        build_release(repo, tmp_path / "o")


def test_missing_include_path_rejected(repo, tmp_path):
    (repo / "Dockerfile").unlink()
    with pytest.raises(ValueError, match="Dockerfile"):
        build_release(repo, tmp_path / "o")


def test_keygen_refuses_to_overwrite_private_key(tmp_path):
    k, p = tmp_path / "k.key", tmp_path / "k.pub"
    keygen(k, p)
    before = k.read_bytes()
    with pytest.raises(ValueError, match="already exists"):
        keygen(k, tmp_path / "other.pub")
    assert k.read_bytes() == before
    r = CliRunner().invoke(main, ["release", "keygen", "--private", str(k), "--public", str(p)])
    assert r.exit_code == 1 and "already exists" in r.output
    assert k.read_bytes() == before
