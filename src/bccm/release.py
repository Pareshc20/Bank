"""Signed, reproducible release packages (tar.gz + SHA256SUMS + Ed25519 signature)."""
import gzip
import hashlib
import io
import os
import re
import tarfile
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from . import __version__
from .loader import SchemaError, load_repo
from .validate import validate_repo

INCLUDE = [
    "src", "schemas", "registers", "controls", "overlays", "mappings", "checks", "deploy",
    "profiles/examples",
    "portal/template.html", "portal/logic.js", "portal/build.py", "portal/samples",
    "docs/change-watch.md", "Dockerfile", "pyproject.toml", "README.md", "CHANGELOG.md",
]
EXCLUDE_PARTS = {"__pycache__", ".git", ".superpowers", "out", "tests", "dist"}
SUMS, SIG, NOTES = "SHA256SUMS", "SHA256SUMS.sig", "RELEASE_NOTES.md"


def _excluded(rel: Path) -> bool:
    return any(p in EXCLUDE_PARTS or p.endswith(".egg-info") or p.endswith(".pyc") for p in rel.parts)


def _files(repo_root: Path) -> list[Path]:
    found: set[Path] = set()
    for item in INCLUDE:
        p = repo_root / item
        if p.is_symlink():
            raise ValueError(f"symlink not allowed in release: {item}")
        if p.is_file():
            found.add(Path(item))
        elif p.is_dir():
            for f in p.rglob("*"):
                rel = f.relative_to(repo_root)
                if _excluded(rel):
                    continue
                if f.is_symlink():
                    raise ValueError(f"symlink not allowed in release: {rel.as_posix()}")
                if f.is_file():
                    found.add(rel)
        else:
            raise ValueError(f"required release path is missing: {item}")
    return sorted(found)


def _release_notes(repo_root: Path) -> str:
    path = repo_root / "CHANGELOG.md"
    text = path.read_text(encoding="utf-8") if path.is_file() else ""
    m = re.search(rf"^## {re.escape(__version__)}\b.*?(?=^## |\Z)", text, re.M | re.S)
    if not m:
        raise ValueError(f"CHANGELOG.md has no section for version {__version__}")
    return m.group(0).strip() + "\n"


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def build_release(repo_root: Path, out_dir: Path) -> Path:
    repo_root, out_dir = Path(repo_root), Path(out_dir)
    try:
        findings = validate_repo(load_repo(repo_root))
    except SchemaError as e:
        raise ValueError(f"repository is invalid: {e.path}: {e.message}") from e
    errors = [f for f in findings if f.level == "error"]
    if errors:
        raise ValueError(f"repository has {len(errors)} validation error(s); run `bccm validate`")
    notes = _release_notes(repo_root)

    out_dir.mkdir(parents=True, exist_ok=True)
    name = f"bccm-{__version__}.tar.gz"
    archive = out_dir / name
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w", format=tarfile.PAX_FORMAT) as tar:
        dirs: set[Path] = set()
        files = _files(repo_root)
        for rel in files:
            dirs.update(p for p in rel.parents if p != Path("."))
        entries = sorted([(d, True) for d in dirs] + [(f, False) for f in files],
                         key=lambda e: e[0].as_posix())
        for rel, is_dir in entries:
            ti = tarfile.TarInfo(rel.as_posix())
            ti.mtime, ti.uid, ti.gid, ti.uname, ti.gname = 0, 0, 0, "", ""
            if is_dir:
                ti.type, ti.mode = tarfile.DIRTYPE, 0o755
                tar.addfile(ti)
            else:
                src = repo_root / rel
                data = src.read_bytes()
                ti.size = len(data)
                executable = bool(src.stat().st_mode & 0o111)
                ti.mode = 0o755 if executable else 0o644
                tar.addfile(ti, io.BytesIO(data))
    with open(archive, "wb") as fh:
        with gzip.GzipFile(filename="", mode="wb", fileobj=fh, mtime=0) as gz:
            gz.write(raw.getvalue())

    (out_dir / NOTES).write_text(notes, encoding="utf-8")
    sums = [f"{_sha256(out_dir / n)}  {n}" for n in sorted([name, NOTES])]
    (out_dir / SUMS).write_text("\n".join(sums) + "\n", encoding="utf-8")
    return archive


def keygen(private_out: Path, public_out: Path) -> None:
    if Path(private_out).exists():
        raise ValueError(f"private key {private_out} already exists; refusing to overwrite it")
    key = Ed25519PrivateKey.generate()
    priv = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                             serialization.NoEncryption())
    pub = key.public_key().public_bytes(serialization.Encoding.PEM,
                                        serialization.PublicFormat.SubjectPublicKeyInfo)
    private_out = Path(private_out)
    fd = os.open(private_out, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(priv)
    Path(public_out).write_bytes(pub)


def sign_release(out_dir: Path, private_key: Path) -> Path:
    key = serialization.load_pem_private_key(Path(private_key).read_bytes(), password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError("private key is not an Ed25519 key")
    sig = key.sign((Path(out_dir) / SUMS).read_bytes())
    out = Path(out_dir) / SIG
    out.write_bytes(sig)
    return out


def verify_release(out_dir: Path, public_key: Path) -> None:
    out_dir = Path(out_dir)
    pub = serialization.load_pem_public_key(Path(public_key).read_bytes())
    if not isinstance(pub, Ed25519PublicKey):
        raise ValueError("public key is not an Ed25519 key")
    sums = out_dir / SUMS
    try:
        pub.verify((out_dir / SIG).read_bytes(), sums.read_bytes())
    except InvalidSignature:
        raise ValueError("bad signature on SHA256SUMS") from None
    except FileNotFoundError as e:
        raise ValueError(f"missing file: {e.filename}") from None
    entries = _parse_manifest(sums.read_text(encoding="utf-8"))
    archives = [n for n in entries if n.endswith(".tar.gz")]
    if len(entries) != 2 or NOTES not in entries or len(archives) != 1 \
            or archives[0] != f"bccm-{__version__}.tar.gz":
        raise ValueError(f"SHA256SUMS must list exactly bccm-{__version__}.tar.gz and {NOTES}")
    for fname, digest in entries.items():
        target = out_dir / fname
        if not target.is_file() or target.is_symlink():
            raise ValueError(f"missing file listed in SHA256SUMS: {fname}")
        if _sha256(target) != digest:
            raise ValueError(f"hash mismatch: {fname}")


_LINE = re.compile(r"^([0-9a-f]{64})  ([A-Za-z0-9._+-]+)$")


def _parse_manifest(text: str) -> dict[str, str]:
    entries: dict[str, str] = {}
    for n, line in enumerate(text.splitlines(), 1):
        m = _LINE.match(line)
        if not m or m.group(2) in (".", "..") or ".." in m.group(2):
            raise ValueError(f"malformed SHA256SUMS line {n}")
        if m.group(2) in entries:
            raise ValueError(f"duplicate SHA256SUMS entry: {m.group(2)}")
        entries[m.group(2)] = m.group(1)
    return entries
