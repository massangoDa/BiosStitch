#!/usr/bin/env python3
"""Pinned external-tool provisioning for BiosStitch.

UEFIExtract and BIOSUtilities are required, not optional. On startup
they are fetched into <project>/tools/ from official GitHub only, at
pinned versions (published >2 weeks before pinning), verified against
pinned SHA-256 digests, extracted safely, and never re-downloaded.
BIOSUtilities runs with the project .venv Python, whose dependencies
come from its pinned requirements.txt.
"""
from __future__ import annotations

import hashlib
import json
import platform
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import urllib.parse
import urllib.request
import zipfile
from pathlib import Path, PurePosixPath

PROJECT_DIR = Path(__file__).resolve().parent
TOOLS_DIR = PROJECT_DIR / "tools"
VENV_DIR = PROJECT_DIR / ".venv"
MARKER = TOOLS_DIR / ".biosstitch-tools.json"

# UEFIExtract A77, published 2026-12-06 (>2 weeks before pinning).
UEFIEXTRACT_VERSION = "A77"
UEFIEXTRACT_ASSETS = {
    ("Linux", "x86_64"): (
        "UEFIExtract_NE_A77_x64_linux.zip",
        "c3a188852d16226afe926710cba0efdba7ec4b24385b2eabe7112d38593c6420"),
    ("Windows", "AMD64"): (
        "UEFIExtract_NE_A77_win64.zip",
        "354e9bb55ce217e7ee84d2e1fbd2b6b6e3666e71a1c3fe1f7ca050f53e4ec185"),
    ("Darwin", "arm64"): (
        "UEFIExtract_NE_A77_universal_mac.zip",
        "622066b60b5918282b60397af62416dc7b68352e4882bd07f798199c8cc5e8c4"),
    ("Darwin", "x86_64"): (
        "UEFIExtract_NE_A77_universal_mac.zip",
        "622066b60b5918282b60397af62416dc7b68352e4882bd07f798199c8cc5e8c4"),
}
UEFIEXTRACT_BASE = "https://github.com/LongSoft/UEFITool/releases/download/A77/"

# BIOSUtilities pinned commit, 2026-10-18.
BIOSUTILITIES_COMMIT = "f799425af93264b62a2f3c3cc5bbabf8a2226114"
BIOSUTILITIES_URL = (
    "https://github.com/platomav/BIOSUtilities/archive/"
    f"{BIOSUTILITIES_COMMIT}.zip")
BIOSUTILITIES_SHA256 = \
    "491aa8b91830d0eac7a8aab8dc6149cf7c10b2017c9eff6c44269afd68092dc1"


def uefiextract_path() -> Path:
    name = "UEFIExtract.exe" if platform.system() == "Windows" else "uefiextract"
    return TOOLS_DIR / name


def biosutilities_main() -> Path:
    return TOOLS_DIR / "BIOSUtilities" / "main.py"


# 7-Zip 26.06, published 2026-11-06 (>2 weeks before pinning).
# BIOSUtilities shells out to 7-Zip for several container formats and
# crashes before trying Dell PFS if it is missing, so it is a required
# tool like the other two, not a system prerequisite.  Windows has no
# standalone tarball (the extra package is a .7z), so there we rely on
# a system 7-Zip and say so in the log instead of failing setup.
SEVENZIP_VERSION = "26.06"
SEVENZIP_ASSETS = {
    ("Linux", "x86_64"): (
        "7z2606-linux-x64.tar.xz",
        "2b539cf067b2ad48e1baa5093dbaa8818b73542d1222a0ffde9dc5f2922ea62e",
        "7zzs"),
    ("Linux", "aarch64"): (
        "7z2606-linux-arm64.tar.xz",
        "edcc408aacce77da5223728f2eceb5e9f6dc713b8a9df934ad21e2a7f7560627",
        "7zzs"),
    ("Darwin", "arm64"): (
        "7z2606-mac.tar.xz",
        "b6f17920b4240940461dac8ef4009891881ac44d2a5ead625ede2ec8472185dd",
        "7zz"),
    ("Darwin", "x86_64"): (
        "7z2606-mac.tar.xz",
        "b6f17920b4240940461dac8ef4009891881ac44d2a5ead625ede2ec8472185dd",
        "7zz"),
}
SEVENZIP_BASE = "https://github.com/ip7z/7zip/releases/download/26.06/"


def sevenzip_path() -> Path:
    name = "7z.exe" if platform.system() == "Windows" else "7zzs"
    return TOOLS_DIR / name


def venv_python() -> Path:
    if platform.system() == "Windows":
        return VENV_DIR / "Scripts" / "python.exe"
    return VENV_DIR / "bin" / "python"


def _marker() -> dict:
    try:
        return json.loads(MARKER.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def tools_ready() -> bool:
    m = _marker()
    sevenzip_ok = (platform.system() == "Windows"
                   or (sevenzip_path().exists()
                       and m.get("sevenzip") == SEVENZIP_VERSION))
    return (uefiextract_path().exists()
            and biosutilities_main().exists()
            and venv_python().exists()
            and sevenzip_ok
            and m.get("uefiextract") == UEFIEXTRACT_VERSION
            and m.get("biosutilities") == BIOSUTILITIES_COMMIT
            and m.get("venv_requirements") == BIOSUTILITIES_COMMIT)


def _check_github_url(url: str) -> None:
    """Refuse non-https / non-GitHub URLs *before* any request is made."""
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme != "https" or parsed.hostname not in (
            "github.com", "codeload.github.com"):
        raise ValueError(f"取得元が公式GitHubではない: {url}")


def _download(url: str, dest: Path, progress) -> None:
    _check_github_url(url)
    req = urllib.request.Request(url, headers={"User-Agent": "BiosStitch"})
    with urllib.request.urlopen(req, timeout=120) as resp, \
            open(dest, "wb") as out:
        total = int(resp.headers.get("Content-Length") or 0)
        done = 0
        while chunk := resp.read(1 << 16):
            out.write(chunk)
            done += len(chunk)
            if progress and total:
                progress(f"ダウンロード中 {dest.name}: "
                         f"{done * 100 // total}%")


def _verify_sha256(path: Path, expected: str) -> None:
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    if digest != expected:
        path.unlink(missing_ok=True)
        raise ValueError(
            f"SHA-256が一致しないため使わない: {path.name}\n"
            f"期待 {expected}\n実際 {digest}")


def _safe_extract(zip_path: Path, dest: Path) -> None:
    dest.mkdir(parents=True, exist_ok=True)
    dest_root = dest.resolve()
    with zipfile.ZipFile(zip_path) as zf:
        for info in zf.infolist():
            name = info.filename
            # Treat backslash as a separator too, so a Windows-style
            # traversal entry is rejected on every platform.
            normalized = name.replace("\\", "/")
            parts = PurePosixPath(normalized).parts
            if (not normalized or "\x00" in normalized
                    or normalized.startswith("/") or ".." in parts
                    or (parts and ":" in parts[0])):
                raise ValueError(f"zip内の危険なパスを拒否: {name}")
            mode = info.external_attr >> 16
            if stat.S_ISLNK(mode):
                raise ValueError(f"zip内のシンボリックリンクを拒否: {name}")
            target = dest.joinpath(*parts)
            try:
                resolved = target.resolve()
            except OSError as e:
                raise ValueError(f"zip内のパスを解決できない: {name}") from e
            if resolved != dest_root and dest_root not in resolved.parents:
                raise ValueError(f"zip内のパスが展開先の外を指す: {name}")
            if info.is_dir():
                target.mkdir(parents=True, exist_ok=True)
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            with zf.open(info) as src, open(target, "wb") as out:
                shutil.copyfileobj(src, out)


def _extract_tar_member(tar_path: Path, member_name: str, dest: Path) -> None:
    """Extract exactly one regular file from a .tar.xz, nothing else."""
    with tarfile.open(tar_path, "r:xz") as tf:
        member = None
        for cand in tf.getmembers():
            if Path(cand.name).name == member_name and cand.isfile():
                member = cand
                break
        if member is None:
            raise RuntimeError(f"{member_name} がtar内に無い")
        src = tf.extractfile(member)
        if src is None:
            raise RuntimeError(f"{member_name} をtarから読めない")
        dest.parent.mkdir(parents=True, exist_ok=True)
        with open(dest, "wb") as out:
            shutil.copyfileobj(src, out)


def ensure_tools(progress=None) -> dict:
    """Fetch/verify tools and .venv. No network when already ready."""
    if tools_ready():
        return {"status": "ready", "downloaded": False}
    TOOLS_DIR.mkdir(parents=True, exist_ok=True)
    key = (platform.system(), platform.machine())
    if key not in UEFIEXTRACT_ASSETS:
        raise RuntimeError(
            f"このOS/CPU向けのUEFIExtract固定版が無い: {key}。"
            "詳細設定でパスを指定してください")
    asset, sha = UEFIEXTRACT_ASSETS[key]
    with tempfile.TemporaryDirectory(dir=TOOLS_DIR) as tmp_name:
        tmp = Path(tmp_name)
        if not uefiextract_path().exists() \
                or _marker().get("uefiextract") != UEFIEXTRACT_VERSION:
            if progress:
                progress(f"UEFIExtract {UEFIEXTRACT_VERSION} を取得中")
            zpath = tmp / asset
            _download(UEFIEXTRACT_BASE + asset, zpath, progress)
            _verify_sha256(zpath, sha)
            staging = tmp / "uefi"
            _safe_extract(zpath, staging)
            found = [p for p in staging.rglob("*")
                     if p.is_file() and p.name.lower().startswith("uefiextract")]
            if not found:
                raise RuntimeError("UEFIExtractの実行ファイルがzip内に無い")
            shutil.move(str(found[0]), str(uefiextract_path()))
            if platform.system() != "Windows":
                uefiextract_path().chmod(0o755)
        if not biosutilities_main().exists() \
                or _marker().get("biosutilities") != BIOSUTILITIES_COMMIT:
            if progress:
                progress("BIOSUtilities（固定コミット）を取得中")
            zpath = tmp / "biosutilities.zip"
            _download(BIOSUTILITIES_URL, zpath, progress)
            _verify_sha256(zpath, BIOSUTILITIES_SHA256)
            staging = tmp / "biosutilities"
            _safe_extract(zpath, staging)
            roots = [p for p in staging.iterdir() if p.is_dir()]
            if len(roots) != 1 or not (roots[0] / "main.py").exists():
                raise RuntimeError("BIOSUtilitiesの展開結果が想定と違う")
            dest = TOOLS_DIR / "BIOSUtilities"
            if dest.exists():
                shutil.rmtree(dest)
            shutil.move(str(roots[0]), str(dest))
        sevenzip_key = (platform.system(), platform.machine())
        if sevenzip_key in SEVENZIP_ASSETS and (
                not sevenzip_path().exists()
                or _marker().get("sevenzip") != SEVENZIP_VERSION):
            asset, sha, member = SEVENZIP_ASSETS[sevenzip_key]
            if progress:
                progress(f"7-Zip {SEVENZIP_VERSION} を取得中"
                         "（BIOSUtilitiesの外部依存）")
            zpath = tmp / asset
            _download(SEVENZIP_BASE + asset, zpath, progress)
            _verify_sha256(zpath, sha)
            _extract_tar_member(zpath, member, sevenzip_path())
            sevenzip_path().chmod(0o755)
    if not venv_python().exists():
        if progress:
            progress(".venvを作成中")
        subprocess.run([sys.executable, "-m", "venv", str(VENV_DIR)],
                       check=True, capture_output=True, text=True)
    if _marker().get("venv_requirements") != BIOSUTILITIES_COMMIT:
        req = TOOLS_DIR / "BIOSUtilities" / "requirements.txt"
        if progress:
            progress("BIOSUtilitiesの依存関係を.venvに入れている")
        proc = subprocess.run(
            [str(venv_python()), "-m", "pip", "install",
             "--disable-pip-version-check", "-r", str(req)],
            check=False, capture_output=True, text=True, timeout=900)
        if proc.returncode != 0:
            raise RuntimeError(
                "依存関係のインストールに失敗した:\n"
                + (proc.stderr or proc.stdout)[-2000:])
    MARKER.write_text(json.dumps({
        "uefiextract": UEFIEXTRACT_VERSION,
        "biosutilities": BIOSUTILITIES_COMMIT,
        "venv_requirements": BIOSUTILITIES_COMMIT,
        "sevenzip": SEVENZIP_VERSION,
    }, indent=2), encoding="utf-8")
    return {"status": "ready", "downloaded": True}
