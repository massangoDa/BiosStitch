"""Extraction must never hang: -e flag, closed stdin, cancel, timeout.

Regression for v0.5, where BIOSUtilities paused on
input("Press any key to exit...") after finishing (or crashing on a
missing 7-Zip before ever trying Dell PFS), and the GUI sat on an
indeterminate progress bar with a cancel button that did nothing.
"""
import sys
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))
import bios_builder as bb  # noqa: E402


def _fake_tool(tmp_path, body: str) -> Path:
    tool = tmp_path / "main.py"
    tool.write_text(body, encoding="utf-8")
    return tool


def test_extract_passes_auto_exit_and_utility(tmp_path):
    # Mimics BIOSUtilities: pauses for a keypress unless -e is given,
    # and only extracts when the right -u utility is selected.
    tool = _fake_tool(tmp_path, """
import sys
from pathlib import Path
args = sys.argv[1:]
print("args:", " ".join(args), flush=True)
if "-u" in args and args[args.index("-u") + 1] == "DellPfsExtract":
    out = Path(args[args.index("-o") + 1])
    out.mkdir(parents=True, exist_ok=True)
    (out / "BIOS.bin").write_bytes(b"\\xff" * 1024)
if "-e" not in args:
    input("Press any key to exit...")
""")
    official = tmp_path / "BIOS_IMG.rcv"
    official.write_bytes(b"dummy")
    seen = []
    start = time.monotonic()
    files, log = bb.run_biosutilities(
        official, tmp_path / "work", explicit=str(tool),
        progress=seen.append, timeout=20)
    assert time.monotonic() - start < 10
    assert [f.name for f in files] == ["BIOS.bin"]
    assert "-e" in log and "-u DellPfsExtract" in log
    assert any("DellPfsExtract" in line for line in seen)


def test_extract_cancel_kills_child(tmp_path):
    tool = _fake_tool(tmp_path, """
import time
print("working", flush=True)
time.sleep(60)
""")
    official = tmp_path / "BIOS_IMG.rcv"
    official.write_bytes(b"dummy")
    cancel = threading.Event()
    threading.Timer(0.5, cancel.set).start()
    start = time.monotonic()
    files, log = bb.run_biosutilities(
        official, tmp_path / "work", explicit=str(tool),
        cancel_event=cancel, timeout=60)
    assert time.monotonic() - start < 10
    assert files == []
    assert "中止した" in log


def test_extract_timeout_kills_child(tmp_path):
    tool = _fake_tool(tmp_path, """
import time
time.sleep(60)
""")
    official = tmp_path / "BIOS_IMG.rcv"
    official.write_bytes(b"dummy")
    start = time.monotonic()
    files, log = bb.run_biosutilities(
        official, tmp_path / "work", explicit=str(tool), timeout=1)
    assert time.monotonic() - start < 10
    assert files == []
    assert "打ち切った" in log


def test_streaming_stdin_is_closed(tmp_path):
    # A child reading stdin must get EOF immediately, not block.
    code, log, status = bb.run_streaming(
        [sys.executable, "-c", "import sys; print(repr(sys.stdin.read()))"],
        timeout=10)
    assert status == "ok" and code == 0
    assert "''" in log


def test_safe_extract_rejects_backslash_traversal(tmp_path):
    import tools_setup
    import zipfile
    zpath = tmp_path / "evil_bs.zip"
    with zipfile.ZipFile(zpath, "w") as zf:
        zf.writestr("..\\evil.txt", "x")
    try:
        tools_setup._safe_extract(zpath, tmp_path / "out")
        raise AssertionError("backslash traversal must be refused")
    except ValueError:
        pass
    assert not (tmp_path / "evil.txt").exists()


def test_download_rejects_non_github_before_network(tmp_path):
    import tools_setup
    dest = tmp_path / "x.zip"
    try:
        tools_setup._download("http://example.invalid/x.zip", dest, None)
        raise AssertionError("non-GitHub URL must be refused")
    except ValueError:
        pass
    assert not dest.exists()
