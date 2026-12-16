"""M2 optional repair: geoip.sh structural checks and isolated synthetic
runs with a mock wget (no live downloads, no system path writes).
"""

import hashlib
import os
import subprocess
from pathlib import Path

SCRIPT = Path(__file__).resolve().parent.parent / "geoip.sh"


def test_geoip_script_passes_bash_syntax_check():
    result = subprocess.run(
        ["bash", "-n", str(SCRIPT)], capture_output=True, timeout=30
    )
    assert result.returncode == 0, result.stderr.decode(errors="replace")


def test_geoip_script_has_no_fixed_tmp_names():
    content = SCRIPT.read_text(encoding="utf-8")
    # Fixed /tmp names are unsafe for a privileged script (symlink attacks).
    assert "/tmp/geoip.dat" not in content
    assert 'cd "/tmp"' not in content
    # Private work dir inside the destination filesystem, with trap cleanup.
    assert "mktemp -d" in content
    assert "trap " in content
    # Digest verification must not follow arbitrary paths from the checksum
    # file: sha256sum -c is replaced by direct comparison of the downloaded
    # file against the expected digest.
    assert "sha256sum -c" not in content
    assert "sha256sum" in content
    # Same-directory atomic final move into the default destination.
    assert 'dest_dir="/usr/local/share/v2ray"' in content
    assert '"${dest_dir}/geoip.dat"' in content
    # Existing default V2Fly target URLs and download flags are preserved.
    assert "github.com/v2fly/geoip/releases/latest/download/geoip.dat" in content
    assert "--tries=50" in content


def test_geoip_script_bounds_wget_and_uses_file_move():
    content = SCRIPT.read_text(encoding="utf-8")
    # --tries alone does not bound the wait for a socket: every wget needs a
    # bounded per-attempt timeout.
    assert content.count("wget -c") == 2
    assert content.count("--timeout=") == 2
    # GNU mv -fT: the destination is treated as a file, never an unexpected
    # directory.
    assert "mv -fT" in content


def _run_script_with_mock_wget(tmp_path: Path, checksum_ok: bool):
    """Run a temp copy of the script with a local destination and a fake wget
    on PATH: no live downloads, no system path writes."""
    payload = b"SYNTHETIC-GEOIP-DAT"
    digest = hashlib.sha256(payload).hexdigest()
    if not checksum_ok:
        digest = "0" * 64

    dest_dir = tmp_path / "dest"
    dest_dir.mkdir()
    (dest_dir / "geoip.dat").write_bytes(b"OLD-FILE")

    (tmp_path / "payload.dat").write_bytes(payload)
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    fake_wget = bin_dir / "wget"
    fake_wget.write_text(
        "#!/bin/sh\n"
        f'echo "wget: $*" >> "{tmp_path / "wget-calls.txt"}"\n'
        'out=""\n'
        "while [ $# -gt 0 ]; do\n"
        '  case "$1" in\n'
        '    -O) out="$2"; shift 2 ;;\n'
        "    *) shift ;;\n"
        "  esac\n"
        "done\n"
        'case "$out" in\n'
        "  *geoip.dat.sha256sum)\n"
        f'    printf "%s  geoip.dat\\n" "{digest}" > "$out" ;;\n'
        f'  *geoip.dat) cat "{tmp_path / "payload.dat"}" > "$out" ;;\n'
        "  *) exit 1 ;;\n"
        "esac\n"
        "exit 0\n",
        encoding="utf-8",
    )
    fake_wget.chmod(0o755)

    script = SCRIPT.read_text(encoding="utf-8").replace(
        'dest_dir="/usr/local/share/v2ray"', f'dest_dir="{dest_dir}"'
    )
    script_path = tmp_path / "geoip-test.sh"
    script_path.write_text(script, encoding="utf-8")

    env = dict(os.environ)
    env["PATH"] = f"{bin_dir}:{env['PATH']}"
    result = subprocess.run(
        ["bash", str(script_path)], capture_output=True, timeout=60, env=env
    )
    return result, dest_dir


def test_mock_wget_good_checksum_updates_the_file(tmp_path):
    result, dest_dir = _run_script_with_mock_wget(tmp_path, checksum_ok=True)
    assert result.returncode == 0, result.stderr.decode(errors="replace")
    assert (dest_dir / "geoip.dat").read_bytes() == b"SYNTHETIC-GEOIP-DAT"
    calls = (tmp_path / "wget-calls.txt").read_text(encoding="utf-8")
    assert "--timeout=" in calls  # bounded per-attempt wait


def test_mock_wget_bad_checksum_keeps_the_old_file(tmp_path):
    result, dest_dir = _run_script_with_mock_wget(tmp_path, checksum_ok=False)
    assert result.returncode != 0
    assert "sha256sum check failed" in result.stderr.decode(errors="replace")
    # The old file is intact after a failed verification.
    assert (dest_dir / "geoip.dat").read_bytes() == b"OLD-FILE"
