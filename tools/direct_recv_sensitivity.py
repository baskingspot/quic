#!/usr/bin/env python3
"""Run temporary DirectRecvHook mutations and require model failures."""

from __future__ import annotations

import os
from pathlib import Path
import signal
import subprocess
import sys

ROOT = Path(__file__).resolve().parent.parent
CONN = ROOT / "src" / "Conn.zig"
RECV = ROOT / "src" / "ReceiveStream.zig"
MODEL_FAILURE = "direct-recv model failure case="

MUTATIONS = (
    (
        "fin-bypass",
        CONN,
        "if (!ready or value.fin or value.data.len == 0) return 0;",
        "if (!ready or value.data.len == 0) return 0;",
        ("FIN stays buffered when direct delivery is eligible' failed:", MODEL_FAILURE),
    ),
    (
        "partial-as-full",
        CONN,
        "if (consumed > 0) recv.advanceInOrderDirect(consumed);",
        "if (consumed > 0) recv.advanceInOrderDirect(value.data.len);",
        (MODEL_FAILURE,),
    ),
    (
        "offset-reset",
        RECV,
        "const end = self.read_offset + count;",
        "const end = count;",
        (MODEL_FAILURE,),
    ),
    (
        "reset-before-delivery",
        CONN,
        "if (recv.state != .recv) return 0;",
        "if (recv.state == .data_read) return 0;",
        ("RESET_STREAM orders around direct delivery' failed:",),
    ),
    (
        "spurious-readable",
        CONN,
        """    const readable_before = entry.recv.readable();
""",
        """    const readable_before = entry.recv.contiguous_end;
""",
        ("direct-only delivery accepts a peer stream without a readable event' failed:", MODEL_FAILURE),
    ),
    (
        "direct-credit-loss",
        RECV,
        """    self.read_offset = end;
    self.contiguous_end = end;
    self.highest = @max(self.highest, end);""",
        """    self.read_offset = end;
    self.contiguous_end = end;""",
        (MODEL_FAILURE,),
    ),
)


def run(command: list[str], log: Path) -> tuple[int, str]:
    env = os.environ.copy()
    env["ZIG_LOCAL_CACHE_DIR"] = str(ROOT / ".zig-cache" / "sensitivity-local")
    env["ZIG_GLOBAL_CACHE_DIR"] = str(ROOT / ".zig-cache" / "sensitivity-global")
    env["ZIG_LOCAL_PKG_DIR"] = str(ROOT / ".zig-cache" / "sensitivity-pkg")
    result = subprocess.run(
        command,
        cwd=ROOT,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        check=False,
        timeout=600,
    )
    log.parent.mkdir(parents=True, exist_ok=True)
    log.write_text(result.stdout)
    return result.returncode, result.stdout


def assert_clean(originals: dict[Path, str]) -> None:
    result = subprocess.run(
        ["git", "diff", "--quiet", "--", "src/Conn.zig", "src/ReceiveStream.zig"],
        cwd=ROOT,
        check=False,
    )
    if result.returncode != 0:
        raise RuntimeError("production sources have uncommitted changes")
    for path, original in originals.items():
        if path.read_text() != original:
            raise RuntimeError(f"source is not clean: {path.relative_to(ROOT)}")


def apply_mutation(originals: dict[Path, str], path: Path, old: str, new: str) -> None:
    source = originals[path]
    count = source.count(old)
    if count != 1:
        raise RuntimeError(f"mutation target occurs {count} times in {path.relative_to(ROOT)}")
    path.write_text(source.replace(old, new))


def main() -> int:
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))
    originals = {CONN: CONN.read_text(), RECV: RECV.read_text()}
    assert_clean(originals)
    try:
        for name, path, old, new, markers in MUTATIONS:
            for original_path, original in originals.items():
                original_path.write_text(original)
            apply_mutation(originals, path, old, new)
            if name == "spurious-readable":
                current = path.read_text()
                previous = ".readable = entry.recv.readable() > readable_before,"
                replacement = ".readable = entry.recv.contiguous_end > readable_before,"
                if current.count(previous) != 1:
                    raise RuntimeError("readable result target is not unique")
                path.write_text(current.replace(previous, replacement))
            if name == "reset-before-delivery":
                current = RECV.read_text()
                previous = "    assert(self.state == .recv);\n"
                if current.count(previous) != 1:
                    raise RuntimeError("direct state assertion target is not unique")
                RECV.write_text(current.replace(previous, ""))
            log = ROOT / ".zig-cache" / f"sensitivity-{name}.log"
            status, output = run(
                ["zig", "build", "test-direct-recv", "-Dno-tls", "-j2", "--summary", "all"],
                log,
            )
            if status == 0:
                print(output, file=sys.stderr)
                raise RuntimeError(f"{name}: model unexpectedly passed")
            if not any(marker in output for marker in markers):
                print(output, file=sys.stderr)
                raise RuntimeError(f"{name}: failure was not a runtime model assertion")
            print(f"{name}: rejected by the model (exit {status})")
    finally:
        for path, original in originals.items():
            path.write_text(original)

    assert_clean(originals)
    status, output = run(
        ["zig", "build", "test-direct-recv", "-Dno-tls", "-j2", "--summary", "all"],
        ROOT / ".zig-cache" / "sensitivity-clean.log",
    )
    if status != 0:
        print(output, file=sys.stderr)
        raise RuntimeError("clean model did not pass after mutation restoration")
    assert_clean(originals)
    print("clean model passed after all six mutations")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as error:
        print(f"sensitivity: {error}", file=sys.stderr)
        sys.exit(1)
