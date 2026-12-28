"""Compare the checkout with two independent, clean artifact rebuilds."""

import argparse
import hashlib
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools.artifact_pipeline import generated_outputs

INPUTS = ("spec", "tools", "site/public/v1")


def snapshot(root: Path) -> dict[str, bytes]:
    return {
        path.relative_to(root).as_posix(): hashlib.sha256(path.read_bytes()).digest()
        for tree in INPUTS
        for path in (root / tree).rglob("*")
        if path.is_file() and "__pycache__" not in path.parts
    }


def rebuild(root: Path, sandbox: Path, outputs: tuple[Path, ...]) -> dict[str, bytes]:
    for tree in INPUTS:
        if (root / tree).exists():
            shutil.copytree(root / tree, sandbox / tree,
                            ignore=shutil.ignore_patterns("__pycache__"))
    for relative in outputs:
        path = sandbox / relative
        if not path.resolve().is_relative_to(sandbox.resolve()):
            raise ValueError(f"unsafe generated output: {relative}")
        path.unlink()
    subprocess.run(
        [sys.executable, "-B", "tools/artifact_pipeline.py", "generate"],
        cwd=sandbox, check=True, env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
    )
    for relative in outputs:
        if not (sandbox / relative).is_file():
            raise ValueError(f"generator did not recreate {relative}")
    return snapshot(sandbox)


def compare(committed, first, second) -> list[str]:
    return sorted(
        path for path in committed.keys() | first.keys() | second.keys()
        if not committed.get(path) == first.get(path) == second.get(path)
    )


def scratch_parent() -> Path | None:
    if os.name != "nt":
        return None
    parent = Path(ROOT.anchor) / "tmp"
    return parent if parent.is_dir() else ROOT.parent.parent


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--check", action="store_true")
    parser.parse_args()
    committed = snapshot(ROOT)
    try:
        outputs = tuple(p.relative_to(ROOT) for p in generated_outputs())
        # Keep Windows project scratch data on the checkout volume.
        with tempfile.TemporaryDirectory(prefix="arkret-rebuild-", dir=scratch_parent()) as tmp:
            first = rebuild(ROOT, Path(tmp) / "first", outputs)
            second = rebuild(ROOT, Path(tmp) / "second", outputs)
        changed = compare(committed, first, second)
        if changed:
            print("artifact generation drift: " + ", ".join(changed), file=sys.stderr)
            return 1
    except (OSError, ValueError, subprocess.CalledProcessError) as exc:
        print(f"artifact rebuild failed: {exc}", file=sys.stderr)
        return 1
    print(f"Artifact generation matches both clean rebuilds ({len(committed)} files).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
