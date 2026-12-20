"""Explicitly bootstrap the identifier lock from an accepted naming matrix."""
import argparse
import json
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parents[2]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base-ref", required=True)
    args = parser.parse_args()
    commit = subprocess.check_output(
        ["git", "rev-parse", "--verify", "--end-of-options", args.base_ref + "^{commit}"],
        cwd=ROOT, text=True).strip()
    directory = "tools/data/naming/"
    matrix = json.loads(subprocess.check_output(
        ["git", "show", f"{commit}:{directory}naming-rule-coverage-matrix.json"], cwd=ROOT))
    identifiers = sorted(row["rule_id"] for row in matrix["rules"])
    if not identifiers or len(set(identifiers)) != len(identifiers):
        raise ValueError("empty or duplicate baseline")
    (ROOT / directory / "definition-lock.json").write_text(
        json.dumps(identifiers, indent=2) + "\n", encoding="utf-8", newline="\n")


if __name__ == "__main__":
    main()
