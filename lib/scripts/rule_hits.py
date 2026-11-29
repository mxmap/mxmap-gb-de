"""Count the rule hits of a scan.

Run ``uv run python -m scripts.rule_hits SCAN.jsonl`` on the output of ``mxmap --json``. The
script prints the rules by hits, the providers of each, and the rules that no domain reached.
"""

from __future__ import annotations

import argparse
import json
from collections import Counter, defaultdict
from pathlib import Path

from tests.unit.test_classifier_rules import RULES


def rule_hits(lines: list[str]) -> dict[str, Counter[str]]:
    """Count the results per rule, by provider."""
    hits: defaultdict[str, Counter[str]] = defaultdict(Counter)
    for line in lines:
        if line.strip():
            result = json.loads(line)
            hits[result["rule"]][result["provider"]] += 1
    return dict(hits)


def main() -> None:
    """Parse the command line and print the counts."""
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("scan", type=Path, help="one JSON result per line, as mxmap --json writes it")
    args = parser.parse_args()

    hits = rule_hits(args.scan.read_text(encoding="utf-8").splitlines())
    print(f"{'rule':<18}{'hits':>6}  providers")
    for rule, providers in sorted(hits.items(), key=lambda item: -sum(item[1].values())):
        breakdown = " ".join(f"{provider} {n}" for provider, n in providers.most_common())
        print(f"{rule:<18}{sum(providers.values()):>6}  {breakdown}")
    if missing := sorted(RULES - hits.keys()):
        print(f"no hits: {' '.join(missing)}")


if __name__ == "__main__":
    main()
