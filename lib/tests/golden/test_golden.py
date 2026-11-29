"""Replay the recorded cassettes and compare the results with the recorded ones."""

import json
from pathlib import Path
from typing import Any

import pytest

from tests.fakes import replay
from tests.unit.test_classifier_rules import RULES

CASSETTE_DIR = Path(__file__).parent / "cassettes"
CASSETTES = sorted(CASSETTE_DIR.glob("*.json"))


def _load(path: Path) -> dict[str, Any]:
    data: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
    return data


def test_every_rule_has_a_cassette() -> None:
    """A rule without a hit on a real domain is a rule the fingerprints do not support."""
    assert {_load(path)["expected"]["rule"] for path in CASSETTES} == RULES


@pytest.fixture(params=CASSETTES, ids=[p.stem for p in CASSETTES])
def cassette(request: pytest.FixtureRequest) -> dict[str, Any]:
    path: Path = request.param
    return _load(path)


async def test_replay_matches_expected(cassette: dict[str, Any]) -> None:
    result, resolver = await replay(cassette)
    assert result.model_dump(mode="json") == cassette["expected"]
    assert resolver.unused_keys() == set()


async def test_lookups_of_one_classification_run_at_the_same_time(cassette: dict[str, Any]) -> None:
    """The DNS lookups of a classification overlap. A loop in place of a gather keeps every other test green.

    The delay lets lookups meet. The floor of 8 is under the 10 of the smallest cassette and over
    the 1 of serial lookups.
    """
    _, resolver = await replay(cassette, delay=0.001)
    assert resolver.max_inflight >= 8, (
        f"{cassette['domain']}: only {resolver.max_inflight} of {len(resolver.calls)} lookups"
        " overlapped; the probes are running one after another"
    )


def test_expected_matches_the_cassette_invariant(cassette: dict[str, Any]) -> None:
    """Compare the recorded result with the ground truth that a person read from the records.

    ``invariant.detected`` is ``False`` when mxmap cannot reach that answer. A fix makes this
    test fail until ``detected`` is set to ``True``.
    """
    invariant = cassette["invariant"]
    assert cassette["expected"]["domain"] == cassette["domain"]
    assert invariant["basis"].strip(), "the invariant needs the records that show the provider"
    reached = cassette["expected"]["provider"] == invariant["provider"]
    assert reached is invariant["detected"], (cassette["domain"], cassette["expected"]["provider"])
