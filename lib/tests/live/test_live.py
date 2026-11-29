"""Real-network checks against public domains. Run with ``MXMAP_LIVE=1``."""

import json
import os
import warnings
from pathlib import Path
from typing import Any

import pytest

from mxmap import AsyncClassifier, Provider, SignalKind

pytestmark = [
    pytest.mark.live,
    pytest.mark.skipif(os.environ.get("MXMAP_LIVE") != "1", reason="set MXMAP_LIVE=1 to run live tests"),
]

CASSETTE_PATHS = sorted((Path(__file__).parents[1] / "golden" / "cassettes").glob("*.json"))
CASSETTES = [json.loads(path.read_text(encoding="utf-8")) for path in CASSETTE_PATHS]


@pytest.mark.parametrize(
    ("domain", "provider", "hq_country"),
    [
        ("microsoft.com", Provider.MS365, "us"),
        ("google.com", Provider.GOOGLE, "us"),
        ("admin.ch", Provider.OTHER, None),
    ],
    ids=["ms365", "google", "other-ch"],
)
async def test_live_classification(domain: str, provider: Provider, hq_country: str | None) -> None:
    async with AsyncClassifier() as classifier:
        result = await classifier.classify(domain)
    assert (result.provider, result.hq_country) == (provider, hq_country)
    assert result.score > 0.0


@pytest.mark.parametrize("cassette", CASSETTES, ids=[path.stem for path in CASSETTE_PATHS])
async def test_cassette_domains_keep_their_classification(cassette: dict[str, Any]) -> None:
    """The recorded domains still give their recorded provider. Other differences warn: re-record the cassette."""
    async with AsyncClassifier() as classifier:
        result = await classifier.classify(cassette["domain"])
    assert result.provider.value == cassette["expected"]["provider"]
    recorded = cassette["expected"]
    live = result.model_dump(mode="json")
    drift = {key: (recorded[key], live[key]) for key in ("mx_records", "mx_owner_countries", "null_mx", "rule")}
    drift = {key: pair for key, pair in drift.items() if pair[0] != pair[1]}
    if drift:
        warnings.warn(f"{cassette['domain']} drifted from its cassette: {drift}", stacklevel=2)


@pytest.mark.parametrize(
    "domain",
    ["cern.ch", "sap.com", "unibe.ch", "microsoft.com", "zh.ch"],
)
async def test_the_walk_finds_a_provider_one_level_down(domain: str) -> None:
    """Each domain delegates its SPF record to a subdomain that names Exchange Online.

    Without the delegation walk, none of these gives SPF evidence for ms365.
    """
    async with AsyncClassifier() as classifier:
        result = await classifier.classify(domain)
    spf = [e for e in result.evidence if e.kind is SignalKind.SPF and e.provider is Provider.MS365]
    assert spf, f"{domain}: no ms365 SPF evidence"
    assert any("→" in e.detail for e in spf), f"{domain}: the provider is named at the apex, not one level down"


async def test_the_walk_does_not_adopt_a_foreign_vendor() -> None:
    """``zh.ch`` includes ``_spf.atlassian.net``, whose own record includes ``amazonses.com``.

    That record names the senders of Atlassian. It must not give AWS evidence for zh.ch.
    """
    async with AsyncClassifier() as classifier:
        result = await classifier.classify("zh.ch")
    assert [e for e in result.evidence if e.kind is SignalKind.SPF and e.provider is Provider.MS365]
    assert not [e for e in result.evidence if e.kind is SignalKind.SPF and e.provider is Provider.AWS]


async def test_live_extended_scan_of_a_microsoft_tenant() -> None:
    """zh.ch: Microsoft 365 behind Swiss MX hosts, with a tenant in the EU region."""
    default = await AsyncClassifier().classify("zh.ch")
    async with AsyncClassifier(extended=True) as classifier:
        result = await classifier.classify("zh.ch")
    assert (default.extended, default.tenant_id) == (False, None)
    assert result.extended is True
    assert result.tenant_region == "EU"
    assert result.tenant_id is not None
    assert (result.provider, result.score, result.rule) == (default.provider, default.score, default.rule)
    assert (result.mx_owner_countries, result.hq_country) == (default.mx_owner_countries, default.hq_country)
    assert (result.mx_owner_countries, result.hq_country) == (["ch"], "us")


async def test_live_extended_scan_without_a_tenant() -> None:
    """winterthur.ch runs its own network and has no Microsoft tenant."""
    async with AsyncClassifier(extended=True) as classifier:
        result = await classifier.classify("winterthur.ch")
    assert (result.tenant_id, result.tenant_region) == (None, None)
    assert (result.hq_country, "us" in result.mx_owner_countries) == (None, False)
