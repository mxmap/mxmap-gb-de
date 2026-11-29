import dataclasses
from collections.abc import Sequence

import pytest

from mxmap import Provider
from mxmap.signatures import SIGNATURES, match_patterns


@pytest.mark.parametrize(
    ("value", "patterns", "expected"),
    [
        ("mail.protection.outlook.com", ("*.outlook.com",), True),
        ("mx.example.com", ("*.outlook.com",), False),
        ("MAIL.PROTECTION.OUTLOOK.COM", ("*.outlook.com",), True),
        ("", ("*.outlook.com",), False),
        ("mail.protection.outlook.com", (), False),
        ("", (), False),
        ("smtp.google.com", ("smtp.google.com",), True),
        ("mail.protection.outlook.com.attacker.example", ("*.mail.protection.outlook.com",), False),
        ("mx.notgooglemail.com", ("*.googlemail.com",), False),
        ("inbound-smtp.eu-west-1.amazonaws.com", ("inbound-smtp.*.amazonaws.com",), True),
        ("ec2-3-120-1-2.eu-central-1.compute.amazonaws.com", ("inbound-smtp.*.amazonaws.com",), False),
        ("aspmx.l.google.com", ("*.google.com", "*.googlemail.com"), True),
        ("alt.googlemail.com", ("*.google.com", "*.googlemail.com"), True),
        ("aspmx.l.google.com", ["*.google.com"], True),
    ],
    ids=[
        "hit",
        "miss",
        "upper-value",
        "empty-value",
        "empty-patterns",
        "both-empty",
        "exact",
        "lookalike-suffix",
        "lookalike-label",
        "region-wildcard",
        "ec2-host",
        "first-pattern",
        "second-pattern",
        "list-patterns",
    ],
)
def test_match_patterns(value: str, patterns: Sequence[str], expected: bool) -> None:
    assert match_patterns(value, patterns) is expected


def test_signatures_cover_the_three_cloud_providers() -> None:
    assert [sig.provider for sig in SIGNATURES] == [Provider.MS365, Provider.GOOGLE, Provider.AWS]
    assert all(sig.spf_includes for sig in SIGNATURES)


@pytest.mark.parametrize(
    ("provider", "attribute", "expected"),
    [
        (Provider.MS365, "mx_patterns", ("*.mail.protection.outlook.com", "*.mx.microsoft")),
        (Provider.MS365, "dkim_selectors", ("selector1", "selector2")),
        (Provider.MS365, "asns", (8075,)),
        (Provider.GOOGLE, "mx_patterns", ("aspmx.l.google.com", "smtp.google.com")),
        (Provider.GOOGLE, "asns", (15169, 396982)),
        (Provider.AWS, "mx_patterns", ("inbound-smtp.*.amazonaws.com",)),
        (Provider.AWS, "autodiscover_patterns", ("*.awsapps.com",)),
        (Provider.AWS, "dkim_selectors", ()),
        (Provider.AWS, "asns", (16509, 14618)),
    ],
    ids=lambda v: v if isinstance(v, str) else None,
)
def test_signature_data(provider: Provider, attribute: str, expected: tuple[object, ...]) -> None:
    sig = next(s for s in SIGNATURES if s.provider is provider)
    actual: tuple[object, ...] = getattr(sig, attribute)
    assert set(expected) <= set(actual)
    if provider is Provider.AWS:
        # SES receives on one host pattern, for WorkMail too; AWS queries no DKIM selector
        assert actual == expected


def test_every_signature_names_its_home_country() -> None:
    """The headquarters country of the provider becomes `hq_country` on every result it wins."""
    assert [(sig.provider, sig.hq_country) for sig in SIGNATURES] == [
        (Provider.MS365, "us"),
        (Provider.GOOGLE, "us"),
        (Provider.AWS, "us"),
    ]


def test_data_is_frozen() -> None:
    with pytest.raises(dataclasses.FrozenInstanceError):
        SIGNATURES[0].hq_country = "ch"  # type: ignore[misc]
    assert isinstance(SIGNATURES, tuple)


PATTERN_FIELDS = (
    "mx_patterns",
    "spf_includes",
    "dkim_selectors",
    "dkim_cname_patterns",
    "dkim_txt_selectors",
    "autodiscover_patterns",
)


def test_patterns_are_lower_case_and_not_empty() -> None:
    for sig in SIGNATURES:
        for field in PATTERN_FIELDS:
            patterns: tuple[str, ...] = getattr(sig, field)
            for pattern in patterns:
                assert pattern, (sig.provider, field)
                assert pattern == pattern.strip().lower(), (sig.provider, field, pattern)
        assert sig.hq_country == sig.hq_country.strip().lower()
        assert len(sig.hq_country) == 2


def test_asns_and_dkim_selectors_belong_to_one_provider() -> None:
    asns = [asn for sig in SIGNATURES for asn in sig.asns]
    assert len(asns) == len(set(asns))
    selectors = [selector for sig in SIGNATURES for selector in sig.dkim_selectors]
    assert len(selectors) == len(set(selectors))


def test_provider_patterns_do_not_overlap() -> None:
    for field in PATTERN_FIELDS:
        for sig in SIGNATURES:
            for other in SIGNATURES:
                if other is sig:
                    continue
                mine: tuple[str, ...] = getattr(sig, field)
                theirs: tuple[str, ...] = getattr(other, field)
                for pattern in mine:
                    assert not match_patterns(pattern, theirs), (field, sig.provider, pattern, other.provider)
