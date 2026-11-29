"""Score stability table, and the rule table as a whole.

Every row of `CASES` pins ``(provider, score, rule)`` of `_aggregate` for one evidence
set. These values are the contract of the classifier. A change to them is a new major version.

The second half enumerates every signal set of one cloud provider in every MX state and
checks the rule table as a whole: no row shadows a later one, every rule is reached, and the
signal sets that reach each rule are the pinned ones.
"""

from collections.abc import Iterable
from dataclasses import dataclass
from itertools import combinations

import pytest

from mxmap import ClassificationResult, Evidence, MxRecord, Network, Provider, SignalKind
from mxmap.classifier import _CLOUD, _OPERATOR_KINDS, _PROVIDER_RULES, _aggregate

_S = SignalKind
_P = Provider
_MX = ("mx1.example.ch",)  # an MX host that no cloud provider claims: the other_mx and *_other_mx rows


@dataclass(frozen=True)
class Case:
    evidence: tuple[tuple[SignalKind, Provider], ...]
    provider: Provider
    score: float
    rule: str
    mx_hosts: tuple[str, ...] = _MX
    resolved: bool = True  # the MX hosts have an address


CASES: dict[str, Case] = {
    # the rule table
    "mx_spf": Case(((_S.MX, _P.MS365), (_S.SPF, _P.MS365)), _P.MS365, 0.90, "mx_spf"),
    "mx_only": Case(((_S.MX, _P.MS365),), _P.MS365, 0.80, "mx_only"),
    "spf_other_mx_dkim": Case(((_S.SPF, _P.MS365), (_S.DKIM, _P.MS365)), _P.MS365, 0.72, "spf_other_mx"),
    "spf_other_mx_autodiscover": Case(
        ((_S.SPF, _P.MS365), (_S.AUTODISCOVER, _P.MS365)), _P.MS365, 0.72, "spf_other_mx"
    ),
    "dkim_other_mx": Case(((_S.DKIM, _P.MS365),), _P.MS365, 0.65, "dkim_other_mx"),
    "autodiscover_only": Case(((_S.AUTODISCOVER, _P.MS365),), _P.MS365, 0.42, "autodiscover_only"),
    "other_mx": Case((), _P.OTHER, 0.80, "other_mx"),
    "other_mx_sender": Case(((_S.SPF, _P.MS365),), _P.OTHER, 0.60, "other_mx_sender"),
    "no_mx": Case((), _P.UNKNOWN, 0.0, "no_mx", mx_hosts=()),
    # without an MX host that has an address nothing receives mail either: mx_unresolved, whatever the signals
    "mx_unresolved": Case((), _P.UNKNOWN, 0.0, "mx_unresolved", resolved=False),
    "spf_alone_mx_unresolved": Case(((_S.SPF, _P.MS365),), _P.UNKNOWN, 0.0, "mx_unresolved", resolved=False),
    "dkim_mx_unresolved": Case(((_S.DKIM, _P.MS365),), _P.UNKNOWN, 0.0, "mx_unresolved", resolved=False),
    # without MX records nothing receives mail: no_mx, whatever the signals
    "dkim_without_mx_records": Case(((_S.DKIM, _P.MS365),), _P.UNKNOWN, 0.0, "no_mx", mx_hosts=()),
    "autodiscover_without_mx_records": Case(((_S.AUTODISCOVER, _P.MS365),), _P.UNKNOWN, 0.0, "no_mx", mx_hosts=()),
    "spf_without_mx_records": Case(((_S.SPF, _P.MS365),), _P.UNKNOWN, 0.0, "no_mx", mx_hosts=()),
    "asn_without_mx_records": Case(((_S.ASN, _P.MS365),), _P.UNKNOWN, 0.0, "no_mx", mx_hosts=()),
    # SPF alone elects nobody: it names a sender, and Teams can send for a domain hosted elsewhere
    "spf_asn_is_other": Case(((_S.SPF, _P.MS365), (_S.ASN, _P.MS365)), _P.OTHER, 0.60, "other_mx_sender"),
    "spf_of_no_cloud_is_other_mx": Case(((_S.SPF, _P.OTHER),), _P.OTHER, 0.80, "other_mx"),
    # boosts and cap
    "mx_spf_dkim": Case(((_S.MX, _P.MS365), (_S.SPF, _P.MS365), (_S.DKIM, _P.MS365)), _P.MS365, 0.92, "mx_spf"),
    "boost_two": Case(
        ((_S.MX, _P.MS365), (_S.SPF, _P.MS365), (_S.DKIM, _P.MS365), (_S.ASN, _P.MS365)),
        _P.MS365,
        0.94,
        "mx_spf",
    ),
    "all_kinds": Case(tuple((kind, _P.MS365) for kind in SignalKind), _P.MS365, 0.98, "mx_spf"),
    "dedupe": Case(((_S.MX, _P.MS365), (_S.MX, _P.MS365)), _P.MS365, 0.80, "mx_only"),
    # confirmation signals alone never elect a winner
    "asn_alone": Case(((_S.ASN, _P.AWS),), _P.OTHER, 0.80, "other_mx"),
    "dkim_key_alone": Case(((_S.DKIM_KEY, _P.GOOGLE),), _P.OTHER, 0.80, "other_mx"),
    "unknown_evidence_elects_nobody": Case(((_S.MX, _P.UNKNOWN),), _P.OTHER, 0.80, "other_mx"),
    "other_evidence_elects_nobody": Case(((_S.MX, _P.OTHER),), _P.OTHER, 0.80, "other_mx"),
    # confirmation signals boost a primary winner
    "mx_asn_dkim": Case(((_S.MX, _P.MS365), (_S.ASN, _P.MS365), (_S.DKIM, _P.MS365)), _P.MS365, 0.84, "mx_only"),
    "mx_asn": Case(((_S.MX, _P.MS365), (_S.ASN, _P.MS365)), _P.MS365, 0.82, "mx_only"),
    "mx_dkim_key": Case(((_S.MX, _P.GOOGLE), (_S.DKIM_KEY, _P.GOOGLE)), _P.GOOGLE, 0.82, "mx_only"),
    "mx_autodiscover": Case(((_S.MX, _P.MS365), (_S.AUTODISCOVER, _P.MS365)), _P.MS365, 0.82, "mx_only"),
    "mx_spf_asn": Case(((_S.MX, _P.MS365), (_S.SPF, _P.MS365), (_S.ASN, _P.MS365)), _P.MS365, 0.92, "mx_spf"),
    "mx_spf_autodiscover": Case(
        ((_S.MX, _P.MS365), (_S.SPF, _P.MS365), (_S.AUTODISCOVER, _P.MS365)), _P.MS365, 0.92, "mx_spf"
    ),
    # MX hosts that no cloud provider claims: the operator signals decide, the MX host does not
    "other_mx_dkim_asn": Case(((_S.DKIM, _P.MS365), (_S.ASN, _P.MS365)), _P.MS365, 0.67, "dkim_other_mx"),
    "other_mx_dkim_autodiscover_asn": Case(
        ((_S.DKIM, _P.MS365), (_S.AUTODISCOVER, _P.MS365), (_S.ASN, _P.MS365)),
        _P.MS365,
        0.69,
        "dkim_other_mx",
    ),
    "other_mx_autodiscover_asn": Case(
        ((_S.AUTODISCOVER, _P.MS365), (_S.ASN, _P.MS365)), _P.MS365, 0.44, "autodiscover_only"
    ),
    "other_mx_spf_autodiscover_asn": Case(
        ((_S.SPF, _P.MS365), (_S.AUTODISCOVER, _P.MS365), (_S.ASN, _P.MS365)),
        _P.MS365,
        0.74,
        "spf_other_mx",
    ),
    "other_mx_spf_dkim_autodiscover": Case(
        ((_S.SPF, _P.MS365), (_S.DKIM, _P.MS365), (_S.AUTODISCOVER, _P.MS365)), _P.MS365, 0.74, "spf_other_mx"
    ),
    # competing providers: a provider's own MX beats everything, then operator signals beat a
    # sender, then the primary weights, then order
    "more_primary_signals_win": Case(
        ((_S.MX, _P.MS365), (_S.SPF, _P.MS365), (_S.DKIM_KEY, _P.GOOGLE)), _P.MS365, 0.90, "mx_spf"
    ),
    "asn_does_not_change_winner": Case(((_S.MX, _P.GOOGLE), (_S.ASN, _P.MS365)), _P.GOOGLE, 0.80, "mx_only"),
    "dkim_google_asn_ms365": Case(((_S.DKIM, _P.GOOGLE), (_S.ASN, _P.MS365)), _P.GOOGLE, 0.65, "dkim_other_mx"),
    "autodiscover_beats_asn": Case(
        ((_S.AUTODISCOVER, _P.MS365), (_S.ASN, _P.AWS)), _P.MS365, 0.42, "autodiscover_only"
    ),
    "operator_beats_sender": Case(((_S.SPF, _P.GOOGLE), (_S.DKIM, _P.MS365)), _P.MS365, 0.65, "dkim_other_mx"),
    "operator_beats_sender_regardless_of_order": Case(
        ((_S.SPF, _P.GOOGLE), (_S.MX, _P.MS365)), _P.MS365, 0.80, "mx_only"
    ),
    "dkim_beats_spf_and_asn": Case(
        ((_S.SPF, _P.GOOGLE), (_S.DKIM, _P.MS365), (_S.ASN, _P.MS365)),
        _P.MS365,
        0.67,
        "dkim_other_mx",
    ),
    "dkim_beats_autodiscover": Case(
        ((_S.AUTODISCOVER, _P.MS365), (_S.DKIM, _P.GOOGLE)), _P.GOOGLE, 0.65, "dkim_other_mx"
    ),
    "mx_beats_dkim_and_autodiscover": Case(
        ((_S.MX, _P.GOOGLE), (_S.DKIM, _P.MS365), (_S.AUTODISCOVER, _P.MS365)), _P.GOOGLE, 0.80, "mx_only"
    ),
    "mx_beats_spf_and_dkim": Case(
        ((_S.MX, _P.GOOGLE), (_S.SPF, _P.MS365), (_S.DKIM, _P.MS365)), _P.GOOGLE, 0.80, "mx_only"
    ),
    "mx_beats_spf_and_dkim_regardless_of_order": Case(
        ((_S.SPF, _P.MS365), (_S.DKIM, _P.MS365), (_S.MX, _P.GOOGLE)), _P.GOOGLE, 0.80, "mx_only"
    ),
    "insertion_order_tie": Case(((_S.MX, _P.MS365), (_S.MX, _P.GOOGLE)), _P.MS365, 0.80, "mx_only"),
    "insertion_order_tie_dkim": Case(((_S.DKIM, _P.GOOGLE), (_S.DKIM, _P.MS365)), _P.GOOGLE, 0.65, "dkim_other_mx"),
}


def _ev(kind: SignalKind, provider: Provider) -> Evidence:
    return Evidence(kind=kind, provider=provider, detail="test", value="test")


def _classify(
    evidence: Iterable[tuple[SignalKind, Provider]], mx_hosts: tuple[str, ...] = _MX, resolved: bool = True
) -> ClassificationResult:
    records = [MxRecord(preference=10, host=host) for host in mx_hosts]
    networks = [Network(host=host, address="192.0.2.1") for host in mx_hosts if resolved]
    return _aggregate([_ev(kind, provider) for kind, provider in evidence], mx_records=records, mx_networks=networks)


@pytest.mark.parametrize("case", list(CASES.values()), ids=list(CASES))
def test_score_table(case: Case) -> None:
    result = _classify(case.evidence, case.mx_hosts, case.resolved)
    assert (result.provider, result.rule) == (case.provider, case.rule)
    assert result.score == pytest.approx(case.score, abs=1e-9)
    assert [(item.kind, item.provider) for item in result.evidence] == list(case.evidence)
    assert result.mx_hosts == list(case.mx_hosts)
    assert (result.mx_owner_countries, result.spf_record, result.domain) == ([], "", "")
    assert result.hq_country == ("us" if case.provider in (_P.MS365, _P.GOOGLE, _P.AWS) else None)
    assert result.failed_lookups == []


@pytest.mark.parametrize(
    ("evidence", "possible"),
    [
        (((_S.SPF, _P.MS365),), [_P.MS365]),
        (((_S.ASN, _P.GOOGLE), (_S.SPF, _P.MS365), (_S.SPF, _P.GOOGLE)), [_P.GOOGLE, _P.MS365]),
        (((_S.DKIM_KEY, _P.GOOGLE),), []),  # a website builder publishes a key for every customer
        (((_S.ASN, _P.AWS),), []),  # the MX host runs in the network of AWS: hosting, not a gateway
        (((_S.SPF, _P.OTHER),), []),
        (((_S.SPF, _P.MS365), (_S.DKIM, _P.MS365), (_S.SPF, _P.GOOGLE)), []),  # a cloud provider won
    ],
    ids=["spf", "two-senders", "dkim-key", "asn", "not-a-cloud", "elected"],
)
def test_possible_providers_are_the_spf_senders_beside_other_mx(
    evidence: tuple[tuple[SignalKind, Provider], ...], possible: list[Provider]
) -> None:
    assert _classify(evidence).possible_providers == possible
    assert _classify(evidence, resolved=False).possible_providers == []


def test_countries_and_spf_never_change_the_verdict() -> None:
    evidence = [_ev(_S.SPF, _P.MS365), _ev(_S.DKIM, _P.MS365)]
    records = [MxRecord(preference=10, host=_MX[0])]
    networks = [Network(host=_MX[0], address="192.0.2.1", owner_country="ch")]
    plain = _aggregate(evidence, mx_records=records, mx_networks=networks)
    dressed = _aggregate(
        evidence, mx_records=records, mx_networks=networks, mx_owner_countries=["ch"], spf_record="v=spf1 -all"
    )
    assert (dressed.provider, dressed.score, dressed.rule) == (plain.provider, plain.score, plain.rule)
    assert (dressed.mx_owner_countries, dressed.hq_country) == (["ch"], "us")


def test_failed_lookups_are_stored_and_do_not_change_the_score() -> None:
    evidence = [_ev(_S.MX, _P.MS365), _ev(_S.SPF, _P.MS365)]
    complete = _aggregate(evidence)
    incomplete = _aggregate(evidence, failed_lookups=("example.com/TXT",))
    assert incomplete.failed_lookups == ["example.com/TXT"]
    assert incomplete.incomplete is True
    assert (incomplete.provider, incomplete.score, incomplete.rule) == (
        complete.provider,
        complete.score,
        complete.rule,
    )


def test_domain_and_null_mx_are_stored() -> None:
    result = _aggregate([], domain="example.com", null_mx=True)
    assert (result.domain, result.null_mx) == ("example.com", True)


# Every signal set of one cloud provider, in the three MX states: hosts with an address, hosts
# without, no records.
_SUBSETS = [frozenset(kinds) for n in range(len(SignalKind) + 1) for kinds in combinations(SignalKind, n)]


def _verdict(
    signals: frozenset[SignalKind], mx_hosts: tuple[str, ...] = _MX, resolved: bool = True
) -> tuple[Provider, float, str]:
    result = _classify([(kind, _P.MS365) for kind in signals], mx_hosts, resolved)
    return result.provider, result.score, result.rule


_RESOLVED = {signals: _verdict(signals) for signals in _SUBSETS}
_UNRESOLVED = {signals: _verdict(signals, resolved=False) for signals in _SUBSETS}
_NO_MX = {signals: _verdict(signals, mx_hosts=()) for signals in _SUBSETS}

RULES = frozenset(rule for verdicts in (_RESOLVED, _UNRESOLVED, _NO_MX) for _, _, rule in verdicts.values())
"""Every rule that the classifier reaches."""

# The minimal signal sets that reach each rule when an MX host has an address. SPF alone elects
# nobody, so spf_other_mx needs DKIM or autodiscover beside it.
REACHED_BY: dict[str, set[frozenset[SignalKind]]] = {
    "mx_spf": {frozenset({_S.MX, _S.SPF})},
    "mx_only": {frozenset({_S.MX})},
    "spf_other_mx": {frozenset({_S.SPF, _S.DKIM}), frozenset({_S.SPF, _S.AUTODISCOVER})},
    "dkim_other_mx": {frozenset({_S.DKIM})},
    "autodiscover_only": {frozenset({_S.AUTODISCOVER})},
    "other_mx": {frozenset()},
    "other_mx_sender": {frozenset({_S.SPF})},
}


def test_table_covers_every_rule_name() -> None:
    assert {case.rule for case in CASES.values()} == RULES


def test_no_row_is_shadowed() -> None:
    """The first matching row wins. A row whose signals include an earlier row's never matches."""
    for i, rule in enumerate(_PROVIDER_RULES):
        for earlier in _PROVIDER_RULES[:i]:
            assert not earlier.signals <= rule.signals, f"{earlier.name} shadows {rule.name}"


def test_signal_sets_that_reach_each_rule() -> None:
    reached: dict[str, set[frozenset[SignalKind]]] = {rule: set() for rule in REACHED_BY}
    for signals, (_, _, rule) in _RESOLVED.items():
        reached[rule].add(signals)
    minimal = {rule: {s for s in sets if not any(o < s for o in sets)} for rule, sets in reached.items()}
    assert minimal == REACHED_BY


def test_no_operator_kind_reaches_no_cloud_row() -> None:
    for signals in _SUBSETS:
        if not signals & _OPERATOR_KINDS:
            other = (0.60, "other_mx_sender") if _S.SPF in signals else (0.80, "other_mx")
            assert _RESOLVED[signals] == (_P.OTHER, *other), signals


def test_mx_state_decides_before_the_signals() -> None:
    for signals in _SUBSETS:
        assert _NO_MX[signals] == (_P.UNKNOWN, 0.0, "no_mx"), signals
        assert _UNRESOLVED[signals] == (_P.UNKNOWN, 0.0, "mx_unresolved"), signals


def test_a_signal_never_lowers_a_cloud_score() -> None:
    for signals, (provider, score, _) in _RESOLVED.items():
        if provider in _CLOUD:
            for kind in set(SignalKind) - signals:
                more_provider, more_score, _ = _RESOLVED[signals | {kind}]
                assert (more_provider, more_score >= score) == (provider, True), (signals, kind)
    # autodiscover alone: the row requires nothing, so the autodiscover signal itself is the boost
    cloud = [score for provider, score, _ in _RESOLVED.values() if provider in _CLOUD]
    assert [min(cloud), max(cloud)] == pytest.approx([0.42, 0.98])
