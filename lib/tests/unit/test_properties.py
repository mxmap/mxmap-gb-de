"""Properties that must hold for any input, checked with Hypothesis.

The score table pins values for chosen inputs. These tests pin relations for all inputs.
"""

from hypothesis import assume, given
from hypothesis import strategies as st

from mxmap import Check, Evidence, MxRecord, Network, Provider, SignalKind
from mxmap._normalize import normalize_domain
from mxmap.classifier import _CLOUD, _OPERATOR_KINDS, _aggregate, _primary_score, _signals_by_provider
from mxmap.probes import (
    TenantLookup,
    _next_chains,
    _parse_as_name,
    _parse_cymru,
    _SpfHop,
    extract_spf_evidence,
    spf_targets,
)
from mxmap.signatures import match_patterns
from tests.unit.test_classifier_rules import RULES

PRIMARY = {SignalKind.MX, SignalKind.SPF, SignalKind.DKIM, SignalKind.AUTODISCOVER}

ascii_text = st.text(alphabet=st.characters(min_codepoint=32, max_codepoint=126))
evidence_lists = st.lists(
    st.builds(
        Evidence,
        kind=st.sampled_from(list(SignalKind)),
        provider=st.sampled_from(list(Provider)),
        detail=st.just("t"),
        value=st.just("t"),
    ),
    max_size=12,
)
mx_records_lists = st.sampled_from([[], [MxRecord(preference=10, host="mx.example")]])
resolved = st.booleans()  # whether the MX host has an address
countries_lists = st.lists(st.sampled_from(["ch", "de", "us"]), max_size=3, unique=True)
spf_records = st.sampled_from(["", "v=spf1 -all"])
confirmation_kinds = st.sampled_from(sorted(set(SignalKind) - PRIMARY))
tenants = st.builds(
    TenantLookup,
    st.sampled_from([None, "75a34008-d7d1-4924-8e78-31fea86f6e68"]),
    st.sampled_from([None, "EU"]),
    failed=st.booleans(),
)


def _networks(mx_records: list[MxRecord], resolved: bool) -> list[Network]:
    return [Network(host=record.host, address="192.0.2.1") for record in mx_records if resolved]


def _verdict(
    evidence: list[Evidence], mx_records: list[MxRecord], resolved: bool = True
) -> tuple[Provider, float, str]:
    result = _aggregate(evidence, mx_records=mx_records, mx_networks=_networks(mx_records, resolved))
    return result.provider, result.score, result.rule


@given(evidence_lists, mx_records_lists, resolved, countries_lists, spf_records)
def test_result_is_well_formed(
    evidence: list[Evidence], mx_records: list[MxRecord], resolved: bool, countries: list[str], spf_record: str
) -> None:
    networks = _networks(mx_records, resolved)
    result = _aggregate(
        evidence, mx_records=mx_records, mx_networks=networks, mx_owner_countries=countries, spf_record=spf_record
    )
    assert 0.0 <= result.score <= 1.0
    assert result.rule in RULES
    assert result.evidence == evidence
    assert (result.mx_records, result.mx_owner_countries, result.spf_record) == (mx_records, countries, spf_record)
    operator_signals = [e for e in evidence if e.provider in _CLOUD and e.kind in _OPERATOR_KINDS]
    senders = {e.provider for e in evidence if e.provider in _CLOUD and e.kind is SignalKind.SPF}
    expected_possible = senders if result.provider is Provider.OTHER else set()
    assert set(result.possible_providers) == expected_possible
    assert len(result.possible_providers) == len(expected_possible)
    if not mx_records:
        assert (result.provider, result.score, result.rule) == (Provider.UNKNOWN, 0.0, "no_mx")
        assert result.hq_country is None
    elif not networks:
        assert (result.provider, result.score, result.rule) == (Provider.UNKNOWN, 0.0, "mx_unresolved")
        assert result.hq_country is None
    elif result.provider in _CLOUD:
        assert any(e.provider is result.provider for e in operator_signals)
        assert result.hq_country == "us"
    else:
        other = (0.60, "other_mx_sender") if senders else (0.80, "other_mx")
        assert (result.provider, result.score, result.rule) == (Provider.OTHER, *other)
        assert not operator_signals
        assert result.hq_country is None


@given(evidence_lists, mx_records_lists, countries_lists, spf_records)
def test_countries_and_spf_never_change_the_verdict(
    evidence: list[Evidence], mx_records: list[MxRecord], countries: list[str], spf_record: str
) -> None:
    dressed = _aggregate(
        evidence,
        mx_records=mx_records,
        mx_networks=_networks(mx_records, True),
        mx_owner_countries=countries,
        spf_record=spf_record,
    )
    assert (dressed.provider, dressed.score, dressed.rule) == _verdict(evidence, mx_records)


@given(evidence_lists, mx_records_lists)
def test_duplicate_unknown_and_other_evidence_change_nothing(
    evidence: list[Evidence], mx_records: list[MxRecord]
) -> None:
    noise = [
        Evidence(kind=kind, provider=provider, detail="t", value="t")
        for kind in SignalKind
        for provider in (Provider.UNKNOWN, Provider.OTHER)
    ]
    assert _verdict([*evidence, *evidence, *noise], mx_records) == _verdict(evidence, mx_records)


@given(evidence_lists, mx_records_lists, confirmation_kinds)
def test_confirmation_evidence_for_the_winner_never_lowers_the_score(
    evidence: list[Evidence], mx_records: list[MxRecord], kind: SignalKind
) -> None:
    provider, score, _ = _verdict(evidence, mx_records)
    assume(provider in _CLOUD)
    extra = Evidence(kind=kind, provider=provider, detail="t", value="t")
    after_provider, after_score, _ = _verdict([*evidence, extra], mx_records)
    assert after_provider is provider
    assert after_score >= score


@given(evidence_lists, mx_records_lists, st.data())
def test_evidence_order_only_matters_for_ties(
    evidence: list[Evidence], mx_records: list[MxRecord], data: st.DataObject
) -> None:
    scores = [_primary_score(kinds) for kinds in _signals_by_provider(evidence).values()]
    scores = [score for score in scores if score > 0]
    assume(len({round(score, 9) for score in scores}) == len(scores))
    shuffled = data.draw(st.permutations(evidence))
    assert _verdict(shuffled, mx_records) == _verdict(evidence, mx_records)


# SPF names a sender, and the confirmation signals name nobody's mailboxes. Without MX, DKIM,
# or autodiscover for a cloud provider, the MX hosts belong to somebody else.
sender_and_confirmation_evidence = evidence_lists.map(
    lambda evidence: [e for e in evidence if not (e.kind in _OPERATOR_KINDS and e.provider in _CLOUD)]
)


@given(sender_and_confirmation_evidence, mx_records_lists, resolved)
def test_spf_and_confirmations_alone_elect_nobody(
    evidence: list[Evidence], mx_records: list[MxRecord], resolved: bool
) -> None:
    provider, _, rule = _verdict(evidence, mx_records, resolved)
    if not mx_records:
        expected = (Provider.UNKNOWN, "no_mx")
    elif not resolved:
        expected = (Provider.UNKNOWN, "mx_unresolved")
    elif any(e.provider in _CLOUD and e.kind is SignalKind.SPF for e in evidence):
        expected = (Provider.OTHER, "other_mx_sender")
    else:
        expected = (Provider.OTHER, "other_mx")
    assert (provider, rule) == expected


labels = st.from_regex(r"[a-z0-9]([a-z0-9-]{0,8}[a-z0-9])?", fullmatch=True)  # RFC 1123: no hyphen at the ends
domains = st.lists(labels, min_size=1, max_size=4).map(".".join)


@given(domains, st.booleans(), st.sampled_from(["", " ", "\t"]), st.booleans())
def test_normalize_domain_gives_the_canonical_form(domain: str, trailing_dot: bool, pad: str, upper: bool) -> None:
    decorated = f"{pad}{domain.upper() if upper else domain}{'.' if trailing_dot else ''}{pad}"
    assert normalize_domain(decorated) == domain
    assert normalize_domain(domain) == domain


@given(ascii_text, st.lists(ascii_text, max_size=4))
def test_match_patterns_is_case_insensitive(value: str, patterns: list[str]) -> None:
    """The patterns are lower case by contract. The value can come in any case."""
    lower = [p.lower() for p in patterns]
    assert match_patterns(value.upper(), lower) == match_patterns(value, lower)


@given(ascii_text)
def test_extract_spf_evidence_is_case_insensitive(spf: str) -> None:
    kinds = [(e.kind, e.provider) for e in extract_spf_evidence(spf)]
    assert kinds == [(e.kind, e.provider) for e in extract_spf_evidence(spf.upper())]


@given(ascii_text)
def test_spf_targets_are_lower_case(spf: str) -> None:
    assert spf_targets(spf) == [target.lower() for target in spf_targets(spf.upper())]


@given(ascii_text)
def test_the_walk_stays_in_the_domain_namespace(spf: str) -> None:
    """A foreign record names the senders of its own owner. The walk never reads one."""
    chains = _next_chains("e.example", [_SpfHop((), spf)], set())
    assert all(path[-1] == "e.example" or path[-1].endswith(".e.example") for path in chains)


@given(ascii_text)
def test_the_walk_reads_no_macro_and_no_target_twice(spf: str) -> None:
    chains = _next_chains("e.example", [_SpfHop((), spf)], set())
    targets = [path[-1] for path in chains]
    assert all("%" not in target for target in targets)
    assert len(targets) == len(set(targets))


@given(ascii_text)
def test_parse_cymru_never_raises(txt: str) -> None:
    record = _parse_cymru(txt)
    assert record is None or len(record.asns) > 0
    assert record is None or record.country_code == record.country_code.lower()


@given(evidence_lists, mx_records_lists, countries_lists, tenants)
def test_the_extended_check_changes_no_other_field(
    evidence: list[Evidence], mx_records: list[MxRecord], countries: list[str], tenant: TenantLookup
) -> None:
    """An extended run adds its own fields. Every other field stays the same."""
    plain = _aggregate(evidence, mx_records=mx_records, mx_owner_countries=countries)
    extended = _aggregate(evidence, mx_records=mx_records, mx_owner_countries=countries, tenant=tenant)
    assert (plain.extended, extended.extended) == (False, True)
    own = {
        "extended": True,
        "tenant_id": tenant.tenant_id,
        "tenant_region": tenant.region,
        "failed_checks": [Check.TENANT] if tenant.failed else [],
    }
    assert extended == plain.model_copy(update=own)


@given(ascii_text)
def test_parse_as_name_never_raises(txt: str) -> None:
    name = _parse_as_name(txt)
    assert name == name.strip()
