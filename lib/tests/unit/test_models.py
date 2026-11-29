import pytest
from pydantic import BaseModel, ValidationError

from mxmap import Check, ClassificationResult, Evidence, Network, Provider, SignalKind


def test_provider_values() -> None:
    assert [p.value for p in Provider] == ["ms365", "google", "aws", "other", "unknown"]


def test_signal_kind_values() -> None:
    assert [k.value for k in SignalKind] == [
        "mx",
        "spf",
        "dkim",
        "dkim_key",
        "autodiscover",
        "asn",
    ]


def test_check_values() -> None:
    assert [c.value for c in Check] == ["tenant"]


def test_enums_format_as_values() -> None:
    assert f"{Provider.MS365}" == "ms365"
    assert str(SignalKind.DKIM_KEY) == "dkim_key"
    assert str(Check.TENANT) == "tenant"


def test_network_defaults_and_dump() -> None:
    network = Network(host="mx.example.com", address="192.0.2.1")
    assert (network.asn, network.as_name, network.owner_country) == (None, "", None)
    assert network.model_dump(mode="json") == {
        "host": "mx.example.com",
        "address": "192.0.2.1",
        "asn": None,
        "as_name": "",
        "owner_country": None,
    }
    assert Network.model_validate_json(network.model_dump_json()) == network


def test_network_is_frozen() -> None:
    network = Network(host="mx.example.com", address="192.0.2.1", asn=3303)
    with pytest.raises(ValidationError, match="frozen"):
        network.asn = 1  # type: ignore[misc]


def test_evidence_dump() -> None:
    ev = Evidence(kind=SignalKind.MX, provider=Provider.MS365, detail="MX matches", value="mx.example")
    assert ev.model_dump(mode="json") == {
        "kind": "mx",
        "provider": "ms365",
        "detail": "MX matches",
        "value": "mx.example",
    }
    assert Evidence.model_validate_json(ev.model_dump_json()) == ev


def test_evidence_is_frozen() -> None:
    ev = Evidence(kind=SignalKind.MX, provider=Provider.MS365, detail="x", value="y")
    with pytest.raises(ValidationError, match="frozen"):
        ev.value = "z"  # type: ignore[misc]


def test_classification_result_defaults_and_key_set() -> None:
    result = ClassificationResult(provider=Provider.UNKNOWN, score=0.0)
    assert result.rule == ""
    assert result.possible_providers == []
    assert result.evidence == []
    assert result.mx_records == []
    assert result.mx_hosts == []
    assert result.mx_owner_countries == []
    assert result.null_mx is False
    assert result.spf_record == ""
    assert result.domain == ""
    assert result.failed_lookups == []
    assert result.failed_checks == []
    assert result.incomplete is False
    assert result.hq_country is None
    assert result.mx_networks == []
    assert result.extended is False
    assert (result.tenant_id, result.tenant_region) == (None, None)
    assert list(result.model_dump(mode="json")) == [
        "domain",
        "provider",
        "hq_country",
        "score",
        "rule",
        "possible_providers",
        "evidence",
        "mx_records",
        "null_mx",
        "mx_networks",
        "mx_owner_countries",
        "spf_record",
        "failed_lookups",
        "extended",
        "tenant_id",
        "tenant_region",
        "failed_checks",
    ]


def test_classification_result_incomplete() -> None:
    result = ClassificationResult(provider=Provider.UNKNOWN, score=0.0, failed_lookups=["example.com/MX"])
    assert result.incomplete is True
    assert ClassificationResult(provider=Provider.UNKNOWN, score=0.0, failed_checks=[Check.TENANT]).incomplete
    assert result.model_dump(mode="json")["failed_lookups"] == ["example.com/MX"]
    assert ClassificationResult.model_validate_json(result.model_dump_json()) == result


@pytest.mark.parametrize("score", [1.5, -0.1], ids=["too-high", "too-low"])
def test_classification_result_score_bounds(score: float) -> None:
    with pytest.raises(ValidationError, match="score"):
        ClassificationResult(provider=Provider.MS365, score=score)


def test_classification_result_is_frozen() -> None:
    result = ClassificationResult(provider=Provider.MS365, score=0.9, mx_owner_countries=["us"])
    with pytest.raises(ValidationError, match="frozen"):
        result.mx_owner_countries = []  # type: ignore[misc]


def _shape(model: type[BaseModel]) -> dict[str, tuple[str, bool]]:
    return {name: (str(field.annotation), field.is_required()) for name, field in model.model_fields.items()}


def test_model_fields_are_stable() -> None:
    assert _shape(Evidence) == {
        "kind": ("<enum 'SignalKind'>", True),
        "provider": ("<enum 'Provider'>", True),
        "detail": ("<class 'str'>", True),
        "value": ("<class 'str'>", True),
    }
    assert _shape(ClassificationResult) == {
        "domain": ("<class 'str'>", False),
        "provider": ("<enum 'Provider'>", True),
        "hq_country": ("str | None", False),
        "score": ("<class 'float'>", True),
        "rule": ("<class 'str'>", False),
        "possible_providers": ("list[mxmap.models.Provider]", False),
        "evidence": ("list[mxmap.models.Evidence]", False),
        "mx_records": ("list[mxmap.models.MxRecord]", False),
        "null_mx": ("<class 'bool'>", False),
        "mx_networks": ("list[mxmap.models.Network]", False),
        "mx_owner_countries": ("list[str]", False),
        "spf_record": ("<class 'str'>", False),
        "failed_lookups": ("list[str]", False),
        "extended": ("<class 'bool'>", False),
        "tenant_id": ("str | None", False),
        "tenant_region": ("str | None", False),
        "failed_checks": ("list[mxmap.models.Check]", False),
    }
    assert _shape(Network) == {
        "host": ("<class 'str'>", True),
        "address": ("<class 'str'>", True),
        "asn": ("int | None", False),
        "as_name": ("<class 'str'>", False),
        "owner_country": ("str | None", False),
    }
