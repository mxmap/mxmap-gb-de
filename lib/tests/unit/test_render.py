"""The terminal views: the card and the overview table."""

from __future__ import annotations

import io
from typing import Any

import pytest
from rich.console import Console

from mxmap import Check, ClassificationResult, Evidence, MxRecord, Network, Provider, SignalKind
from mxmap._render import SUMMARIES, _cell, card, columns, mx_site, organisation, overview, summary, verdict_summary
from tests.fakes import AS_SWISSCOM_NAME, NOT_EXTENDED, TENANT_ID, framed_rows
from tests.fakes import result as _result
from tests.unit.test_classifier_rules import RULES

MICROSOFT_LINE = "AS8075 Microsoft Corporation  owner us"


def _render(renderable: Any, width: int = 160) -> str:
    buffer = io.StringIO()
    Console(file=buffer, force_terminal=False, width=width, color_system=None).print(renderable)
    return buffer.getvalue()


def test_columns_follow_the_extended_flag() -> None:
    assert [h for h, _ in columns(["a.example"], [], extended=False)] == [
        "domain",
        "mail",
        "score",
        "summary",
        "hq",
        "mx-owner",
    ]
    assert [h for h, _ in columns(["a.example"], [], extended=True)] == [
        "domain",
        "mail",
        "score",
        "summary",
        "hq",
        "mx-owner",
        "tenant",
    ]


def test_columns_have_the_width_of_their_content() -> None:
    names = ["a.example", "much-longer.example"]
    widths = dict(columns(names, [_result()], extended=False))
    assert widths == {
        "domain": len("much-longer.example"),
        "mail": 7,
        "score": 5,
        "summary": len("MX at MS365"),
        "hq": 2,
        "mx-owner": 8,
    }
    assert dict(columns([], [], extended=False))["domain"] == len("domain")
    many = _result(mx_owner_countries=["ch", "de", "gb", "us"])
    widths = dict(columns(names, [_result(), many], extended=True))
    assert (widths["mx-owner"], widths["tenant"]) == (len("ch,de,gb,us"), len("tenant"))


def test_cells_of_the_overview() -> None:
    result = _result(mx_owner_countries=["ch", "gb"])
    assert str(_cell(result, "score")) == "0.94"
    assert str(_cell(result, "summary")) == "MX at MS365"
    assert str(_cell(result, "hq")) == "us"
    assert str(_cell(result, "mx-owner")) == "ch,gb"
    assert str(_cell(result, "tenant")) == "EU"
    assert str(_cell(_result(tenant_region=None), "tenant")) == "?"
    empty = _result(tenant_id=None, tenant_region=None, mx_owner_countries=[], hq_country=None)
    assert [str(_cell(empty, h)) for h in ("hq", "mx-owner", "tenant")] == ["-"] * 3
    no_answer = _result(tenant_id=None, tenant_region=None, failed_checks=[Check.TENANT])
    assert str(_cell(no_answer, "tenant")) == "?"  # a miss, not a "no"


def test_every_rule_has_a_summary() -> None:
    assert set(SUMMARIES) == RULES
    possible = _result(
        provider=Provider.OTHER, rule="other_mx_sender", possible_providers=[Provider.MS365, Provider.GOOGLE]
    )
    assert verdict_summary(possible) == "maybe MS365 or Google via own servers"
    gateway = [MxRecord(preference=10, host="mx01.hornetsecurity.com"), MxRecord(preference=20, host="mx.a.example")]
    assert verdict_summary(_result(rule="spf_other_mx", mx_records=gateway)) == "MS365 via hornetsecurity.com"
    assert verdict_summary(_result(provider=Provider.OTHER, rule="other_mx")) == "MX at own servers"


@pytest.mark.parametrize(
    ("domain", "host", "site"),
    [
        ("a.example", "mx01.hornetsecurity.com", "hornetsecurity.com"),
        ("a.example", "mx.a.example", "own servers"),
        ("sub.a.example", "mx.a.example", "own servers"),  # the same site
        ("wien.gv.at", "mx.wien.gv.at", "own servers"),
        ("a.example", "mx.b.co.uk", "b.co.uk"),
        ("a.example", "mx.sbb.ch", "sbb.ch"),  # a short name is not a second level
    ],
)
def test_mx_site(domain: str, host: str, site: str) -> None:
    assert mx_site(_result(domain, mx_records=[MxRecord(preference=10, host=host)])) == site
    assert mx_site(_result(domain, mx_records=[])) == ""
    null_mx = _result(provider=Provider.UNKNOWN, rule="no_mx", null_mx=True)
    assert verdict_summary(null_mx) == "null MX: no mail"
    assert [verdict_summary(_result(rule=rule)) for rule in ("", "new_rule")] == ["-", "new_rule"]


def test_overview_of_a_default_run() -> None:
    names = ["a.example", "much-longer.example"]
    text = _render(overview(names, {"a.example": _result(**NOT_EXTENDED)}, extended=False, caption="caption here"))
    assert framed_rows(text) == [
        ["domain", "mail", "score", "summary", "hq", "mx-owner", "evidence"],
        ["a.example", "ms365", "0.94", "MX at MS365", "us", "us", "-"],
        ["much-longer.example", "…", "", "", "", "", ""],
    ]
    assert text.splitlines()[-1].rstrip() == "caption here"


def test_overview_is_framed_with_a_line_between_the_domains() -> None:
    results = {"a.example": _result(**NOT_EXTENDED), "b.example": _result("b.example", **NOT_EXTENDED)}
    lines = _render(overview(["a.example", "b.example"], results, extended=False)).splitlines()
    assert (lines[0][0], lines[0].rstrip()[-1], lines[-1][0], lines[-1].rstrip()[-1]) == ("╭", "╮", "╰", "╯")
    assert [line[0] for line in lines[1:-1]] == ["│", "├", "│", "├", "│"]


def test_overview_lists_the_evidence_of_a_domain_on_its_own_lines() -> None:
    evidence = [
        Evidence(kind=SignalKind.MX, provider=Provider.MS365, detail="MX mx.a.example matches ms365", value="v"),
        Evidence(
            kind=SignalKind.DKIM_KEY, provider=Provider.GOOGLE, detail="DKIM key published at g._domainkey.x", value="v"
        ),
    ]
    result = _result(**NOT_EXTENDED, evidence=evidence)
    assert framed_rows(_render(overview(["a.example"], {"a.example": result}, extended=False))) == [
        ["domain", "mail", "score", "summary", "hq", "mx-owner", "evidence"],
        ["a.example", "ms365", "0.94", "MX at MS365", "us", "us", "ms365   MX mx.a.example"],
        ["", "", "", "", "", "", "google  DKIM key published at g._domainkey.x"],
    ]
    terminal = _terminal(overview(["a.example"], {"a.example": result}, extended=False))
    assert "\x1b[1;31mgoogle" in terminal  # the style of google, although ms365 won


def test_overview_keeps_a_caption_wider_than_the_table_on_one_line() -> None:
    caption = "1 domain · ms365 1 · google 1 · other 1 · unknown 1 · incomplete 1 · 2.2 s"
    text = _render(overview(["a.example"], {"a.example": _result(**NOT_EXTENDED)}, extended=False, caption=caption))
    assert text.splitlines()[-1].rstrip() == caption


def test_overview_of_an_extended_run() -> None:
    results = {"a.example": _result(), "b.example": _result("b.example", tenant_region=None)}
    assert framed_rows(_render(overview(["a.example", "b.example"], results, extended=True))) == [
        ["domain", "mail", "score", "summary", "hq", "mx-owner", "tenant", "evidence"],
        ["a.example", "ms365", "0.94", "MX at MS365", "us", "us", "EU", "-"],
        ["b.example", "ms365", "0.94", "MX at MS365", "us", "us", "?", "-"],
    ]


def test_summary_counts_the_tenants_of_an_extended_run() -> None:
    results = [_result(), _result("b.example", provider=Provider.OTHER, tenant_id=None)]
    assert summary(results, 1.234, extended=True) == "2 domains · ms365 1 · other 1 · tenant 1 · 1.2 s"
    assert summary([], 0.0, extended=True) == "0 domains · tenant 0 · 0.0 s"
    assert summary([_result(**NOT_EXTENDED)], 0.5, extended=False) == "1 domain · ms365 1 · 0.5 s"
    incomplete = [_result(**NOT_EXTENDED, failed_lookups=["a.example/TXT"])]
    assert summary(incomplete, 2.0, extended=False) == "1 domain · ms365 1 · incomplete 1 · 2.0 s"


def _card_rows(result: ClassificationResult, width: int = 160) -> list[tuple[str, str]]:
    """The label and the text of every card line, without the frame. The text keeps its indent."""
    lines = [line.split("│")[1:-1] for line in _render(card(result), width=width).splitlines() if "│" in line]
    return [(label.strip(), text[1:].rstrip()) for label, text in lines]


DEFAULT_CARD = [
    ("domain", "a.example"),
    ("mail", "ms365 · MX at MS365 · hq us"),
    ("", "score 0.94 · rule mx_spf"),
    ("mx", "mx.a.example"),
    ("", f"  52.101.1.1  {MICROSOFT_LINE}"),
    ("evidence", "-"),
]


def test_card_of_a_default_run_shows_the_verdict_and_the_records() -> None:
    assert _card_rows(_result(**NOT_EXTENDED)) == DEFAULT_CARD


def test_card_is_a_frame_with_a_line_between_the_groups() -> None:
    lines = [line.rstrip() for line in _render(card(_result())).splitlines()]
    assert (lines[0][0], lines[0][-1], lines[-1][0], lines[-1][-1]) == ("╭", "╮", "╰", "╯")
    labels = [line.split("│")[1].strip() if "│" in line else "─" for line in lines[1:-1]]
    assert labels == [
        "domain",
        "─",
        "mail",
        "",
        "─",
        "mx",
        "",
        "─",
        "evidence",
        "─",
        "tenant",
    ]


def test_card_of_an_extended_run_adds_the_tenant_row() -> None:
    rows = _card_rows(_result())
    assert rows[:6] == DEFAULT_CARD
    assert rows[6:] == [("tenant", f"✓ {TENANT_ID} · EU")]
    assert _card_rows(_result(tenant_region=None))[6:] == [("tenant", f"✓ {TENANT_ID}")]


def test_card_without_records_and_without_findings() -> None:
    result = _result(
        **NOT_EXTENDED,
        provider=Provider.UNKNOWN,
        score=0.0,
        rule="no_mx",
        mx_records=[],
        mx_owner_countries=[],
        mx_networks=[],
        hq_country=None,
        failed_lookups=["a.example/MX", "a.example/TXT"],
    )
    assert _card_rows(result) == [
        ("domain", "a.example"),
        ("mail", "unknown · no MX records"),
        ("", "score 0.00 · rule no_mx"),
        ("mx", "-"),
        ("evidence", "-"),
    ]
    assert (
        _render(card(result)).splitlines()[-1].rstrip() == "(incomplete)  failed lookups: a.example/MX, a.example/TXT"
    )
    other = _result(**NOT_EXTENDED, provider=Provider.OTHER, score=0.8, rule="other_mx", hq_country=None)
    assert ("mail", "other · MX at own servers") in _card_rows(other)
    possible = other.model_copy(update={"rule": "other_mx_sender", "possible_providers": [Provider.MS365]})
    assert ("mail", "other · maybe MS365 via own servers") in _card_rows(possible)
    aws = _result(**NOT_EXTENDED, provider=Provider.AWS, score=0.8, rule="mx_only")
    assert ("mail", "aws · MX at AWS SES · hq us") in _card_rows(aws)
    assert ("mx", "mx.a.example") in _card_rows(_result(mx_networks=[]))
    assert _card_rows(_result(tenant_id=None, tenant_region=None))[6:] == [("tenant", "-")]
    no_answer_result = _result(tenant_id=None, tenant_region=None, failed_checks=[Check.TENANT])
    assert _card_rows(no_answer_result)[6:] == [("tenant", "?")]
    no_answer = _render(card(no_answer_result))
    assert no_answer.splitlines()[-1].rstrip() == "(incomplete)  no answer from: tenant"
    both = _render(card(_result(failed_lookups=["a.example/TXT"], failed_checks=[Check.TENANT])))
    assert "(incomplete)  failed lookups: a.example/TXT · no answer from: tenant" in both
    assert ("mx", "null MX: the domain accepts no mail") in _card_rows(_result(mx_records=[], null_mx=True))


def test_card_names_each_mx_host_once_and_lines_up_its_addresses() -> None:
    networks = [
        Network(
            host="mx1.a.example",
            address="192.0.2.1",
            asn=16509,
            as_name="AMAZON-02 - Amazon.com, Inc., US",
            owner_country="us",
        ),
        Network(
            host="mx1.a.example",
            address="192.0.2.1",
            asn=14618,
            as_name="AMAZON-AES - Amazon.com, Inc., US",
            owner_country="us",
        ),
        Network(host="mx1.a.example", address="192.0.2.22", asn=64512, owner_country="ch"),
        Network(host="mx2.a.example", address="192.0.2.3"),
    ]
    assert _card_rows(_result(**NOT_EXTENDED, mx_networks=networks))[3:8] == [
        ("mx", "mx1.a.example"),
        ("", "  192.0.2.1   AS16509/AS14618 Amazon.com, Inc.  owner us"),
        ("", "  192.0.2.22  AS64512                           owner ch"),
        ("", "mx2.a.example"),
        ("", "  192.0.2.3   network unknown"),
    ]


def test_card_keeps_a_long_mx_host_whole_and_wraps_a_long_network_name() -> None:
    host = "a-example.mail.protection.outlook.com"
    name = "MK-NETZDIENSTE-AS - MK Netzdienste Verwaltungs GmbH trading as MK Netzdienste GmbH & Co. KG, DE"
    network = Network(host=host, address="94.100.132.8", asn=25394, as_name=name, owner_country="de")
    assert _card_rows(_result(**NOT_EXTENDED, mx_networks=[network]), width=100)[3:6] == [
        ("mx", host),
        ("", "  94.100.132.8  AS25394 MK Netzdienste Verwaltungs GmbH       owner de"),
        ("", "                trading as MK Netzdienste GmbH & Co. KG"),
    ]


def _terminal(renderable: Any) -> str:
    buffer = io.StringIO()
    Console(file=buffer, force_terminal=True, width=160, color_system="standard").print(renderable)
    return buffer.getvalue()


def test_card_lists_one_detail_per_signal_and_provider() -> None:
    """The provider, then the first detail of each signal and provider, in evidence order."""
    evidence = [
        Evidence(
            kind=SignalKind.MX,
            provider=Provider.MS365,
            detail="MX a-example.mail.protection.outlook.com matches ms365",
            value="v",
        ),
        Evidence(kind=SignalKind.MX, provider=Provider.MS365, detail="MX second host matches ms365", value="v"),
        Evidence(
            kind=SignalKind.DKIM, provider=Provider.MS365, detail="DKIM selector1 CNAME → a.onmicrosoft.com", value="v"
        ),
        Evidence(
            kind=SignalKind.DKIM_KEY, provider=Provider.GOOGLE, detail="DKIM key published at g._domainkey.x", value="v"
        ),
        Evidence(kind=SignalKind.ASN, provider=Provider.MS365, detail="ASN 8075 matches ms365", value="v"),
    ]
    assert _card_rows(_result(evidence=evidence))[5:9] == [
        ("evidence", "ms365   MX a-example.mail.protection.outlook.com"),
        ("", "ms365   DKIM selector1 CNAME → a.onmicrosoft.com"),
        ("", "google  DKIM key published at g._domainkey.x"),
        ("", "ms365   ASN 8075"),
    ]


def test_card_colours_the_evidence_of_every_provider() -> None:
    evidence = [
        Evidence(kind=SignalKind.MX, provider=Provider.MS365, detail="MX matches ms365", value="v"),
        Evidence(
            kind=SignalKind.DKIM_KEY, provider=Provider.GOOGLE, detail="DKIM key published at g._domainkey.x", value="v"
        ),
    ]
    text = _terminal(card(_result(evidence=evidence)))
    assert "\x1b[1;31mgoogle" in text
    assert "\x1b[1;34mms365" in text
    assert "\x1b[2mDKIM key published" not in text


def test_card_marks_a_finding_green_and_an_empty_row_dim() -> None:
    assert f"\x1b[1;32m✓\x1b[0m {TENANT_ID}" in _terminal(card(_result()))
    assert "\x1b[2m-" in _terminal(card(_result(tenant_id=None, tenant_region=None)))


def test_organisation_is_the_name_behind_the_as_handle() -> None:
    assert organisation(AS_SWISSCOM_NAME) == "Swisscom (Schweiz) AG"
    assert organisation("AMAZON-02, US") == "AMAZON-02"
    assert organisation("") == ""
