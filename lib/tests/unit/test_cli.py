"""The ``mxmap`` command."""

from __future__ import annotations

import asyncio
import contextlib
import io
import json
import logging
import runpy
import time
from typing import Any, Self

import pytest
from rich.console import Console

from mxmap import AsyncClassifier, ClassificationResult
from mxmap.cli import _build_resolver, _classify_all, app, classify, main
from mxmap.resolver import DEFAULT_NAMESERVERS, DnsResolver
from tests.fakes import NOT_EXTENDED, TENANT_ID, CountingResolver, DelayedResolver, FakeResolver, framed_rows
from tests.fakes import result as _result


class StubClassifier:
    """Stand in for `AsyncClassifier` and record how the command built and drove it."""

    instances: list[StubClassifier] = []  # noqa: RUF012 - a plain shared log, not model state

    def __init__(self, **kwargs: Any) -> None:
        self.kwargs = kwargs
        self.classified: list[str] = []
        self.closed = False
        StubClassifier.instances.append(self)

    @property
    def extended(self) -> bool:
        return bool(self.kwargs["extended"])

    async def __aenter__(self) -> Self:
        return self

    async def __aexit__(self, *exc_info: object) -> None:
        self.closed = True

    async def classify(self, domain: str) -> ClassificationResult:
        self.classified.append(domain)
        return _result(domain) if self.extended else _result(domain, **NOT_EXTENDED)


@pytest.fixture(autouse=True)
def stub(monkeypatch: pytest.MonkeyPatch) -> type[StubClassifier]:
    StubClassifier.instances = []
    monkeypatch.setattr("mxmap.cli.AsyncClassifier", StubClassifier)
    return StubClassifier


def _plain_console(width: int = 160, *, terminal: bool = False) -> tuple[Console, io.StringIO]:
    buffer = io.StringIO()
    return Console(file=buffer, force_terminal=terminal, width=width, color_system=None), buffer


def test_one_domain_prints_a_card() -> None:
    console, out = _plain_console()
    classify(["a.example"], console=console)
    rows = framed_rows(out.getvalue())
    assert rows[0] == ["domain", "a.example"]
    assert [label for label, _ in rows if label] == ["domain", "mail", "mx", "evidence"]
    assert "ms365 · MX at MS365 · hq us" in out.getvalue()
    assert "score 0.94 · rule mx_spf" in out.getvalue()


def test_an_extended_card_adds_the_tenant_row() -> None:
    console, out = _plain_console()
    classify(["a.example"], extended=True, console=console)
    labels = [label for label, _ in framed_rows(out.getvalue()) if label]
    assert labels == ["domain", "mail", "mx", "evidence", "tenant"]
    assert "75a34008-d7d1-4924-8e78-31fea86f6e68 · EU" in out.getvalue()


def test_several_domains_print_a_table_with_a_header_and_a_summary() -> None:
    """In a pipe, the table is printed once when the scan ends: the rows in input order, then the counts."""
    console, out = _plain_console()
    classify(["a.example", "much-longer.example"], console=console)
    assert framed_rows(out.getvalue()) == [
        ["domain", "mail", "score", "summary", "hq", "mx-owner", "evidence"],
        ["a.example", "ms365", "0.94", "MX at MS365", "us", "us", "-"],
        ["much-longer.example", "ms365", "0.94", "MX at MS365", "us", "us", "-"],
    ]
    lines = out.getvalue().splitlines()
    # every row starts at the same column as the header
    assert {line.index("ms365") for line in lines if "ms365 " in line and "│" in line} == {lines[1].index("mail")}
    assert lines[-1].startswith("2 domains · ms365 2 · ")
    assert "tenant" not in lines[-1]


def test_an_extended_table_adds_the_tenant_column() -> None:
    console, out = _plain_console()
    classify(["a.example", "b.example"], extended=True, console=console)
    rows = framed_rows(out.getvalue())
    assert rows[0] == ["domain", "mail", "score", "summary", "hq", "mx-owner", "tenant", "evidence"]
    assert rows[1] == ["a.example", "ms365", "0.94", "MX at MS365", "us", "us", "EU", "-"]
    assert out.getvalue().splitlines()[-1].startswith("2 domains · ms365 2 · tenant 2 · ")


def test_a_terminal_renders_the_table_live() -> None:
    console, out = _plain_console(terminal=True)
    classify(["a.example", "b.example"], console=console)
    text = out.getvalue()
    assert "a.example" in text
    assert "b.example" in text
    assert "2 domains" in text


def test_a_card_marks_an_incomplete_result(monkeypatch: pytest.MonkeyPatch) -> None:
    async def incomplete(self: StubClassifier, domain: str) -> ClassificationResult:
        return _result(domain, failed_lookups=[f"{domain}/TXT"])

    monkeypatch.setattr(StubClassifier, "classify", incomplete)
    console, out = _plain_console()
    classify(["a.example"], console=console)
    assert "(incomplete)  failed lookups: a.example/TXT" in out.getvalue()
    console, out = _plain_console()
    classify(["a.example", "b.example"], console=console)
    assert "incomplete 2" in out.getvalue()


def test_json_output_is_one_object_per_line(capsys: pytest.CaptureFixture[str]) -> None:
    classify(["a.example", "b.example"], json=True)
    rows = [json.loads(line) for line in capsys.readouterr().out.splitlines()]
    assert [row["domain"] for row in rows] == ["a.example", "b.example"]
    assert rows[0]["rule"] == "mx_spf"
    assert rows[0]["mx_records"] == [{"preference": 10, "host": "mx.a.example"}]
    assert (rows[0]["mx_owner_countries"], rows[0]["hq_country"]) == (["us"], "us")
    assert (rows[0]["extended"], rows[0]["tenant_id"]) == (False, None)
    assert "countries" not in rows[0]


def test_extended_json_output_holds_the_fields_of_the_check(capsys: pytest.CaptureFixture[str]) -> None:
    classify(["a.example"], json=True, extended=True)
    [row] = [json.loads(line) for line in capsys.readouterr().out.splitlines()]
    assert row["extended"] is True
    assert (row["tenant_id"], row["tenant_region"]) == (TENANT_ID, "EU")


def test_options_reach_the_classifier(stub: type[StubClassifier]) -> None:
    console, _ = _plain_console()
    classify(["a.example"], concurrency=3, console=console)
    (built,) = stub.instances
    assert built.kwargs["extended"] is False
    assert built.classified == ["a.example"]
    assert built.closed, "the command must leave the classifier context"


@pytest.mark.parametrize(
    ("argv", "extended"),
    [([], False), (["--extended"], True), (["-x"], True)],
    ids=["default", "long", "short"],
)
def test_extended_parses_from_the_command_line(
    argv: list[str], extended: bool, capsys: pytest.CaptureFixture[str]
) -> None:
    with pytest.raises(SystemExit) as exit_info:
        app(["a.example", *argv])
    assert exit_info.value.code == 0
    (built,) = StubClassifier.instances
    assert built.kwargs["extended"] is extended
    assert framed_rows(capsys.readouterr().out)[0] == ["domain", "a.example"]


def test_nameservers_replace_the_default_chain() -> None:
    default = _build_resolver(())
    assert isinstance(default, DnsResolver)
    assert len(default.upstreams) == len(DEFAULT_NAMESERVERS)

    chosen = _build_resolver(["9.9.9.9", "1.1.1.1"])
    assert [list(u.nameservers) for u in chosen.upstreams] == [["9.9.9.9", "1.1.1.1"]]  # type: ignore[attr-defined]


def test_nameserver_option_builds_the_resolver(stub: type[StubClassifier]) -> None:
    console, _ = _plain_console()
    classify(["a.example"], nameserver=["9.9.9.9"], console=console)
    (built,) = stub.instances
    assert [list(u.nameservers) for u in built.kwargs["resolver"].upstreams] == [["9.9.9.9"]]


def test_domains_come_from_stdin_when_none_are_given(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("sys.stdin", io.StringIO("a.example\n# a comment\n\n b.example \nc.example # trailing\n"))
    console, out = _plain_console()
    classify([], console=console)
    domains = [row[0] for row in framed_rows(out.getvalue())[1:]]
    assert sorted(domains) == ["a.example", "b.example", "c.example"]


def test_a_terminal_without_domains_explains_itself(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("sys.stdin", io.StringIO(""))
    monkeypatch.setattr("sys.stdin.isatty", lambda: True)
    with pytest.raises(SystemExit, match="no domains given"):
        classify([])


def test_empty_stdin_is_an_error(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("sys.stdin", io.StringIO("\n#only a comment\n"))
    with pytest.raises(SystemExit, match="no domains on standard input"):
        classify([])


def test_bad_input_is_a_clean_error_before_any_lookup(
    stub: type[StubClassifier], capsys: pytest.CaptureFixture[str]
) -> None:
    """Every input is validated up front, so a typo costs no query and prints no partial table."""
    with pytest.raises(SystemExit, match="mxmap: invalid domain"):
        classify(["a.example", "not a domain"])
    with pytest.raises(SystemExit, match="mxmap: concurrency must be at least 1"):
        classify(["a.example"], concurrency=0)
    assert stub.instances == [], "no classifier was built, so nothing was looked up"
    assert capsys.readouterr().out == ""


def test_a_domain_given_twice_is_scanned_once(monkeypatch: pytest.MonkeyPatch) -> None:
    console, out = _plain_console()
    classify(["a.example", "b.example", "a.example"], console=console)
    assert sorted(row[0] for row in framed_rows(out.getvalue())[1:]) == ["a.example", "b.example"]
    monkeypatch.setattr("sys.stdin", io.StringIO("a.example\na.example\n"))
    console, out = _plain_console()
    classify([], console=console)
    assert framed_rows(out.getvalue())[0] == ["domain", "a.example"]  # one domain: a card


def test_domains_are_normalised_before_the_rows_are_measured() -> None:
    """The width comes from the names that are printed, so a trailing dot cannot skew it."""
    console, out = _plain_console()
    classify(["  A.EXAMPLE.  ", "b.example"], console=console)
    rows = framed_rows(out.getvalue())
    assert sorted(row[0] for row in rows[1:]) == ["a.example", "b.example"]
    framed = [line.rstrip() for line in out.getvalue().splitlines() if "│" in line]
    assert len({len(line) for line in framed}) == 1
    assert len({line.index("ms365") for line in framed[1:]}) == 1


def test_verbose_turns_on_the_debug_log(capsys: pytest.CaptureFixture[str]) -> None:
    logger = logging.getLogger("mxmap")
    handlers, level = list(logger.handlers), logger.level
    try:
        classify(["a.example"], verbose=True)
        logger.debug("hello from the test")
    finally:
        logger.handlers, logger.level = handlers, level
    assert "hello from the test" in capsys.readouterr().err


@pytest.mark.filterwarnings("ignore:Cyclopts application invoked without tokens")
def test_main_runs_the_app(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    monkeypatch.setattr("sys.argv", ["mxmap", "a.example"])
    with pytest.raises(SystemExit) as exit_info:
        main()
    assert exit_info.value.code == 0
    assert framed_rows(capsys.readouterr().out)[0] == ["domain", "a.example"]


@pytest.mark.filterwarnings("ignore:Cyclopts application invoked without tokens")
def test_python_dash_m_runs_the_command(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    monkeypatch.setattr("sys.argv", ["mxmap", "a.example"])
    with pytest.raises(SystemExit) as exit_info:
        runpy.run_module("mxmap", run_name="__main__")
    assert exit_info.value.code == 0
    assert framed_rows(capsys.readouterr().out)[0] == ["domain", "a.example"]


# The command owns the batching, so its guarantees are asserted here against the real engine
# rather than the stub: completion order, a bounded pool, and no task left running.

_BATCH_RECORDS: dict[str, list[str]] = {
    "good.example|MX": ["10 mx.good.example"],
    "good.example|TXT": ["v=spf1 -all"],
}


def _mx_only(domains: list[str]) -> dict[str, list[str]]:
    return {f"{d}|MX": [f"10 mx.{d}"] for d in domains}


def _pending_mxmap_tasks() -> list[asyncio.Task[object]]:
    return [t for t in asyncio.all_tasks() if t.get_name().startswith("mxmap:") and not t.done()]


async def test_results_stream_in_completion_order() -> None:
    """Rows print as they arrive, so a slow domain must not hold up a fast one behind it."""
    domains = ["slow.example", "fast.example"]
    resolver = DelayedResolver(_mx_only(domains), {"slow.example": 0.05})
    async with AsyncClassifier(resolver=resolver) as clf:
        order = [result.domain async for result in _classify_all(clf, domains, 20)]
    assert order == ["fast.example", "slow.example"]


async def test_concurrency_is_bounded() -> None:
    domains = [f"d{i}.example" for i in range(6)]
    resolver = CountingResolver(_mx_only(domains))
    async with AsyncClassifier(resolver=resolver) as clf:
        results = [result async for result in _classify_all(clf, domains, 2)]
    assert len(results) == 6
    assert resolver.max_domains_inflight == 2


async def test_an_unexpected_error_reaches_the_caller() -> None:
    """A domain that raises must not be dropped from the batch without a trace."""
    resolver = FakeResolver(_BATCH_RECORDS, strict=True)
    async with AsyncClassifier(resolver=resolver) as clf:
        with pytest.raises(KeyError):
            _ = [result async for result in _classify_all(clf, ["good.example", "bad.example"], 20)]


async def test_pending_domains_are_cancelled_on_early_exit() -> None:
    domains = ["fast.example", *(f"slow{i}.example" for i in range(4))]
    resolver = DelayedResolver(
        _mx_only(domains),
        {d: 5.0 for d in domains if d != "fast.example"},
    )
    started = time.monotonic()
    async with (
        AsyncClassifier(resolver=resolver) as clf,
        contextlib.aclosing(_classify_all(clf, domains, 5)) as results,
    ):
        first = await results.__anext__()
        assert first.domain == "fast.example"
        assert _pending_mxmap_tasks()
    assert _pending_mxmap_tasks() == []
    assert time.monotonic() - started < 1.0
