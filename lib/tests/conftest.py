import importlib
from collections.abc import Iterator

import pytest
from blockbuster import BlockBuster, blockbuster_ctx
from hypothesis import settings

settings.register_profile("mxmap", max_examples=200, database=None, derandomize=True, deadline=None)
settings.load_profile("mxmap")


@pytest.fixture(scope="session", autouse=True)
def _import_transport_stack() -> None:
    """Import ``httpcore2`` once, outside any event loop: its lazy import reads files, which would trip blockbuster."""
    importlib.import_module("httpcore2")


@pytest.fixture(autouse=True)
def blockbuster() -> Iterator[BlockBuster]:
    """Fail any test that performs blocking I/O inside the event loop."""
    with blockbuster_ctx() as bb:
        yield bb
