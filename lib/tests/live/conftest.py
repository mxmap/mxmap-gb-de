import pytest


@pytest.fixture(autouse=True)
def blockbuster() -> None:
    """Live tests do real network I/O; blockbuster is off here."""
    return None
