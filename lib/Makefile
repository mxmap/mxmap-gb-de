.PHONY: install lint format typecheck test coverage check test-live clean

install:
	uv sync --all-groups --all-extras

lint:
	uv run ruff check .
	uv run ruff format --check .

format:
	uv run ruff check --fix .
	uv run ruff format .

typecheck:
	uv run mypy

test:
	uv run pytest

coverage:
	uv run coverage report --include='src/*' --fail-under=90
	uv run coverage report --include='tests/*' --fail-under=100

check: lint typecheck test coverage

test-live:
	MXMAP_LIVE=1 uv run pytest tests/live --no-cov

clean:
	rm -rf dist .coverage coverage.xml .pytest_cache .mypy_cache .ruff_cache
