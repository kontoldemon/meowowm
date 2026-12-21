# Contributing to Cowrie-X

Thank you for your interest in contributing to **Cowrie-X**!

## Core Principles

1. **Zero-dependency sensor first:** `cowrie-x run` must always work out of the box with no external databases, brokers, or cloud accounts.
2. **Safe by default:** Never execute attacker commands or downloaded payloads on the host OS.
3. **Clean Python 3.11+ code:** Pass `ruff check src tests` and `pytest -v`.

## Local Setup

```bash
git clone https://github.com/<your-username>/cowrie-x.git
cd cowrie-x
pip install -e ".[dev]"
pytest -v
ruff check src tests
```

## Submitting Pull Requests

- Keep pull requests focused on a single feature or fix.
- Add or update unit tests under `tests/` for all new behavior.
- Update `README.md` or `configs/cowrie-x.yaml` when introducing new configuration options.
