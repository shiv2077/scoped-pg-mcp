# Interpreter that creates the virtual environment.
PYTHON ?= python3.14
PY := .venv/bin/python
PIP := .venv/bin/pip

.PHONY: setup lint db-up db-down test test-all suite report demo all clean

setup:
	@if [ ! -x .venv/bin/pip ]; then \
	  rm -rf .venv; \
	  $(PYTHON) -m venv .venv 2>/dev/null || $(PYTHON) -m venv --without-pip .venv; \
	  if [ ! -x .venv/bin/pip ]; then \
	    curl -sfL https://bootstrap.pypa.io/get-pip.py | .venv/bin/python; \
	  fi; \
	fi
	$(PIP) install -e ".[test]"
	npm ci --prefix tests/ts --no-audit --no-fund
	@if [ ! -f .env ]; then cp .env.example .env; echo "created .env from .env.example"; fi

db-up:
	bash db/up.sh

db-down:
	bash db/down.sh

lint:
	.venv/bin/ruff check .

test:
	$(PY) -m pytest -m "not db" -q

test-all:
	$(PY) -m pytest -q

suite:
	$(PY) -m pytest tests/test_attacks.py -q

report:
	$(PY) scripts/report.py
	$(PY) scripts/make_diagram.py
	$(PY) scripts/make_ablation_chart.py

demo:
	@set -a; [ -f .env ] && . ./.env; set +a; \
	$(PY) -m scoped_pg_mcp.client --profile reader tools; \
	$(PY) -m scoped_pg_mcp.client --profile analyst tools; \
	$(PY) -m scoped_pg_mcp.client --profile auditor tools; \
	$(PY) -m scoped_pg_mcp.client --profile analyst call query '{"sql": "SELECT title FROM film LIMIT 3"}'; \
	$(PY) -m scoped_pg_mcp.client --profile analyst call query '{"sql": "DROP TABLE film"}'; \
	$(PY) -m scoped_pg_mcp.client --profile analyst call query '{"sql": "SELECT email FROM customer"}' || true

all: db-up test-all suite report

clean: db-down
	rm -rf .venv
