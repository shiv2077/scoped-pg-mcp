PY := .venv/bin/python
PIP := .venv/bin/pip

.PHONY: setup db-up db-down test test-all suite report demo all clean

setup:
	/usr/bin/python3.14 -m venv --without-pip .venv || /usr/bin/python3.14 -m venv .venv
	$(PIP) install "psycopg[binary]" pydantic pytest jsonschema mcp
	$(PIP) install -e .

db-up:
	bash db/up.sh

db-down:
	bash db/down.sh

test:
	$(PY) -m pytest -m "not db" -q

test-all:
	$(PY) -m pytest -q

suite:
	$(PY) -m pytest tests/test_attacks.py -q

report:
	$(PY) scripts/report.py

demo:
	$(PY) -m scoped_pg_mcp.client --profile reader tools
	$(PY) -m scoped_pg_mcp.client --profile analyst tools
	$(PY) -m scoped_pg_mcp.client --profile auditor tools
	$(PY) -m scoped_pg_mcp.client --profile analyst call query '{"sql": "SELECT title FROM film LIMIT 3"}'
	-$(PY) -m scoped_pg_mcp.client --profile analyst call query '{"sql": "DROP TABLE film"}'

all: db-up test-all suite report

clean: db-down
	rm -rf .venv
