PYTHON ?= python3

.PHONY: install schemas registries fixtures unsafe-fixtures m1-fixtures m2-fixtures m3-fixtures test-core evidence formal m3-a1 m3-a2 m3-a3 m3-b1 m3-b2 m3-finalize m3 all clean

install:
	$(PYTHON) -m pip install -e '.[test]' --no-build-isolation

schemas:
	PYTHONPATH=src $(PYTHON) -m tapsec schemas validate schemas

registries:
	PYTHONPATH=src $(PYTHON) -m tapsec registries validate registry

fixtures:
	PYTHONPATH=src $(PYTHON) -m tapsec fixtures run fixtures/safe --output evidence/fixture_results.json

unsafe-fixtures:
	PYTHONPATH=src $(PYTHON) -m tapsec fixtures run fixtures/unsafe --expect-failure --output evidence/unsafe_fixture_results.json

m1-fixtures:
	PYTHONPATH=src $(PYTHON) tools/run_m1_fixtures.py --root . --fixtures fixtures/m1/safe --output evidence/m1_fixture_results.json

m2-fixtures:
	PYTHONPATH=src $(PYTHON) tools/run_m2_fixtures.py --root . --fixtures fixtures/m2/safe --output evidence/m2_fixture_results.json

m3-fixtures:
	PYTHONPATH=src $(PYTHON) tools/run_m3_fixtures.py --root . --fixtures fixtures/m3/safe --output evidence/m3_fixture_results.json

test-core:
	PYTHONPATH=src $(PYTHON) -m pytest -q tests \
		--ignore=tests/test_m2_process_boundaries.py \
		--ignore=tests/test_m2_witness_ipc.py \
		--ignore=tests/test_m2_state_service.py \
		--ignore=tests/test_m2_authority_memory.py

evidence:
	PYTHONPATH=src $(PYTHON) -m tapsec evidence build --root . --output evidence/RELEASE_EVIDENCE.json

formal:
	$(PYTHON) tools/run_tlc.py --formal-dir formal --output evidence/tlc_gate_result.json

m3-a1:
	PYTHONPATH=src $(PYTHON) tools/run_m3.py --phase a1

m3-a2:
	PYTHONPATH=src $(PYTHON) tools/run_m3.py --phase a2

m3-a3:
	PYTHONPATH=src $(PYTHON) tools/run_m3.py --phase a3

m3-b1:
	PYTHONPATH=src $(PYTHON) tools/run_m3.py --phase b1

m3-b2:
	PYTHONPATH=src $(PYTHON) tools/run_m3.py --phase b2

m3-finalize:
	PYTHONPATH=src $(PYTHON) tools/run_m3.py --phase finalize

m3: m3-a1 m3-a2 m3-a3 m3-b1 m3-b2 m3-finalize

all: m3

clean:
	rm -rf .pytest_cache build dist *.egg-info src/*.egg-info \
		evidence/*.json evidence/*.xml formal/states formal/*.out formal/*.err \
		formal/*.dot formal/*trace*.json tools/cache
	find . -type d -name __pycache__ -prune -exec rm -rf {} +
