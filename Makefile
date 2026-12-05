.PHONY: install test run serve benchmark clean

PYTHON ?= python

install:
	$(PYTHON) -m pip install -r requirements.txt

test:
	$(PYTHON) -m pytest -v

run:
	$(PYTHON) run.py demo

serve:
	$(PYTHON) -m uvicorn src.api.app:app --host 0.0.0.0 --port 8000

benchmark:
	$(PYTHON) benchmarks/benchmark_100k.py

clean:
	$(PYTHON) -c "import shutil, pathlib; [shutil.rmtree(p, ignore_errors=True) for p in ['.pytest_cache', 'reports']]; [p.unlink(missing_ok=True) for p in pathlib.Path('.').glob('*.db*')]"
