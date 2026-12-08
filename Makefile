PY ?= python

.PHONY: install key demo test clean

install:
	$(PY) -m pip install -r requirements-dev.txt

key:
	$(PY) keygen.py

demo:
	$(PY) demo.py

test:
	$(PY) -m pytest -v

clean:
	rm -rf __pycache__ tests/__pycache__ .pytest_cache captures.jsonl
