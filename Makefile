.PHONY: install dev test lint type cov demo samples clean all

install:  ## install the package
	pip install -e .

dev:  ## install with dev/test tooling
	pip install -e ".[dev]"

test:  ## run the test suite
	pytest

cov:  ## run tests with a coverage report
	pytest --cov=dnsentinel --cov-report=term-missing

lint:  ## style + import checks
	ruff check .

type:  ## static type check
	mypy

demo:  ## run the self-contained attack->detection walkthrough (no root/NIC)
	dnsentinel simulate

samples:  ## (re)generate the sample captures in samples/
	python3 scripts/make_samples.py

check: lint type test  ## everything CI runs

clean:
	rm -rf build dist *.egg-info .pytest_cache .mypy_cache .ruff_cache \
	       src/*.egg-info **/__pycache__ .coverage

all: dev check  ## set up and verify from scratch
