PYTHON       ?= python3
MYPY         ?= mypy
MYPY_TARGETS ?= impl tests

.PHONY: all test unit integration fuzz lint template vectors clean

all: test lint template vectors

test: unit integration fuzz

unit:
	PYTHON=$(PYTHON) ./run_tests.sh unit

integration:
	PYTHON=$(PYTHON) ./run_tests.sh integration

fuzz:
	PYTHON=$(PYTHON) ./run_tests.sh fuzz

lint:
	$(MYPY) $(MYPY_TARGETS) --check-untyped-defs

template:
	$(PYTHON) ./pydoc_insert.py

vectors:
	$(PYTHON) ./gen_test_vectors.py

clean:
	find . -type d -name __pycache__ -prune -exec rm -rf {} +
	rm -rf .mypy_cache SHRINCS.new.md
