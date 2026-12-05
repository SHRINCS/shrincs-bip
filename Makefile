PYTHON       ?= python3
MYPY         ?= mypy
MYPY_TARGETS ?= impl tests

.PHONY: all test fuzz lint template vectors clean

all: test lint template vectors

test:
	$(PYTHON) impl/test.py
	PYTHON=$(PYTHON) ./run_tests.sh

fuzz:
	PYTHON=$(PYTHON) ./run_tests.sh fuzz

lint:
	$(MYPY) $(MYPY_TARGETS)

template:
	$(PYTHON) ./pydoc_insert.py

vectors:
	$(PYTHON) ./gen_test_vectors.py

clean:
	find . -type d -name __pycache__ -prune -exec rm -rf {} +
	rm -rf .mypy_cache SHRINCS.new.md
