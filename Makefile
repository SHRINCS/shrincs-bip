PYTHON       ?= python3
MYPY         ?= mypy
MYPY_TARGETS ?= impl tests

.PHONY: all test lint fuzz template vectors clean

all: test lint template vectors

test: fuzz

fuzz:
	./run_tests.sh fuzz

lint:
	$(MYPY) $(MYPY_TARGETS)

template:
	./pydoc_insert.py

vectors:
	./gen_test_vectors.py

clean:
	find . -type d -name __pycache__ -prune -exec rm -rf {} +
	rm -rf .mypy_cache
