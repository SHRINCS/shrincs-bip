PYTHON       ?= python3
MYPY         ?= mypy
MYPY_TARGETS ?= impl tests

.PHONY: all test unit integration fuzz lint template vectors clean bip-shrincs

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

bip-shrincs: template
	rm -rf bips
	mkdir -p bips/bip-XXXX
	cp SHRINCS.md bips/bip-XXXX.md
	cp -r impl docs img bips/bip-XXXX
	rm -r bips/bip-XXXX/impl/meta
	rm bips/bip-XXXX/impl/__init__.py
	find bips/bip-XXXX -type d -name __pycache__ -prune -exec rm -rf {} +
	$(PYTHON) rewrite_bip_links.py
