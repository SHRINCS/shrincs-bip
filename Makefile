PYTHON       ?= python3
MYPY         ?= mypy
MYPY_TARGETS ?= impl tests

.PHONY: all test unit integration fuzz lint template vectors clean bip-shrincs

all: test lint template vectors

test: unit integration fuzz

unit:
	PYTHON=$(PYTHON) ./tools/run_tests.sh unit

integration:
	PYTHON=$(PYTHON) ./tools/run_tests.sh integration

fuzz:
	PYTHON=$(PYTHON) ./tools/run_tests.sh fuzz

lint:
	$(MYPY) $(MYPY_TARGETS) --check-untyped-defs

template:
	$(PYTHON) -m tools.pydoc_insert

vectors:
	$(PYTHON) -m tools.gen_test_vectors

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
	$(PYTHON) -m tools.rewrite_bip_links
