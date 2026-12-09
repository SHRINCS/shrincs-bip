PYTHON       ?= python3
MYPY         ?= mypy
MYPY_TARGETS ?= impl tests tools/gen_test_vectors.py
ARGS         ?=

.PHONY: all test unit integration fuzz lint template vectors clean bip-shrincs

all: test lint template vectors bip-shrincs

test:
	$(PYTHON) -m unittest discover -s tests -t . $(ARGS)

unit:
	$(PYTHON) -m unittest discover -s tests/unit -t . $(ARGS)

integration:
	$(PYTHON) -m unittest discover -s tests/integration -t . $(ARGS)

fuzz:
	$(PYTHON) -m unittest discover -s tests/fuzz -t . $(ARGS)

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
