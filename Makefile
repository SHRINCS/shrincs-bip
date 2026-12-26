PYTHON       ?= python3
MYPY         ?= mypy
MYPY_TARGETS ?= impl tests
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
	rm -rf .mypy_cache SHRINCS.new.md build dist impl/*.egg-info

bip-shrincs: template
	rm -rf bips
	mkdir -p bips/bip-0363
	cp SHRINCS.md bips/bip-0363.md
	cp -r impl docs img bips/bip-0363
	rm -r bips/bip-0363/impl/meta
	rm bips/bip-0363/impl/__init__.py
	rm -rf bips/bip-0363/impl/*.egg-info
	find bips/bip-0363 -type d -name __pycache__ -prune -exec rm -rf {} +
	$(PYTHON) -m tools.rewrite_bip_links
