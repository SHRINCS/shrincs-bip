PYTHON       ?= python3
MYPY         ?= mypy
MYPY_TARGETS ?= impl tests

.PHONY: all test unit integration fuzz compat lint template vectors clean bip-shrincs

all: test lint template vectors

test: unit integration fuzz compat

unit:
	PYTHON=$(PYTHON) ./run_tests.sh unit

integration:
	PYTHON=$(PYTHON) ./run_tests.sh integration

fuzz:
	PYTHON=$(PYTHON) ./run_tests.sh fuzz

compat:
	PYTHON=$(PYTHON) ./run_tests.sh compat

lint:
	$(MYPY) $(MYPY_TARGETS) --check-untyped-defs

template:
	$(PYTHON) ./pydoc_insert.py

vectors:
	$(PYTHON) ./gen_test_vectors.py

# third_party holds the cached SPHINCS+ clone, its build output, and the downloaded
# NIST test vectors.
clean:
	find . -type d -name __pycache__ -prune -exec rm -rf {} +
	rm -rf .mypy_cache SHRINCS.new.md third_party

bip-shrincs: template
	rm -rf bips
	mkdir -p bips/bip-XXXX
	cp SHRINCS.md bips/bip-XXXX.md
	cp -r impl docs img bips/bip-XXXX
	rm -r bips/bip-XXXX/impl/meta
	rm bips/bip-XXXX/impl/__init__.py
	find bips/bip-XXXX -type d -name __pycache__ -prune -exec rm -rf {} +
	$(PYTHON) rewrite_bip_links.py
