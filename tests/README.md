# SHRINCS tests

Tests for the reference implementation in [`impl/shrincs.py`](../impl/shrincs.py),
organized by category:

- [`unit/`](./unit): individual pieces of the implementation (address serialization, type annotations, low-level primitives).
- [`integration/`](./integration): the highest-level API (`shrincs_keygen`, `shrincs_sign_sf`, `shrincs_sign_sl`, `shrincs_verify`) end to end.
- [`fuzz/`](./fuzz): generated data thrown at `shrincs_keygen`, `shrincs_sign_sf`, `shrincs_sign_sl`, `shrincs_verify`, and `base_2b` to see if and how they break. Each test is a `@fuzz(cases=N)` method whose body contains only input generation and assertions; the decorator, in [`fuzz/fuzz_case.py`](./fuzz/fuzz_case.py), provides a seeded RNG per case and labels every failure with its index and seed, so any break found is reproducible.

The test suite depends only on the Python standard library.

## Running

From the repository root:

```sh
make test                  # all tests
make fuzz                  # one category (unit | integration | fuzz)
make test ARGS="-k keygen" # tests whose id matches a pattern
make test ARGS=-v          # verbose
```

Or, equivalently, with plain `unittest` from the repository root:

```sh
python3 -m unittest discover -s tests -t .
```

A single module:

```sh
python3 -m unittest tests.unit.test_addresses
```

Type checking (uses the repository-root `.mypy.ini` and its plugin):

```sh
make lint
```

[Makefile recipes](../Makefile) are provided for the primary test entry points.

## Fuzz knobs

`SHRINCS_FUZZ_SEED` sets the base seed (default `0x5eed`). `SHRINCS_FUZZ_ITERS` sets the number of passes (default `1`). In each pass, `@fuzz(cases=N)` calls the test with `case` from `0` to `N - 1`. Each pass uses fresh, reproducible random draws.

To replay a failure, run the same test ID with `SHRINCS_FUZZ_SEED` set to the reported `seed` and `SHRINCS_FUZZ_ITERS` set to the reported `iteration` (counting from 1). `random.Random(int(case_seed, 16))` reproduces the per-case draws. Shared fixtures such as the signing keys also depend on the base seed.

```sh
SHRINCS_FUZZ_SEED=1234 SHRINCS_FUZZ_ITERS=5 make fuzz
```
