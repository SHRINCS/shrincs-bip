# Check that the test vectors produced by tools/gen_test_vectors.py match the
# fingerprints committed in vectors/*.fp.
#
# The CSV files are not committed (see .gitignore), so the .fp files are the only
# record of the expected vectors. Without this test, a change to the reference
# code that alters keygen or signing output would pass `make test` silently.

import os
import tempfile
import unittest
from os import path
from typing import Callable

from tools import gen_test_vectors


REPO_ROOT = path.dirname(path.dirname(path.dirname(path.abspath(__file__))))
VECTORS_DIR = path.join(REPO_ROOT, 'vectors')


class TestVectorFingerprints(unittest.TestCase):
  def assert_fingerprint_matches(self, generate: Callable[[], None], csv_name: str) -> None:
    with open(path.join(VECTORS_DIR, csv_name + '.fp'), 'rb') as fh:
      expected = fh.read()

    # The generator writes to the relative path vectors/<name>, so run it from a
    # scratch directory to leave the working tree untouched.
    old_cwd = os.getcwd()
    with tempfile.TemporaryDirectory() as tmp:
      os.mkdir(path.join(tmp, 'vectors'))
      os.chdir(tmp)
      try:
        generate()
      finally:
        os.chdir(old_cwd)
      with open(path.join(tmp, 'vectors', csv_name + '.fp'), 'rb') as fh:
        actual = fh.read()

    self.assertEqual(
      actual, expected,
      f'{csv_name} no longer matches vectors/{csv_name}.fp; '
      'if the change is intended, run `make vectors` and commit the updated fingerprint',
    )

  def test_keygen_vectors(self) -> None:
    self.assert_fingerprint_matches(gen_test_vectors.generate_keygen_vectors, 'keygen.csv')

  def test_signatures_valid_vectors(self) -> None:
    self.assert_fingerprint_matches(
      gen_test_vectors.generate_signatures_valid_test_vectors, 'signatures_valid.csv'
    )


if __name__ == '__main__':
  unittest.main()
