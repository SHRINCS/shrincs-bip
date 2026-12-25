import unittest
from unittest.mock import patch

from impl import shrincs


class WotsCGrindTest(unittest.TestCase):
  def test_first_success_and_exhaustion(self):
    # Accept every counter from the threshold onward, or none at all.
    for first in (0, 1, 65535, None):
      with self.subTest(first=first):
        calls = 0
        indexes = [7, 8] * 16

        def map_digest(seed, digest, height, index, counter):
          nonlocal calls
          self.assertEqual(counter, calls)
          calls += 1
          return indexes if first is not None and counter >= first else None

        with patch.object(shrincs, "wots_c_map_digest", map_digest):
          result = shrincs.wots_c_grind_to_constant_sum(bytes(16), bytes(32), 0, 0)

        if first is None:
          self.assertEqual(calls, 65536)
          self.assertEqual(result, shrincs.Err(shrincs.WotsCGrindExhausted()))
        else:
          self.assertEqual(calls, first + 1)
          self.assertEqual(result, (first, indexes))
