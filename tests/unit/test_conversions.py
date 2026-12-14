# Unit tests for `to_bytes` and `from_bytes`, the integer conversions.

import unittest

from impl.shrincs import from_bytes, to_bytes

# integer, width in bytes, expected big-endian encoding in hex
Case = tuple[int, int, str]

CASES: list[Case] = [
  (0,          1, "00"),
  (255,        1, "ff"),
  (1,          2, "0001"),
  (0x0102,     2, "0102"),
  (2**16 - 1,  2, "ffff"),
  (1,          8, "0000000000000001"),
  (2**64 - 1,  8, "ffffffffffffffff"),
  (0,          0, ""),
]

class ConversionTest(unittest.TestCase):
  def test_to_bytes_is_fixed_width_big_endian(self):
    for x, n, expected in CASES:
      with self.subTest(x=x, n=n):
        self.assertEqual(to_bytes(x, n), bytes.fromhex(expected))

  def test_from_bytes_is_big_endian(self):
    for x, n, encoding in CASES:
      with self.subTest(x=x, n=n):
        self.assertEqual(from_bytes(bytes.fromhex(encoding)), x)

  # Leading zero bytes do not change the integer.
  def test_from_bytes_ignores_leading_zeros(self):
    self.assertEqual(from_bytes(bytes.fromhex("000102")), 0x0102)

if __name__ == "__main__":
  unittest.main()
