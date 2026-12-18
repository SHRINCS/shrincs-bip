import unittest

from impl.shrincs import wots_tw_message_to_indexes, wots_tw_message_to_indexes_alt


class WotsTwChecksumTest(unittest.TestCase):
  def test_all_checksum_values(self):
    # Each of the 32 hex digits contributes 0 to 15 to the message sum.
    # Fill digits from the left to obtain one message for each possible sum.
    for total in range(32 * 15 + 1):
      with self.subTest(total=total):
        full, remainder = divmod(total, 15)
        digits = ("f" * full + format(remainder, "x")).ljust(32, "0")[:32]
        message = bytes.fromhex(digits)
        checksum = 32 * 15 - total
        expected = [int(d, 16) for d in digits + f"{checksum:03x}"]
        self.assertEqual(wots_tw_message_to_indexes(message), expected)
        self.assertEqual(wots_tw_message_to_indexes_alt(message), expected)
