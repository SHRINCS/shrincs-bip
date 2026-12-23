import unittest

from impl.shrincs import wots_tw_message_to_indexes, wots_tw_message_to_indexes_alt


class WotsTwMessageToIndexesTest(unittest.TestCase):
  def test_both_implementations_agree(self):
    messages = (
      "00" * 16,
      "ab223cf812822a9d" * 2,
      "f" * 15 + "0" * 17,
      "f" * 31 + "e",
      "ff" * 16,
    )
    for message in map(bytes.fromhex, messages):
      self.assertEqual(
        wots_tw_message_to_indexes(message), wots_tw_message_to_indexes_alt(message)
      )
