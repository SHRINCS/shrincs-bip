import hmac
import unittest

from impl.shrincs import hmac_sha256


class HmacSha256Test(unittest.TestCase):
  def test_matches_standard_library(self):
    # The stateless and stateful paths use 16- and 64-byte keys respectively.
    # At 56 message bytes, SHA-256 padding needs an additional block.
    for key_len in (0, 16, 63, 64):
      for msg_len in (0, 55, 56, 64, 65):
        with self.subTest(key_len=key_len, msg_len=msg_len):
          key = bytes(range(key_len))
          message = bytes(range(msg_len))
          self.assertEqual(hmac_sha256(key, message), hmac.digest(key, message, "sha256"))
