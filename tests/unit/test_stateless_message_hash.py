"""Known-answer tests for the stateless message hash."""

import unittest

from impl.shrincs import H_msg_sl


class StatelessMessageHashTest(unittest.TestCase):
  def test_inner_sha256_padding_boundary(self):
    R = bytes(range(16))
    pk_seed = bytes(range(16, 32))
    sl_root = bytes(range(32, 48))

    # H_msg_sl receives already formatted message bytes. The inner hash
    # adds 48 bytes before them; 119 and 120 bytes require two and three
    # SHA-256 compression blocks respectively, including padding.
    cases = [
      (71, "6b7e394078a0f93a47dd1defabf79283735b03d2fabf9758d3b50bfaa9f1beb2"),
      (72, "594e5d5696579ed7421dd67e4de72617ad44b27521ebe974e8be269758a4016f"),
    ]
    for length, expected_hex in cases:
      with self.subTest(formatted_message_length=length):
        self.assertEqual(
          H_msg_sl(R, pk_seed, sl_root, bytes(range(length))),
          bytes.fromhex(expected_hex),
        )
