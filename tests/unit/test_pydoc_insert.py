import unittest

from impl import meta
from tools.pydoc_insert import render_constants


class RenderConstantsTest(unittest.TestCase):
  start = '<!-- CONST START WOTS_C_CHAIN_COUNT -->'
  end = '<!-- CONST END WOTS_C_CHAIN_COUNT -->'

  def test_missing_end(self):
    for line in (self.start + '31',
                 self.start + '31' + self.start + '32' + self.end,
                 self.start + '31' + self.end + self.start + '31',
                 self.start + '31<!-- CONST END OTHER -->'):
      with self.subTest(line=line):
        with self.assertRaisesRegex(RuntimeError, 'CONST END for WOTS_C_CHAIN_COUNT on line 7'):
          render_constants(line, 7)

  def test_missing_start(self):
    for line in ('31' + self.end,
                 self.start + '32' + self.end + '31' + self.end):
      with self.subTest(line=line):
        with self.assertRaisesRegex(RuntimeError, 'CONST START for WOTS_C_CHAIN_COUNT on line 7'):
          render_constants(line, 7)

  def test_multiple_constants(self):
    line = f'| {self.start} 31 {self.end} | {self.start}0{self.end} |\n'
    field = f'{self.start}{meta.WOTS_C_CHAIN_COUNT}{self.end}'
    self.assertEqual(render_constants(line, 7), f'| {field} | {field} |\n')
