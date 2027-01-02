import re
import ast
import inspect
from argparse import ArgumentParser
import shutil

"""
This script parses the shrincs.py implementation, to substitute
docstrings and exact python code for reference functions and constants
into SHRINCS.md. We parse markdown comments as doc/const insert directives.
"""

from impl import meta

with open('impl/shrincs.py', encoding='utf-8') as fh:
  shrincs_source = fh.read()

shrincs_source_lines = shrincs_source.splitlines(keepends = True)
shrincs_code_lines = [line.rstrip() for line in shrincs_source.split('\n')]
shrincs_ast = ast.parse(shrincs_source)

#  Top-level function definitions, by name.
definitions = {}
for node in shrincs_ast.body:
  if isinstance(node, ast.FunctionDef):
    definitions[node.name] = node

address_type_names = [
  'Address',
  'WotsTwHash',
  'WotsTwPrf',
  'WotsTwPk',
  'XmssTree',
  'ForsTree',
  'ForsRoots',
  'ForsPrf',
  'WotsCHash',
  'WotsCPrf',
  'WotsCPk',
  'WotsCGrind',
  'FxmssTree',
]
address_types = [
  node for node in shrincs_ast.body
  if isinstance(node, ast.ClassDef) and node.name in address_type_names
]

#  The first source line of a definition. A decorator is not part of the
#  node's own extent, and the `@` may sit on a line above the expression it
#  applies to.
def start_line(node: ast.stmt) -> int:
  decorators = getattr(node, 'decorator_list', [])
  if not decorators:
    return node.lineno - 1
  line = min(decorator.lineno for decorator in decorators) - 1
  while not shrincs_code_lines[line].lstrip().startswith('@'):
    line -= 1
  return line


def address_types_code() -> str:
  if [node.name for node in address_types] != address_type_names:
    raise RuntimeError('address types are missing or out of order')
  starts_at = start_line(address_types[0])
  ends_at = address_types[-1].end_lineno
  return ''.join(shrincs_source_lines[starts_at:ends_at])


#  Functions which only wrap a call into the Python library. The specification
#  defines them by reference, so their body is not shown.
library_wrappers = ['sha256']


class SpecFunction:
  """
  Data structure to document a SHRINCS specification function.
  """
  def __init__(self, name: str):
    node = definitions[name]

    self.docstring = ast.get_docstring(node)

    #  The signature, then the body with any docstring elided.
    body_start = node.body[0]
    starts_at = start_line(node)
    body_from = body_start.end_lineno if self.docstring is not None else body_start.lineno - 1

    #  `inspect.getblock` finds where the definition really ends, including
    #  any trailing comment, which is not a node and so has no `end_lineno`.
    #  It also keeps a comment which introduces whatever follows, so stop at
    #  the blank line which separates one from the body it would follow.
    block_end = starts_at + len(inspect.getblock(shrincs_source_lines[starts_at:]))
    ends_at = node.end_lineno
    assert ends_at is not None
    while ends_at < block_end and shrincs_code_lines[ends_at].strip():
      ends_at += 1

    signature = shrincs_code_lines[starts_at : body_start.lineno - 1]
    if name in library_wrappers:
      self.codestring = '\n'.join(signature).removesuffix(':')
    else:
      self.codestring = '\n'.join(signature + shrincs_code_lines[body_from : ends_at])


regex_doc_start = r"^<!-- DOC START (\w+) -->\W*$"
regex_const_marker = re.compile(r"<!-- CONST (START|END) (\w+) -->")
address_types_start = '<!-- ADDRESS TYPES START -->'
address_types_end = '<!-- ADDRESS TYPES END -->'

def render_constants(line: str, line_number: int) -> str:
  parts = []
  pos = 0
  markers = regex_const_marker.finditer(line)
  for start in markers:
    kind, name = start.groups()
    if kind != 'START':
      raise RuntimeError(f'failed to find CONST START for {name} on line {line_number}')
    end = next(markers, None)
    if end is None or end.groups() != ('END', name):
      raise RuntimeError(f'failed to find CONST END for {name} on line {line_number}')
    parts.append(line[pos:start.end()])
    parts.append(str(getattr(meta, name)))
    pos = end.start()
  return ''.join(parts) + line[pos:]


if __name__ == "__main__":
  parser = ArgumentParser(description="SHRINCS.md templating script.")
  parser.add_argument("-n", "--dry-run", action="store_true",
                     help="Produce the templated specification file in SHRINCS.new.md but do not overwrite SHRINCS.md.")
  args = parser.parse_args()

  with open('SHRINCS.md', encoding='utf-8') as fh:
    markdown_lines = [line for line in fh]

  # with sys.stdout as out:
  with open('SHRINCS.new.md', 'w', encoding='utf-8', newline='\n') as out:
    i = 0
    while i < len(markdown_lines):
      doc_start_match = re.match(regex_doc_start, markdown_lines[i])
      if markdown_lines[i].rstrip() == address_types_start:
        out.write(markdown_lines[i])
        out.write('```py\n')
        out.write(address_types_code())
        out.write('```\n')

        while markdown_lines[i].rstrip() != address_types_end:
          i += 1
          if i >= len(markdown_lines):
            raise RuntimeError('failed to find closing ADDRESS TYPES comment')
        out.write(markdown_lines[i])

      elif doc_start_match:
        definition_name = doc_start_match.group(1)
        out.write(markdown_lines[i])

        spec_function = SpecFunction(definition_name)
        if spec_function.docstring is not None:
          out.write(spec_function.docstring + '\n\n')
        out.write("```py" + '\n')
        out.write(spec_function.codestring + '\n')
        out.write("```" + '\n')

        while True:
          if markdown_lines[i].rstrip() == f"<!-- DOC END {definition_name} -->":
            out.write(markdown_lines[i])
            break
          i += 1
          if i >= len(markdown_lines):
            raise RuntimeError("failed to find closing <!-- DOC END %s --> comment" % definition_name)

      else:
        out.write(render_constants(markdown_lines[i], i + 1))

      i += 1

  if not args.dry_run:
    shutil.move('SHRINCS.new.md', 'SHRINCS.md')
