"""The Python of scripts/ci.sh and of the scripts parses on Python 3.11 (#2055).

`ci.sh` and the commit hook run the system python3, and CONTRIBUTING.md asks
for 3.11 or later. Before 3.12 (PEP 701), a replacement field of an f-string
cannot hold a string in an enclosing f-string's quotes, a backslash or a
comment, and 3.11 refuses the whole program: the hook failed before it
checked anything. Python 3.12 and later parse those, so there the tokens of
each f-string show them; 3.11 compiles the program.
"""
from pathlib import Path
import io
import re
import sys
import tokenize
import unittest

ROOT = Path(__file__).resolve().parents[2]
EMBEDDED = re.compile(r"python3 -c '\n(.*?)\n'|python3 - <<'PY'\n(.*?)\nPY\n", re.S)


def delimiter(literal):
    """The quotes of a string literal or of an f-string's start."""
    body = literal.lstrip("rRbBuUfF")
    return body[:3] if body[:3] in ('"""', "'''") else body[0]


def refused_by_python_3_11(source):
    """The lines of `source` that Python 3.11 refuses."""
    if sys.version_info < (3, 12):
        try:
            compile(source, "<program>", "exec")
        except SyntaxError as error:
            return [error.lineno]
        return []
    lines, quotes = [], []
    for token in tokenize.generate_tokens(io.StringIO(source).readline):
        if token.type == tokenize.FSTRING_END:
            quotes.pop()
            continue
        enclosing = quotes[:-1] if token.type == tokenize.FSTRING_MIDDLE else quotes
        literal = token.type in (tokenize.STRING, tokenize.FSTRING_START)
        if enclosing and (token.type == tokenize.COMMENT or "\\" in token.string or literal and any(
                delimiter(token.string).startswith(quote) for quote in enclosing)):
            lines.append(token.start[0])
        if token.type == tokenize.FSTRING_START:
            quotes.append(delimiter(token.string))
    return lines


class CiPython(unittest.TestCase):
    def test_each_f_string_that_python_3_11_refuses_is_found(self):
        for source in [r'f"{d["k"]}"', r'''f"{f'{d["k"]}'}"''', r'''f"""{d["""k"""]}"""''',
                       r'''f"{'\n'.join(x)}"''', 'f"""{x  # note\n}"""']:
            with self.subTest(source):
                self.assertTrue(refused_by_python_3_11(source + "\n"))
        accepted = r'''f"{d['k']}" f"""{d["k"]}""" f'{x!r:>{width}}\n' f"{f'{y}'}" "\\"'''
        self.assertEqual(refused_by_python_3_11(accepted + "\n"), [])

    def test_ci_sh_and_the_scripts_parse_on_python_3_11(self):
        script = (ROOT / "scripts/ci.sh").read_text()
        programs = {f"scripts/ci.sh:{script.count(chr(10), 0, match.start()) + 1}":
                    match.group(1) or match.group(2) for match in EMBEDDED.finditer(script)}
        self.assertTrue(any("tokio feature" in source for source in programs.values()))
        programs.update((str(path.relative_to(ROOT)), path.read_text())
                        for path in (ROOT / "scripts").rglob("*.py"))
        for name, source in sorted(programs.items()):
            with self.subTest(name):
                self.assertEqual(refused_by_python_3_11(source), [])


if __name__ == "__main__":
    unittest.main()
