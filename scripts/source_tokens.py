import io
import re
import tokenize
from bisect import bisect_right
from collections import namedtuple


DOUBLE = r'"(?:\\.|[^"\\])*"'
SINGLE = r"'(?:\\.|[^'\\])*'"
RUST = re.compile(
    r'//[^\n]*|/\*|\b[bc]?r(?P<hashes>#{0,255})".*?"(?P=hashes)|'
    + DOUBLE + r"|'(?:\\(?:x[0-9a-fA-F]{2}|u\{[\da-fA-F_]+\}|.)|[^'\\\n])'", re.S)
BLOCK = re.compile(r'/\*|\*/')


def rust_tokens(text):
    position = 0
    while match := RUST.search(text, position):
        start, end = match.span()
        if match.group() == '/*':
            depth = 1
            for marker in BLOCK.finditer(text, end):
                depth += 1 if marker.group() == '/*' else -1
                if depth == 0:
                    end = marker.end()
                    break
            else:
                raise ValueError('unterminated Rust block comment')
        yield start, end, text.startswith(('//', '/*'), start)
        position = end


SLASH = r'(?P<comment>//[^\n]*|/\*.*?\*/)'
GO = re.compile('|'.join((DOUBLE, SINGLE, r'`[^`]*`', SLASH)), re.S)
JS = re.compile('|'.join((DOUBLE, SINGLE, r'`(?:\\.|[^`\\])*`', SLASH,
                          r'/(?![/*])(?:\\.|\[(?:\\.|[^\]\\\n])*\]|[^/\\\[\n])+/(?![/*])[a-z]*')), re.S)
CSS = re.compile('|'.join((DOUBLE, SINGLE, r'(?P<comment>/\*.*?\*/)')), re.S)
HTML = re.compile(r'(?P<comment><!--.*?-->)', re.S)
SHELL = re.compile(
    r'''(?<!<)<<(?!<)-?\s*['"]?(?P<end>\w+)['"]?[^\n]*\n.*?^\t*(?P=end)$'''
    r'''|\\.|'[^']*'|''' + DOUBLE + r'|(?P<comment>(?<![^\s;|&()])#[^\n]*)', re.M | re.S)
PATTERNS = {'.go': GO, '.proto': GO, '.js': JS, '.ts': JS, '.cjs': JS, '.mjs': JS,
            '.css': CSS, '.html': HTML, '.sh': SHELL}
SUFFIXES = {'.py', '.rs', '.wit', *PATTERNS}


def spans(text, suffix, starts):
    if suffix in ('.rs', '.wit'):
        for start, end, comment in rust_tokens(text):
            if comment:
                yield start, end
    elif suffix == '.py':
        for token in tokenize.generate_tokens(io.StringIO(text).readline):
            if token.type == tokenize.COMMENT:
                row, col = token.start
                start = starts[row - 1] + col
                yield start, start + len(token.string)
    else:
        for match in PATTERNS[suffix].finditer(text):
            if match.lastgroup == 'comment':
                yield match.span()


Comment = namedtuple('Comment', 'line text kind')


def classify(suffix, lines, first, last, raw):
    if re.match(r'(?:#|//|/\*)\s*(?:SPDX-License-Identifier:|Copyright\b)', raw):
        return 'directive'
    if suffix in ('.py', '.sh') and first == 1 and raw.startswith('#!'):
        return 'directive'
    if suffix == '.sh' and re.match(r'#\s*shellcheck ', raw):
        return 'directive'
    if suffix == '.py' and (re.match(r'#\s*(?:noqa\b|type:|fmt:)', raw)
                            or first <= 2 and re.search(r'coding[:=]', raw)):
        return 'directive'
    if suffix in ('.rs', '.wit'):
        if re.match(r'//(?:!|/(?!/))|/\*(?:!|\*(?![*/]))', raw):
            return 'doc'
        if raw.startswith('// SAFETY:'):
            return 'safety'
        if (lines[first - 1].lstrip().startswith('#![allow(unsafe_code)]')
                or (last < len(lines) and lines[last].strip() == '#![allow(unsafe_code)]')):
            return 'justification'
    if suffix == '.go':
        if raw.startswith(('//go:', '// +build ')):
            return 'directive'
        if (lines[first - 1].startswith(raw.split('\n')[0]) and last < len(lines)
                and re.match(r'(package|func|type|var|const)\s', lines[last])):
            return 'doc'
    if suffix in ('.ts', '.js', '.cjs', '.mjs'):
        if raw.startswith(('/// <reference ', '// @ts-')):
            return 'directive'
        if raw.startswith('/**') and not raw.startswith('/***'):
            return 'doc'
    return 'ordinary'


def inventory(text, suffix):
    starts = [0] + [m.end() for m in re.finditer('\n', text)]
    lines = text.split('\n')
    comments = []
    occupied = set()
    masked = lines.copy()
    for start, end in spans(text, suffix, starts):
        first = bisect_right(starts, start)
        last = bisect_right(starts, end - 1)
        raw = text[start:end]
        for row in range(first - 1, last):
            occupied.add(row)
            col = max(0, start - starts[row])
            stop = min(len(lines[row]), end - starts[row])
            masked[row] = masked[row][:col] + ' ' * (stop - col) + masked[row][stop:]
        kind = classify(suffix, lines, first, last, raw)
        comments.append(Comment(first, raw, kind))
    for i in range(1, len(comments)):
        before, here = comments[i - 1:i + 1]
        if (before.kind == 'safety' and here.kind == 'ordinary' and here.line == before.line + 1
                and lines[here.line - 1].lstrip().startswith('//')):
            comments[i] = here._replace(kind='safety')
    for i in reversed(range(len(comments) - 1)):
        here, after = comments[i:i + 2]
        if (here.kind == 'ordinary' and here.line + 1 == after.line and not masked[here.line - 1].strip()
                and (after.kind == 'justification' or suffix == '.go' and after.kind == 'doc')):
            comments[i] = here._replace(kind=after.kind)
    standalone = {row + 1 for row in occupied if not masked[row].strip()}
    return comments, standalone, len(occupied) - len(standalone)
