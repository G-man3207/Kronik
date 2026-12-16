import argparse
import hashlib
import subprocess
import sys
import tokenize
from collections import Counter, defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from source_tokens import SUFFIXES, inventory


ROOT = Path(__file__).resolve().parents[1]
BASELINE = ROOT / 'scripts/comment-baseline.txt'
EXCLUDED = ('docs/', 'tests/compatibility/', 'proto/opentelemetry/', 'sdk/go/internal/wit/',
            'sdk/go/wit/deps/', 'sdk/ts/types/')


def sources():
    paths = subprocess.check_output(['git', 'ls-files', '-z', '--cached', '--others',
                                     '--exclude-standard'], cwd=ROOT)
    for name in sorted(set(paths.decode().split('\0'))):
        suffix = '.sh' if name == '.husky/pre-commit' else Path(name).suffix
        if suffix not in SUFFIXES or name.startswith(EXCLUDED):
            continue
        path = ROOT / name
        if not path.is_symlink() and path.is_file():
            yield name, suffix, path.read_text(encoding='utf-8')


def ordinary(comments):
    return [c for c in comments if c.kind == 'ordinary']


def signature(comments):
    if not comments:
        return None
    payload = '\0'.join(sorted(c.text for c in comments)).encode()
    return f'{len(comments)} {hashlib.sha256(payload).hexdigest()[:20]}'


def baseline_text(entries):
    return ''.join(f'{entries[path]} {path}\n' for path in sorted(entries))


def previous(path, suffix):
    content = subprocess.check_output(['git', 'show', 'HEAD:' + path], cwd=ROOT)
    return ordinary(inventory(content.decode(), suffix)[0])


def check(entries, files, ratchet=False):
    current = {}
    errors = []
    for name, suffix, text in files:
        comments = ordinary(inventory(text, suffix)[0])
        if not comments:
            continue
        current[name] = signature(comments)
        if current[name] == entries.get(name):
            continue
        old = previous(name, suffix) if name in entries else []
        if ratchet and signature(old) != entries.get(name):
            errors.append(f'{name}: baseline does not match HEAD; cannot verify a second reduction')
            continue
        budget = Counter(c.text for c in old)
        for comment in comments:
            if not budget[comment.text]:
                errors.append(f'{name}:{comment.line}: new implementation comment')
            else:
                budget[comment.text] -= 1
        if name in entries and len(comments) >= int(entries[name].split()[0]):
            errors.append(f'{name}: changed comment baseline without a reduction')
    if not errors and entries != current and not ratchet:
        errors.append('comments removed; run python3 scripts/check-comments.py --ratchet')
    return current, errors


def report(files, show):
    totals = defaultdict(Counter)
    for name, suffix, text in files:
        comments, standalone, mixed = inventory(text, suffix)
        removable = set()
        for c in ordinary(comments):
            removable.update(range(c.line, c.line + 1 + c.text.count('\n')))
            if show:
                print(f'{name}:{c.line}: {c.text}')
        totals[suffix].update(files=1, lines=len(text.splitlines()), standalone=len(standalone),
                              ordinary=len(removable & standalone), inline=mixed)
    if not show:
        print('source    files     lines   comment-only   ordinary-only   mixed')
        for suffix, counts in [*sorted(totals.items()), ('total', sum(totals.values(), Counter()))]:
            print(f"{suffix:8} {counts['files']:6} {counts['lines']:9} {counts['standalone']:14}"
                  f" {counts['ordinary']:15} {counts['inline']:7}")


def main():
    parser = argparse.ArgumentParser(description='Reject new implementation comments.')
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--ratchet', action='store_true', help='record removals only')
    mode.add_argument('--stats', action='store_true', help='count physical source lines')
    mode.add_argument('--list', action='store_true', help='show ordinary comments for review')
    parser.add_argument('paths', nargs='*', help='limit --stats or --list to these paths')
    args = parser.parse_args()
    if args.stats or args.list:
        paths = [Path(p).resolve() for p in args.paths]
        report((f for f in sources() if not paths or any((ROOT / f[0]).is_relative_to(p) for p in paths)), args.list)
        return 0
    if args.paths:
        parser.error('the ratchet always checks the whole tree')
    entries = {}
    for line in BASELINE.read_text().splitlines():
        count, digest, path = line.split(' ', 2)
        entries[path] = f'{count} {digest}'
    current, errors = check(entries, sources(), args.ratchet)
    if errors:
        for message in errors:
            print(f'error: {message}', file=sys.stderr)
        return 1
    if args.ratchet:
        BASELINE.write_text(baseline_text(current))
    print(f'comments: no additions; {len(current)} files with implementation comments')
    return 0


if __name__ == '__main__':
    try:
        sys.exit(main())
    except (OSError, ValueError, SyntaxError, tokenize.TokenError, subprocess.CalledProcessError) as error:
        sys.exit(f'error: {error}')
