import runpy
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch


CHECK = runpy.run_path(str(Path(__file__).resolve().parents[1] / 'check-comments.py'))
inventory = CHECK['inventory']
check = CHECK['check']


def ordinary(text, suffix='.rs'):
    return CHECK['ordinary'](inventory(text, suffix)[0])


class SourceComments(unittest.TestCase):
    def test_rust_literals_lifetimes_and_nested_blocks(self):
        text = r'''fn f<'a>(s: &'a str) {
    let x = br##"// not a comment "# /* still raw */"##;
    let y = "escaped \" //"; let z = '"'; // tail
    /* outer /* inner */
       end */
    f(/* first */ s); /* second */
}'''
        comments, standalone, mixed = inventory(text, '.rs')
        self.assertEqual([c.line for c in comments], [3, 4, 6, 6])
        self.assertEqual((standalone, mixed), ({4, 5}, 2))
        with self.assertRaisesRegex(ValueError, 'unterminated'):
            inventory('/* unfinished /* nested */', '.rs')

    def test_documentation_and_safety_are_not_a_budget_for_prose(self):
        text = ('//! module\n// reason\n#![allow(unsafe_code)]\n/// item\n'
                '/** doc */\n// SAFETY: proof\n// continued\nunsafe {}\n//// divider\n')
        self.assertEqual([c.text for c in ordinary(text)], ['//// divider'])

    def test_script_strings_heredocs_and_directives(self):
        for suffix, source in [
            ('.py', '#!/usr/bin/env python3\ns = """\n# data\n"""  # noqa: E402\nx = 0  # tail'),
            ('.sh', '#!/bin/sh\n# shellcheck disable=SC1234\ncmd <<\'EOF\'\n# data\nEOF\necho "$#" # tail'),
        ]:
            with self.subTest(suffix=suffix):
                self.assertEqual([c.text for c in ordinary(source, suffix)], ['# tail'])

    def test_other_languages(self):
        for suffix, source in [
            ('.go', '//go:build test\n// Package doc\npackage p\nx := `//data` // tail'),
            ('.ts', '/** API */ const url = `https://example.org`; // tail'),
            ('.js', r'let re = /https?:\/\//; let x = a / b; // tail'),
            ('.proto', 'option x = "https://example.org"; // tail'),
            ('.wit', '/// public\ninterface example {} // tail'),
        ]:
            with self.subTest(suffix=suffix):
                self.assertEqual([c.text for c in ordinary(source, suffix)], ['// tail'])
        self.assertEqual(len(ordinary('/* style */', '.css')), 1)
        self.assertEqual(len(ordinary('<!-- page -->', '.html')), 1)


class Ratchet(unittest.TestCase):
    def test_only_exact_subsets_pass_when_lowering(self):
        old = ordinary('// one\n// two\n// two')
        baseline = {'a.rs': CHECK['signature'](old)}
        with patch.dict(check.__globals__, previous=lambda *_: old):
            shifted = [('a.rs', '.rs', 'fn f() {}\n// one\n// two\n// two')]
            self.assertEqual(check(baseline, shifted), (baseline, []))
            fewer = [('a.rs', '.rs', '// two')]
            self.assertIn('--ratchet', check(baseline, fewer)[1][0])
            lower, errors = check(baseline, fewer, ratchet=True)
            self.assertFalse(errors)
            self.assertEqual(check(lower, fewer), (lower, []))
            self.assertEqual(check(lower, [], ratchet=True), ({}, []))
            for source in ('// new', '// one\n// one', '// two\n// two\n// replacement'):
                for update in (True, False):
                    _, errors = check(baseline, [('a.rs', '.rs', source)], ratchet=update)
                    self.assertIn('new implementation comment', errors[0])

    def test_an_earlier_reduction_cannot_be_spent_again(self):
        old = ordinary('// one\n// two\n// three')
        baseline = {'a.rs': CHECK['signature'](old[1:])}
        with patch.dict(check.__globals__, previous=lambda *_: old):
            _, errors = check(baseline, [('a.rs', '.rs', '// one')], ratchet=True)
            self.assertIn('baseline does not match HEAD', errors[0])

    def test_new_path_cannot_borrow_deleted_allowance(self):
        baseline = {'a.rs': CHECK['signature'](ordinary('// old'))}
        _, errors = check(baseline, [('b.rs', '.rs', 'fn f() {}\n// old')], ratchet=True)
        self.assertIn('b.rs:2:', errors[0])

    def test_new_files_are_seen_but_ignored_generated_and_symlinked_files_are_not(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            subprocess.run(['git', 'init', '-q'], cwd=root, check=True)
            (root / '.gitignore').write_text('target/\n')
            for name in ('new file.rs', 'target/b.rs', 'sdk/ts/types/c.ts', 'tests/compatibility/d.wit'):
                file = root / name
                file.parent.mkdir(parents=True, exist_ok=True)
                file.write_text('// new')
            (root / 'link.rs').symlink_to('new file.rs')
            with patch.dict(check.__globals__, ROOT=root):
                self.assertEqual(list(CHECK['sources']()), [('new file.rs', '.rs', '// new')])
