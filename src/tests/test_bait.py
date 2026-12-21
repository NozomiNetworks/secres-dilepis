"""Keeps bait traceable: every bait file and keyword belongs to exactly one rule, and the engine serves it."""
import html
import unittest

import dilepis
from request import Request
from detection.engine import Engine
from detection.rules.rule import BAIT_DIR


class BaitTest(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.engine = Engine()
        cls.baits = [(rule, bait) for rule in cls.engine.rules for bait in rule.bait]

    def test_each_bait_is_served_by_its_rule(self):
        for rule, bait in self.baits:
            for method in ('GET', 'HEAD'):
                with self.subTest(rule=rule.name, path=bait.path, method=method):
                    detections = self.engine.scan(Request(method, bait.path))
                    self.assertEqual([d['rule'] for d in detections], [rule.name])
                    self.assertEqual(detections[0]['veredict'], 'FINGERPRINTING')
                    self.assertEqual(detections[0]['response_text'], (BAIT_DIR / bait.file).read_bytes())
                    self.assertIn('Content-Type', detections[0]['response_headers'])

    def test_bait_paths_are_unique(self):
        paths = [bait.path for _, bait in self.baits]
        self.assertEqual(len(paths), len(set(paths)), 'two rules serve bait on the same path')

    def test_no_orphan_bait_files(self):
        referenced = {bait.file for _, bait in self.baits} | {'index.html'}
        on_disk = {str(path.relative_to(BAIT_DIR)) for path in BAIT_DIR.rglob('*') if path.is_file()}
        self.assertEqual(on_disk - referenced, set(), 'bait files not owned by any rule')

    def test_composite_index(self):
        page = dilepis.render_index(self.engine.rules).decode()
        self.assertNotIn('<!--KEYWORDS-->', page)
        for rule in self.engine.rules:
            for keyword in rule.keywords:
                self.assertIn(f'<span>{html.escape(keyword)}</span>', page)
            # Rule names or CVE ids in the page would give the honeypot away
            self.assertNotIn(rule.name, page)
            if rule.exploit_ref:
                self.assertNotIn(rule.exploit_ref, page)


if __name__ == '__main__':
    unittest.main()
