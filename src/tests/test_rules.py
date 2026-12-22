"""Replays every rule's samples through the full engine, which also catches rules that overlap."""
import unittest

from detection.engine import Engine


class RuleSamplesTest(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.engine = Engine()

    def test_rules_are_loaded(self):
        names = [rule.name for rule in self.engine.rules]
        self.assertIn('CVE_2023_1389', names)
        self.assertIn('basic', names)
        self.assertNotIn('unknown', names)
        self.assertEqual(len(names), len(set(names)), 'rule names must be unique')

    def test_every_rule_has_samples(self):
        for rule in self.engine.rules:
            with self.subTest(rule=rule.name):
                self.assertTrue(rule.samples, f'{rule.name} has no samples')

    def test_samples(self):
        for rule in self.engine.rules:
            for index, sample in enumerate(rule.samples):
                with self.subTest(rule=rule.name, sample=index):
                    detections = self.engine.scan(sample.build())
                    self.assertEqual([d['rule'] for d in detections], [rule.name],
                                     'sample must trigger exactly its own rule')
                    detection = detections[0]
                    self.assertEqual(detection['veredict'], sample.expect.name, detection.get('error'))
                    if sample.command is not None:
                        self.assertEqual(detection.get('command'), sample.command)


if __name__ == '__main__':
    unittest.main()
