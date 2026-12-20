import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from acceptance_m24 import Violation, turn_counts


class TurnCountsTest(unittest.TestCase):
    def test_only_chat_turns_above_the_latency_bound_count_as_slow(self):
        metrics = '''kronik_turn_duration_seconds_bucket{kind="chat",le="0.1"} 10
kronik_turn_duration_seconds_bucket{kind="chat",le="0.25"} 17
kronik_turn_duration_seconds_bucket{kind="chat",le="0.5"} 19
kronik_turn_duration_seconds_count{kind="chat"} 20
kronik_turn_duration_seconds_sum{kind="chat"} 2.71
kronik_turn_duration_seconds_bucket{kind="other",le="0.25"} 1
kronik_turn_duration_seconds_count{kind="other"} 101
'''
        self.assertEqual(turn_counts(metrics), {"turns": 20, "over_250_ms": 3})

    def test_incomplete_histogram_is_not_a_zero_latency_sample(self):
        with self.assertRaises(Violation):
            turn_counts('kronik_turn_duration_seconds_count{kind="chat"} 20\n')
