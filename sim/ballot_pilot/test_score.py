"""Synthetic fixtures only. Run python -B -m unittest here."""
from pathlib import Path
import re
import tempfile
import unittest

import score


class PilotTests(unittest.TestCase):
    def test_packet_matches_scoring_keys(self):
        text = Path(__file__).with_name("packet.md").read_text(encoding="utf8")
        self.assertEqual(re.findall(r"^\*\*(\w\d)\*\*", text, re.M), score.CASES)

    def test_conditional_pairs_and_transfers(self):
        votes = [("T", "T"), ("T", "U"), ("F", "-"), ("U", "-")]
        self.assertEqual(score.metrics(votes), (5, 6, 1, 1, 2, 4, 4, 120000))
        self.assertEqual(score.metrics([("F", "-"), ("U", "-")]), (1, 1, 0, 0, 1, 2, 0, 0))
        self.assertEqual(score.metrics([("T", "F"), ("T", "U")]), (0, 1, 1, 1, 1, 2, 1, 30000))
        for vote in votes + [("T", "F")]:
            self.assertEqual(sum(score.payout(vote)), 100000)

    def test_csv_validation(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "mock.csv"
            text = "case,q1,q3,evidence\n" + "".join(f'{c},U,-,"sample, only"\n' for c in score.CASES)
            path.write_text(text, encoding="utf8")
            self.assertEqual(len(score.read_ballot(path)), 8)
            for bad in [text.replace("U,-", "U,F"), text.split("P5")[0],
                        text + "P5,T,F,abc\n", text.replace("U,-", "A,-")]:
                path.write_text(bad, encoding="utf8")
                with self.assertRaises(ValueError):
                    score.read_ballot(path)
