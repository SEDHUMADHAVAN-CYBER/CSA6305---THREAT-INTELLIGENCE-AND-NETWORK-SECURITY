import sys
import unittest
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from threat_intel_cli import (  # noqa: E402
    InputError,
    load_threats,
    parse_indicator,
    risk_score,
    risk_severity,
    triage_indicator,
)


class RiskScoringTests(unittest.TestCase):
    def test_score_and_severity_boundaries(self):
        self.assertEqual(risk_score(4, 5), 20)
        self.assertEqual(risk_severity(20), "Critical")
        self.assertEqual(risk_severity(12), "High")
        self.assertEqual(risk_severity(6), "Medium")
        self.assertEqual(risk_severity(5), "Low")

    def test_rejects_out_of_range_and_boolean_scores(self):
        for likelihood, impact in ((0, 3), (3, 6), (True, 4)):
            with self.subTest(likelihood=likelihood, impact=impact):
                with self.assertRaises(ValueError):
                    risk_score(likelihood, impact)

    def test_sample_threats_are_sorted_by_risk(self):
        threats = load_threats()
        self.assertEqual(threats[0].threat_id, "TR-01")
        self.assertEqual(
            [threat.score for threat in threats],
            [20, 16, 16, 16, 15, 15, 15, 12, 12, 12],
        )


class IndicatorTriageTests(unittest.TestCase):
    def setUp(self):
        self.now = datetime(2026, 6, 1, tzinfo=timezone.utc)
        self.valid = {
            "id": "TEST-001",
            "type": "ip",
            "value": "192.0.2.44",
            "affected_assets": ["AR-05"],
            "source_reliability": "B",
            "information_credibility": 2,
            "confidence": "medium",
            "first_seen": "2026-01-01T00:00:00Z",
            "expires_at": "2027-01-01T00:00:00Z",
            "tlp": "TLP:AMBER"
        }

    def test_valid_indicator_requires_human_review_not_enforcement(self):
        result = triage_indicator(parse_indicator(self.valid), self.now)
        self.assertEqual(result["disposition"], "REVIEW_REQUIRED")
        self.assertFalse(result["automatic_enforcement"])
        self.assertEqual(result["affected_assets"], ["AR-05"])

    def test_expired_indicator_is_not_recommended_for_enforcement(self):
        expired = dict(self.valid, expires_at="2026-05-01T00:00:00Z")
        result = triage_indicator(parse_indicator(expired), self.now)
        self.assertEqual(result["disposition"], "EXPIRED")

    def test_unreliable_or_unmapped_indicator_is_held(self):
        untrusted = dict(
            self.valid,
            source_reliability="F",
            information_credibility=6,
            confidence="low",
            affected_assets=[]
        )
        result = triage_indicator(parse_indicator(untrusted), self.now)
        self.assertEqual(result["disposition"], "HOLD")

    def test_future_observation_time_is_held(self):
        future = dict(self.valid, first_seen="2026-07-01T00:00:00Z")
        result = triage_indicator(parse_indicator(future), self.now)
        self.assertEqual(result["disposition"], "HOLD")
        self.assertIn("future", result["reasons"][0])

    def test_invalid_ip_and_unknown_asset_are_rejected(self):
        with self.assertRaises(InputError):
            parse_indicator(dict(self.valid, value="999.999.999.999"))
        with self.assertRaises(InputError):
            parse_indicator(dict(self.valid, affected_assets=["AR-99"]))

    def test_malformed_grades_are_rejected(self):
        for field, value in (
            ("source_reliability", []),
            ("confidence", []),
            ("tlp", []),
        ):
            with self.subTest(field=field):
                with self.assertRaises(InputError):
                    parse_indicator(dict(self.valid, **{field: value}))

    def test_timestamp_must_include_timezone(self):
        with self.assertRaises(InputError):
            parse_indicator(dict(self.valid, first_seen="2026-01-01T00:00:00"))


if __name__ == "__main__":
    unittest.main()
