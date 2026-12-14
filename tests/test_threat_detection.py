"""Unit tests for Agent 2: Threat Detection (rules, ML, suppression)."""
from datetime import datetime, timedelta

from app.agents.threat_detection import ThreatDetectionAgent
from app.models.contracts import (
    EventType,
    NormalizedLogEntries,
    NormalizedLogRecord,
    Outcome,
    Severity,
)

T0 = datetime(2026, 12, 14, 9, 0, 0)


def rec(minutes, ip, user, event=EventType.LOGIN_FAILURE, outcome=Outcome.FAILURE, line=1):
    return NormalizedLogRecord(
        timestamp=T0 + timedelta(minutes=minutes), source_ip=ip, username=user,
        event_type=event, outcome=outcome, raw_line="x", line_number=line,
    )


def entries(records):
    return NormalizedLogEntries(records=records, total_lines=len(records),
                                valid_count=len(records))


def detect(records, rules=None):
    return ThreatDetectionAgent(rules).detect(entries(records))


class TestNormalActivity:
    def test_clean_log_produces_zero_alerts(self):
        records = [
            rec(m, "10.0.1.11", u, EventType.LOGIN_SUCCESS, Outcome.SUCCESS)
            for m, u in [(5, "alice"), (30, "bob"), (60, "carol"), (120, "dave")]
        ]
        result = detect(records)
        assert result.alerts == []


class TestBruteForce:
    def test_brute_force_detected_high(self):
        records = [rec(i * 0.05, "203.0.113.55", "admin") for i in range(30)]
        result = detect(records)
        bf = [a for a in result.alerts if a.rule_id == "BRUTE_FORCE"]
        assert bf, "brute force alert must fire"
        assert bf[0].severity == Severity.HIGH  # no success
        assert bf[0].source_ip == "203.0.113.55"
        assert bf[0].event_count >= 10
        assert "203.0.113.55" in bf[0].reason

    def test_brute_force_then_success_is_critical(self):
        records = [rec(i * 0.05, "203.0.113.55", "admin") for i in range(15)]
        records.append(rec(3, "203.0.113.55", "admin", EventType.LOGIN_SUCCESS, Outcome.SUCCESS))
        result = detect(records)
        bf = [a for a in result.alerts if a.rule_id == "BRUTE_FORCE"]
        assert bf and bf[0].severity == Severity.CRITICAL

    def test_below_threshold_no_alert(self):
        records = [rec(i * 0.05, "203.0.113.55", "admin") for i in range(6)]
        result = detect(records)
        assert [a for a in result.alerts if a.rule_id == "BRUTE_FORCE"] == []


class TestRepeatedFailures:
    def test_repeated_failures_against_user(self):
        records = [
            rec(i, f"198.51.100.{i % 5 + 1}", "bob") for i in range(20)
        ]
        result = detect(records)
        rf = [a for a in result.alerts if a.rule_id == "REPEATED_FAILURES"]
        assert rf and rf[0].username == "bob"
        assert "bob" in rf[0].reason


class TestCredentialStuffing:
    def test_one_ip_many_accounts(self):
        records = [
            rec(i * 0.5, "198.51.100.77", f"user{i:02d}") for i in range(12)
        ]
        result = detect(records)
        cs = [a for a in result.alerts if a.rule_id == "CREDENTIAL_STUFFING"]
        assert cs and cs[0].severity == Severity.HIGH


class TestOffHours:
    def test_off_hours_success_flagged(self):
        night = datetime(2026, 12, 14, 2, 30, 0)
        records = [
            NormalizedLogRecord(
                timestamp=night, source_ip="45.33.32.156", username="carol",
                event_type=EventType.LOGIN_SUCCESS, outcome=Outcome.SUCCESS,
                raw_line="x", line_number=1,
            )
        ]
        result = detect(records)
        oh = [a for a in result.alerts if a.rule_id == "OFF_HOURS_LOGIN"]
        assert oh and oh[0].severity == Severity.LOW

    def test_business_hours_not_flagged(self):
        records = [
            rec(10, "10.0.1.11", "alice", EventType.LOGIN_SUCCESS, Outcome.SUCCESS)
        ]
        result = detect(records)
        assert [a for a in result.alerts if a.rule_id == "OFF_HOURS_LOGIN"] == []


class TestAccountCompromise:
    def test_failures_then_success_critical(self):
        records = [rec(i, "45.33.32.156", "carol") for i in range(6)]
        records.append(rec(6.5, "45.33.32.156", "carol",
                           EventType.LOGIN_SUCCESS, Outcome.SUCCESS))
        result = detect(records)
        ac = [a for a in result.alerts if a.rule_id == "ACCOUNT_COMPROMISE"]
        assert ac and ac[0].severity == Severity.CRITICAL
        assert "carol" in ac[0].reason

    def test_few_failures_then_success_not_compromise(self):
        records = [rec(i, "10.0.1.11", "alice") for i in range(2)]
        records.append(rec(2.5, "10.0.1.11", "alice",
                           EventType.LOGIN_SUCCESS, Outcome.SUCCESS))
        result = detect(records)
        assert [a for a in result.alerts if a.rule_id == "ACCOUNT_COMPROMISE"] == []


class TestAnomalyML:
    def test_isolation_forest_flags_outlier_ip(self):
        # one IP with an extreme profile vs many normal IPs
        records = []
        for i in range(10):  # 10 normal IPs, modest activity
            for j in range(8):
                records.append(rec(j, f"10.0.1.{i}", f"user{i}"))
        for i in range(60):  # one extreme outlier
            records.append(rec(i * 0.02, "203.0.113.9", "admin"))
        result = detect(records)
        ml = [a for a in result.alerts if a.rule_id == "ML_ANOMALY"]
        assert ml, "Isolation Forest should flag the extreme outlier profile"

    def test_anomaly_disabled(self):
        records = []
        for i in range(10):
            for j in range(8):
                records.append(rec(j, f"10.0.1.{i}", f"user{i}"))
        for i in range(60):
            records.append(rec(i * 0.02, "203.0.113.9", "admin"))
        result = ThreatDetectionAgent(
            {"anomaly": {"enabled": False}}
        ).detect(entries(records))
        assert [a for a in result.alerts if a.rule_id == "ML_ANOMALY"] == []


class TestFalsePositives:
    def test_allowlisted_ip_suppressed(self):
        records = [rec(i * 0.05, "10.9.9.9", "admin") for i in range(30)]
        rules = {"suppression": {"allowlist_ips": ["10.9.9.9"]}}
        result = detect(records, rules)
        assert [a for a in result.alerts if a.source_ip == "10.9.9.9"] == []

    def test_allowlisted_cidr_downgrade(self):
        records = [rec(i * 0.05, "10.9.9.5", "admin") for i in range(30)]
        rules = {"suppression": {"allowlist_ips": ["10.9.9.0/29"],
                                 "allowlist_action": "downgrade"}}
        result = detect(records, rules)
        hits = [a for a in result.alerts if a.source_ip == "10.9.9.5"]
        assert hits and all(a.severity == Severity.LOW for a in hits)

    def test_allowlisted_username_suppressed(self):
        records = [rec(i, f"198.51.100.{i % 5 + 1}", "svc_monitor") for i in range(20)]
        rules = {"suppression": {"allowlist_usernames": ["svc_monitor"]}}
        result = detect(records, rules)
        assert [a for a in result.alerts if a.username == "svc_monitor"] == []

    def test_cooldown_dedupes_realerts(self):
        records = [rec(i * 0.05, "203.0.113.55", "admin") for i in range(30)]
        records += [rec(60 + i * 0.05, "203.0.113.55", "admin") for i in range(30)]
        result = detect(records)  # default cooldown 60 min
        bf = [a for a in result.alerts if a.rule_id == "BRUTE_FORCE"]
        assert len(bf) == 1


class TestSeverityAndExplanation:
    def test_every_alert_has_reason_and_evidence(self):
        records = [rec(i * 0.05, "203.0.113.55", "admin") for i in range(30)]
        records.append(rec(3, "203.0.113.55", "admin",
                           EventType.LOGIN_SUCCESS, Outcome.SUCCESS))
        result = detect(records)
        assert result.alerts
        for a in result.alerts:
            assert a.reason and len(a.reason) > 20
            assert a.severity in (Severity.CRITICAL, Severity.HIGH,
                                  Severity.MEDIUM, Severity.LOW)
            assert a.alert_id  # assigned by detect()
