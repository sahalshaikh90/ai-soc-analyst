"""Unit tests for Agent 1: Log Analysis (CSV / JSON / text, quarantine)."""
from datetime import datetime

from app.agents.log_analysis import LogAnalysisAgent
from app.models.contracts import EventType, Outcome

agent = LogAnalysisAgent()

CSV_OK = """timestamp,source_ip,username,event_type,outcome
2026-12-14 08:00:01,10.0.1.11,alice,login_success,success
2026-12-14 08:05:00,203.0.113.5,admin,login_failure,failure
"""

CSV_BAD_IP = """timestamp,source_ip,username,event_type,outcome
2026-12-14 08:00:01,not-an-ip,alice,login_success,success
2026-12-14 08:05:00,,admin,login_failure,failure
2026-12-14 08:06:00,10.0.1.12,admin,login_failure,failure
"""

CSV_MISSING_TS = """timestamp,source_ip,username,event_type,outcome
,10.0.1.11,alice,login_success,success
2026-12-14 08:06:00,10.0.1.12,admin,login_failure,failure
"""

CSV_ALIASES = """time,ip_address,user,status,result
2026-12-14 09:00:00,10.0.2.20,bob,login_success,success
2026-12-14 09:01:00,10.0.2.20,bob,login_failure,failed
"""

JSON_ARRAY = """[
 {"timestamp": "2026-12-14T08:00:00", "source_ip": "10.0.1.11", "username": "alice",
  "event_type": "login_success", "outcome": "success"},
 {"timestamp": "2026-12-14T08:01:00", "source_ip": "10.0.1.12", "username": "bob",
  "event_type": "login_failure", "outcome": "failure"}
]"""

JSON_LINES = """{"timestamp": "2026-12-14T08:00:00", "source_ip": "10.0.1.11", "username": "alice", "event_type": "login_success", "outcome": "success"}
{"timestamp": "2026-12-14T08:01:00", "source_ip": "10.0.1.12", "username": "bob", "event_type": "login_failure", "outcome": "failure"}
not json at all
"""

TEXT_LOG = """2026-12-14 08:00:01 FAILED login from 203.0.113.5 user=admin
2026-12-14 08:00:05 SUCCESS login from 10.0.1.11 user=alice
garbage line without pattern
"""


class TestCsvParsing:
    def test_normal_rows_parsed(self):
        res = agent.analyze_text(CSV_OK)
        assert res.format == "csv"
        assert res.valid_count == 2
        assert len(res.quarantined) == 0
        assert res.records[0].event_type == EventType.LOGIN_SUCCESS
        assert res.records[1].outcome == Outcome.FAILURE

    def test_invalid_ip_quarantined(self):
        res = agent.analyze_text(CSV_BAD_IP)
        assert res.valid_count == 1
        assert len(res.quarantined) == 2
        reasons = " | ".join(q.reason for q in res.quarantined)
        assert "IP" in reasons

    def test_missing_timestamp_quarantined(self):
        res = agent.analyze_text(CSV_MISSING_TS)
        assert res.valid_count == 1
        assert len(res.quarantined) == 1
        assert "timestamp" in res.quarantined[0].reason

    def test_column_aliases_mapped(self):
        res = agent.analyze_text(CSV_ALIASES)
        assert res.valid_count == 2
        assert res.records[0].source_ip == "10.0.2.20"
        assert res.records[0].username == "bob"
        assert res.records[1].outcome == Outcome.FAILURE


class TestJsonParsing:
    def test_json_array(self):
        res = agent.analyze_text(JSON_ARRAY)
        assert res.format == "json"
        assert res.valid_count == 2
        assert res.records[0].timestamp == datetime(2026, 12, 14, 8, 0, 0)

    def test_json_lines_with_bad_line(self):
        res = agent.analyze_text(JSON_LINES)
        assert res.valid_count == 2
        assert len(res.quarantined) == 1

    def test_completely_invalid_json(self):
        res = agent.analyze_text("{broken json")
        assert res.valid_count == 0
        assert len(res.quarantined) == 1

    def test_json_not_object(self):
        res = agent.analyze_text('["a", "b"]')
        assert res.valid_count == 0
        assert len(res.quarantined) == 2


class TestTextParsing:
    def test_text_log(self):
        res = agent.analyze_text(TEXT_LOG)
        assert res.format == "text"
        assert res.valid_count == 2
        assert res.records[0].source_ip == "203.0.113.5"
        assert res.records[0].event_type == EventType.LOGIN_FAILURE
        assert res.records[1].event_type == EventType.LOGIN_SUCCESS
        assert len(res.quarantined) == 1

    def test_empty_input(self):
        res = agent.analyze_text("")
        assert res.valid_count == 0


class TestSafety:
    def test_control_characters_stripped(self):
        csv_data = (
            "timestamp,source_ip,username,event_type,outcome\n"
            '2026-12-14 08:00:00,10.0.1.11,"evil\\nuser",login_success,success\n'
        )
        res = agent.analyze_text(csv_data)
        assert res.valid_count == 1
        assert "\n" not in res.records[0].username

    def test_field_length_capped(self):
        long_user = "u" * 5000
        csv_data = (
            "timestamp,source_ip,username,event_type,outcome\n"
            f"2026-12-14 08:00:00,10.0.1.11,{long_user},login_success,success\n"
        )
        res = agent.analyze_text(csv_data)
        assert res.valid_count == 1
        assert len(res.records[0].username) <= 256

    def test_no_code_execution(self):
        """Log content must never be executed — a python line is just data."""
        res = agent.analyze_text(
            "timestamp,source_ip,username,event_type,outcome\n"
            "2026-12-14 08:00:00,10.0.1.11,__import__('os').system('echo hi'),"
            "login_success,success\n"
        )
        assert res.valid_count == 1  # stored as plain text, nothing ran
        assert "__import__" in res.records[0].username
