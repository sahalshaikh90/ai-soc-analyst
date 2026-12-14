"""Agent 2: Threat Detection Agent.

Two-stage detection, deliberately NOT LLM-based:
1. Deterministic rules (config/detection_rules.yaml) — brute force, repeated
   failures, credential stuffing, off-hours logins, account compromise.
2. Isolation Forest anomaly detection (scikit-learn) over per-IP and per-user
   aggregate profiles, catching shapes nobody wrote a rule for.
Then: false-positive suppression (allowlists, cooldown) and severity
classification (critical/high/medium/low), each alert carrying a plain-language
reason and its evidence line numbers.
"""
from __future__ import annotations

import ipaddress
import uuid
from collections import defaultdict
from datetime import datetime, timedelta
from typing import Dict, List, Optional, Tuple

import yaml

from app.models.contracts import (
    EventType,
    NormalizedLogEntries,
    NormalizedLogRecord,
    Outcome,
    SEVERITY_ORDER,
    Severity,
    ThreatAlert,
    ThreatAlerts,
)

DEFAULT_RULES = {
    "suppression": {
        "allowlist_ips": [],
        "allowlist_usernames": [],
        "realert_cooldown_minutes": 60,
        "allowlist_action": "suppress",
    },
    "brute_force": {
        "enabled": True, "failure_threshold": 10, "window_minutes": 5,
        "severity": "high", "severity_on_success": "critical",
    },
    "repeated_failures": {
        "enabled": True, "failure_threshold": 15, "window_minutes": 30,
        "severity": "medium",
    },
    "credential_stuffing": {
        "enabled": True, "distinct_username_threshold": 10, "window_minutes": 10,
        "severity": "high",
    },
    "off_hours_login": {
        "enabled": True, "business_hours_start": 8, "business_hours_end": 18,
        "weekend_alert": True, "severity": "low",
    },
    "account_compromise": {
        "enabled": True, "pre_failure_threshold": 5, "window_minutes": 30,
        "severity": "critical",
    },
    "anomaly": {
        "enabled": True, "contamination": 0.05, "min_events_for_profile": 5,
        "severity": "medium",
    },
}


def _deep_merge(base: dict, override: dict) -> dict:
    out = dict(base)
    for k, v in (override or {}).items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = _deep_merge(out[k], v)
        else:
            out[k] = v
    return out


class ThreatDetectionAgent:
    """Rules + ML threat detection over normalized log entries."""

    name = "threat_detection"

    def __init__(self, rules: Optional[dict] = None):
        self.rules = _deep_merge(DEFAULT_RULES, rules or {})

    @classmethod
    def from_yaml(cls, path) -> "ThreatDetectionAgent":
        try:
            with open(path, "r", encoding="utf-8") as fh:
                loaded = yaml.safe_load(fh) or {}
            return cls(loaded)
        except (OSError, yaml.YAMLError):
            # corrupt/missing config: run on safe defaults rather than failing
            return cls()

    # ── public entry ─────────────────────────────────────────────────────
    def detect(self, entries: NormalizedLogEntries) -> ThreatAlerts:
        alerts: List[ThreatAlert] = []
        records = entries.records

        alerts += self._rule_brute_force(records)
        alerts += self._rule_repeated_failures(records)
        alerts += self._rule_credential_stuffing(records)
        alerts += self._rule_off_hours(records)
        alerts += self._rule_account_compromise(records)
        alerts += self._detect_anomalies(records)

        alerts = self._suppress_false_positives(alerts)
        alerts = self._dedupe(alerts)

        # stable ids
        for a in alerts:
            a.alert_id = f"ALT-{uuid.uuid4().hex[:12]}"
        alerts.sort(key=lambda a: -SEVERITY_ORDER[a.severity])
        return ThreatAlerts(alerts=alerts, detection_config=self.rules)

    # ── Rule 1: brute force from one IP ──────────────────────────────────
    def _rule_brute_force(self, records: List[NormalizedLogRecord]) -> List[ThreatAlert]:
        cfg = self.rules["brute_force"]
        if not cfg.get("enabled"):
            return []
        threshold = int(cfg["failure_threshold"])
        window = timedelta(minutes=int(cfg["window_minutes"]))

        failures_by_ip: Dict[str, List[NormalizedLogRecord]] = defaultdict(list)
        success_ips = set()
        for r in records:
            if r.event_type == EventType.LOGIN_FAILURE or r.outcome == Outcome.FAILURE:
                failures_by_ip[r.source_ip].append(r)
            elif r.event_type == EventType.LOGIN_SUCCESS:
                success_ips.add(r.source_ip)

        alerts = []
        for ip, fails in failures_by_ip.items():
            fails.sort(key=lambda r: r.timestamp)
            # sliding window scan
            i = 0
            window_records: List[NormalizedLogRecord] = []
            for j, rec in enumerate(fails):
                while fails[i].timestamp < rec.timestamp - window:
                    i += 1
                bucket = fails[i:j + 1]
                if len(bucket) >= threshold:
                    window_records = bucket
            if not window_records:
                continue
            succeeded_later = ip in success_ips
            severity = (
                Severity(cfg["severity_on_success"]) if succeeded_later
                else Severity(cfg["severity"])
            )
            when = "and was followed by at least one successful login from the same IP" \
                if succeeded_later else "with no successful login from this IP"
            alerts.append(ThreatAlert(
                rule_id="BRUTE_FORCE",
                threat_type="brute_force",
                severity=severity,
                source_ip=ip,
                event_count=len(window_records),
                first_seen=window_records[0].timestamp,
                last_seen=window_records[-1].timestamp,
                reason=(f"{len(window_records)} failed login attempts from {ip} within "
                        f"{cfg['window_minutes']} minutes {when}, exceeding the threshold "
                        f"of {threshold}."),
                evidence_line_numbers=[r.line_number for r in window_records[:50]],
            ))
        return alerts

    # ── Rule 2: repeated failures against one username ───────────────────
    def _rule_repeated_failures(self, records: List[NormalizedLogRecord]) -> List[ThreatAlert]:
        cfg = self.rules["repeated_failures"]
        if not cfg.get("enabled"):
            return []
        threshold = int(cfg["failure_threshold"])
        window = timedelta(minutes=int(cfg["window_minutes"]))

        failures_by_user: Dict[str, List[NormalizedLogRecord]] = defaultdict(list)
        for r in records:
            if r.event_type == EventType.LOGIN_FAILURE or r.outcome == Outcome.FAILURE:
                failures_by_user[r.username].append(r)

        alerts = []
        for user, fails in failures_by_user.items():
            fails.sort(key=lambda r: r.timestamp)
            i = 0
            bucket_best: List[NormalizedLogRecord] = []
            for j, rec in enumerate(fails):
                while fails[i].timestamp < rec.timestamp - window:
                    i += 1
                bucket = fails[i:j + 1]
                if len(bucket) >= threshold:
                    bucket_best = bucket
            if not bucket_best:
                continue
            distinct_ips = {r.source_ip for r in bucket_best}
            alerts.append(ThreatAlert(
                rule_id="REPEATED_FAILURES",
                threat_type="repeated_auth_failures",
                severity=Severity(cfg["severity"]),
                username=user,
                event_count=len(bucket_best),
                first_seen=bucket_best[0].timestamp,
                last_seen=bucket_best[-1].timestamp,
                reason=(f"{len(bucket_best)} failed login attempts against account "
                        f"'{user}' within {cfg['window_minutes']} minutes from "
                        f"{len(distinct_ips)} distinct source IP(s), exceeding the "
                        f"threshold of {threshold}."),
                evidence_line_numbers=[r.line_number for r in bucket_best[:50]],
            ))
        return alerts

    # ── Rule 3: credential stuffing (one IP, many accounts) ──────────────
    def _rule_credential_stuffing(self, records: List[NormalizedLogRecord]) -> List[ThreatAlert]:
        cfg = self.rules["credential_stuffing"]
        if not cfg.get("enabled"):
            return []
        threshold = int(cfg["distinct_username_threshold"])
        window = timedelta(minutes=int(cfg["window_minutes"]))

        by_ip: Dict[str, List[NormalizedLogRecord]] = defaultdict(list)
        for r in records:
            by_ip[r.source_ip].append(r)

        alerts = []
        for ip, recs in by_ip.items():
            recs.sort(key=lambda r: r.timestamp)
            i = 0
            best: List[NormalizedLogRecord] = []
            for j, rec in enumerate(recs):
                while recs[i].timestamp < rec.timestamp - window:
                    i += 1
                bucket = recs[i:j + 1]
                users = {r.username for r in bucket}
                if len(users) >= threshold and len(bucket) > len(best):
                    best = list(bucket)
            if not best:
                continue
            users = {r.username for r in best}
            fails = sum(1 for r in best if r.outcome == Outcome.FAILURE)
            alerts.append(ThreatAlert(
                rule_id="CREDENTIAL_STUFFING",
                threat_type="credential_stuffing",
                severity=Severity(cfg["severity"]),
                source_ip=ip,
                event_count=len(best),
                first_seen=best[0].timestamp,
                last_seen=best[-1].timestamp,
                reason=(f"Source {ip} attempted authentication against "
                        f"{len(users)} distinct accounts within "
                        f"{cfg['window_minutes']} minutes ({fails} failures), "
                        f"a credential-stuffing pattern."),
                evidence_line_numbers=[r.line_number for r in best[:50]],
            ))
        return alerts

    # ── Rule 4: off-hours successful login ───────────────────────────────
    def _rule_off_hours(self, records: List[NormalizedLogRecord]) -> List[ThreatAlert]:
        cfg = self.rules["off_hours_login"]
        if not cfg.get("enabled"):
            return []
        start_h, end_h = int(cfg["business_hours_start"]), int(cfg["business_hours_end"])
        allow_users = set(cfg.get("allowlist_usernames", []) or [])

        by_user_ip: Dict[Tuple[str, str], List[NormalizedLogRecord]] = defaultdict(list)
        for r in records:
            if r.event_type != EventType.LOGIN_SUCCESS:
                continue
            if r.username in allow_users:
                continue
            hour = r.timestamp.hour
            weekend = r.timestamp.weekday() >= 5
            off = hour < start_h or hour >= end_h or (weekend and cfg.get("weekend_alert"))
            if off:
                by_user_ip[(r.username, r.source_ip)].append(r)

        alerts = []
        for (user, ip), recs in by_user_ip.items():
            hours = ", ".join(sorted({r.timestamp.strftime("%H:%M") for r in recs}))
            alerts.append(ThreatAlert(
                rule_id="OFF_HOURS_LOGIN",
                threat_type="unusual_login_pattern",
                severity=Severity(cfg["severity"]),
                source_ip=ip,
                username=user,
                event_count=len(recs),
                first_seen=recs[0].timestamp,
                last_seen=recs[-1].timestamp,
                reason=(f"Successful login for '{user}' outside business hours "
                        f"({start_h:02d}:00-{end_h:02d}:00) from {ip} at {hours}."),
                evidence_line_numbers=[r.line_number for r in recs[:20]],
            ))
        return alerts

    # ── Rule 5: failures then success = possible compromise ──────────────
    def _rule_account_compromise(self, records: List[NormalizedLogRecord]) -> List[ThreatAlert]:
        cfg = self.rules["account_compromise"]
        if not cfg.get("enabled"):
            return []
        pre_threshold = int(cfg["pre_failure_threshold"])
        window = timedelta(minutes=int(cfg["window_minutes"]))

        by_user: Dict[str, List[NormalizedLogRecord]] = defaultdict(list)
        for r in records:
            if r.event_type in (EventType.LOGIN_FAILURE, EventType.LOGIN_SUCCESS):
                by_user[r.username].append(r)

        alerts = []
        for user, recs in by_user.items():
            recs.sort(key=lambda r: r.timestamp)
            i = 0
            fails: List[NormalizedLogRecord] = []
            best: Optional[List[NormalizedLogRecord]] = None
            success_rec: Optional[NormalizedLogRecord] = None
            for rec in recs:
                if rec.event_type == EventType.LOGIN_FAILURE:
                    fails.append(rec)
                else:  # success
                    recent = [f for f in fails
                              if rec.timestamp - window <= f.timestamp <= rec.timestamp]
                    if len(recent) >= pre_threshold and (best is None or len(recent) > len(best)):
                        best = list(recent)
                        success_rec = rec
                    fails = []
            if best is None or success_rec is None:
                continue
            alerts.append(ThreatAlert(
                rule_id="ACCOUNT_COMPROMISE",
                threat_type="possible_account_compromise",
                severity=Severity(cfg["severity"]),
                source_ip=success_rec.source_ip,
                username=user,
                event_count=len(best) + 1,
                first_seen=best[0].timestamp,
                last_seen=success_rec.timestamp,
                reason=(f"Account '{user}' shows {len(best)} failed login attempts "
                        f"followed by a successful login at "
                        f"{success_rec.timestamp.strftime('%Y-%m-%d %H:%M:%S')} from "
                        f"{success_rec.source_ip} — a classic sign that a password "
                        f"was finally guessed or obtained."),
                evidence_line_numbers=[r.line_number for r in best[:20]]
                + [success_rec.line_number],
            ))
        return alerts

    # ── ML anomaly detection (Isolation Forest) ──────────────────────────
    def _detect_anomalies(self, records: List[NormalizedLogRecord]) -> List[ThreatAlert]:
        cfg = self.rules["anomaly"]
        if not cfg.get("enabled") or len(records) < cfg.get("min_events_for_profile", 5):
            return []
        try:
            import numpy as np
            from sklearn.ensemble import IsolationForest
        except ImportError:  # pragma: no cover - scikit-learn is a pinned dep
            return []

        profiles = self._build_profiles(records)
        if len(profiles) < 5:
            # too few profiles to fit a meaningful model
            return []

        keys = list(profiles.keys())
        matrix = np.array([profiles[k]["features"] for k in keys])
        model = IsolationForest(
            contamination=float(cfg["contamination"]),
            random_state=42,
            n_estimators=100,
        )
        model.fit(matrix)
        predictions = model.predict(matrix)  # -1 = anomaly
        scores = model.decision_function(matrix)

        alerts = []
        for key, pred in zip(keys, predictions):
            if pred != -1:
                continue
            kind, ident = key
            prof = profiles[key]
            if prof["events"] < int(cfg.get("min_events_for_profile", 5)):
                continue
            reasons = []
            if prof["failures"] > 0:
                reasons.append(f"{prof['failures']} failed logins")
            reasons.append(f"{prof['events']} total events")
            if prof["distinct_users"] > 1:
                reasons.append(f"{prof['distinct_users']} distinct accounts touched")
            alerts.append(ThreatAlert(
                rule_id="ML_ANOMALY",
                threat_type="statistical_anomaly",
                severity=Severity(cfg["severity"]),
                source_ip=ident if kind == "ip" else prof.get("sample_ip"),
                username=ident if kind == "user" else None,
                event_count=prof["events"],
                first_seen=prof["first_seen"],
                last_seen=prof["last_seen"],
                reason=(f"Isolation Forest flagged the {kind}-level profile of "
                        f"'{ident}' as statistically unusual compared with the rest "
                        f"of this log batch ({', '.join(reasons)})."),
                evidence_line_numbers=prof["line_numbers"][:20],
                anomaly=True,
            ))
        return alerts

    def _build_profiles(self, records: List[NormalizedLogRecord]) -> Dict[tuple, dict]:
        """One aggregate feature row per source IP and per username."""
        agg: Dict[tuple, dict] = {}

        def bucket(kind, ident, r):
            key = (kind, ident)
            b = agg.setdefault(key, {
                "events": 0, "failures": 0, "successes": 0,
                "distinct_users": set(), "first_seen": r.timestamp,
                "last_seen": r.timestamp, "line_numbers": [], "sample_ip": r.source_ip,
            })
            b["events"] += 1
            if r.outcome == Outcome.FAILURE:
                b["failures"] += 1
            elif r.outcome == Outcome.SUCCESS:
                b["successes"] += 1
            b["distinct_users"].add(r.username)
            b["first_seen"] = min(b["first_seen"], r.timestamp)
            b["last_seen"] = max(b["last_seen"], r.timestamp)
            b["line_numbers"].append(r.line_number)

        for r in records:
            bucket("ip", r.source_ip, r)
            bucket("user", r.username, r)

        profiles = {}
        for key, b in agg.items():
            span = max((b["last_seen"] - b["first_seen"]).total_seconds(), 1.0)
            gap = span / max(b["events"], 1)
            off_hours_ratio = 0.0  # aggregate profile: kept simple
            features = [
                b["events"],
                b["failures"],
                b["successes"],
                len(b["distinct_users"]),
                gap,
                off_hours_ratio,
            ]
            profiles[key] = {
                "features": features,
                "events": b["events"],
                "failures": b["failures"],
                "distinct_users": len(b["distinct_users"]),
                "first_seen": b["first_seen"],
                "last_seen": b["last_seen"],
                "line_numbers": b["line_numbers"],
                "sample_ip": b["sample_ip"],
            }
        return profiles

    # ── false-positive suppression ───────────────────────────────────────
    def _suppress_false_positives(self, alerts: List[ThreatAlert]) -> List[ThreatAlert]:
        sup = self.rules["suppression"]
        allow_ips = self._expand_allowlist(sup.get("allowlist_ips", []) or [])
        allow_users = set(sup.get("allowlist_usernames", []) or [])
        action = sup.get("allowlist_action", "suppress")

        kept: List[ThreatAlert] = []
        for a in alerts:
            if a.source_ip and a.source_ip in allow_ips:
                if action == "downgrade" and a.severity != Severity.LOW:
                    a.severity = Severity.LOW
                    a.reason += " [severity downgraded: allowlisted IP]"
                    kept.append(a)
                # suppress: drop entirely
                continue
            if a.username and a.username in allow_users:
                continue
            kept.append(a)

        # cooldown: same (rule, ip, user) tuple inside the window -> drop
        cooldown = timedelta(minutes=int(sup.get("realert_cooldown_minutes", 60)))
        recent: set = set()
        out: List[ThreatAlert] = []
        for a in sorted(kept, key=lambda x: x.first_seen or datetime.min):
            sig = (a.rule_id, a.source_ip, a.username)
            is_dup = False
            for b in out:
                if (b.rule_id, b.source_ip, b.username) == sig and a.first_seen and b.first_seen \
                        and (a.first_seen - b.first_seen) < cooldown:
                    is_dup = True
                    break
            if not is_dup:
                out.append(a)
                recent.add(sig)
        return out

    def _expand_allowlist(self, entries: List[str]) -> set:
        out = set()
        for e in entries:
            try:
                if "/" in e:
                    out.update(str(h) for h in ipaddress.ip_network(e, strict=False).hosts())
                else:
                    out.add(str(ipaddress.ip_address(e)))
            except ValueError:
                continue
        return out

    # ── dedupe identical alerts (same rule + ip + user + window) ─────────
    def _dedupe(self, alerts: List[ThreatAlert]) -> List[ThreatAlert]:
        seen: Dict[tuple, ThreatAlert] = {}
        for a in alerts:
            key = (a.rule_id, a.source_ip, a.username)
            if key in seen:
                prev = seen[key]
                # merge evidence
                prev.evidence_line_numbers = sorted(
                    set(prev.evidence_line_numbers) | set(a.evidence_line_numbers)
                )
                prev.event_count = max(prev.event_count, a.event_count)
                if SEVERITY_ORDER[a.severity] > SEVERITY_ORDER[prev.severity]:
                    prev.severity = a.severity
            else:
                seen[key] = a
        return list(seen.values())
