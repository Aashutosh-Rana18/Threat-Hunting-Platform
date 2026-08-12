"""
Rule-based detection engine, inspired by Sigma.
Rules are structured JSON conditions stored in DetectionRule.logic — never raw exec'd code.

logic shape:
{
  "match_all": [
    {"field": "event_type", "op": "eq", "value": "process"},
    {"field": "process_name", "op": "in", "value": ["powershell.exe", "pwsh.exe"]},
    {"field": "process_command_line_sanitized", "op": "contains_any", "value": ["-enc", "-EncodedCommand", "downloadstring"]}
  ]
}
"""
from sqlalchemy.orm import Session

import re
from datetime import datetime, timezone, timedelta
import hashlib
from app.models.security import RuleRevision, Suppression
from app.models.security import DetectionRule, RuleOverride
from app.models.event import Event
from app.scoring.engine import WEIGHTS


def _get_field(normalized: dict, field: str):
    return normalized.get(field)


def _eval_condition(normalized: dict, cond: dict) -> bool:
    field = cond["field"]
    op = cond["op"]
    value = cond["value"]
    actual = _get_field(normalized, field)

    if actual is None:
        return False
    if isinstance(actual, str):
        actual = actual.casefold()
        if isinstance(value, str):
            value = value.casefold()
        elif isinstance(value, list):
            value = [v.casefold() if isinstance(v, str) else v for v in value]
    if op == "eq":
        return actual == value
    if op == "neq":
        return actual != value
    if op == "in":
        return actual in value
    if op == "gt":
        return actual > value
    if op == "gte":
        return actual >= value
    if op == "contains_any":
        text = str(actual).lower()
        if field == "process_command_line_sanitized":
            # Treat command switches as complete arguments. In particular,
            # -Encoding (file output) is unrelated to -EncodedCommand.
            patterns = {
                "-e": r"(?<!\S)-e(?=\s|$)",
                "-enc": r"(?<!\S)-enc(?:odedcommand)?(?=\s|$)",
                "-encodedcommand": r"(?<!\S)-encodedcommand(?=\s|$)",
                "iex": r"\biex\b",
                "-w hidden": r"(?<!\S)-w(?:indowstyle)?\s+hidden\b",
            }
            return any(re.search(patterns.get(v, re.escape(v)), text) for v in value if v != "-nop")
        return any(str(v).lower() in text for v in value)
    if op == "contains_all":
        text = str(actual).lower()
        return all(str(v).lower() in text for v in value)
    if op == "not_in":
        return actual not in value
    if op == "endswith":
        text = str(actual).lower()
        return any(text.endswith(str(v).lower()) for v in value)
    return False


def effective_rules(db, organization_id):
    overrides = {o.rule_id: o for o in db.query(RuleOverride).filter_by(organization_id=organization_id)}
    from sqlalchemy import func
    revisions = dict(db.query(RuleRevision.rule_id, func.max(RuleRevision.version)).filter_by(
        organization_id=organization_id).group_by(RuleRevision.rule_id).all())
    for rule in db.query(DetectionRule):
        if rule.id.startswith("SIGMA-") and rule.id not in revisions:
            continue
        revision = revisions.get(rule.id)
        change = overrides.get(rule.id)
        yield {
            "version": revision if revision else rule.version, "description": rule.description,
            "false_positives": rule.logic.get("false_positives", "Check authorized administrative activity."),
            "rule_id": rule.id, "rule_name": rule.name, "logic": rule.logic,
            "attack_tactic": rule.attack_tactic, "attack_technique_id": rule.attack_technique_id,
            "enabled": change.enabled if change else rule.enabled,
            "severity": change.severity if change else rule.severity,
            "threshold": change.threshold if change else (rule.logic or {}).get("threshold", 44000 if rule.id == "RULE-NET-001" else None),
            "window_seconds": change.window_seconds if change else (rule.logic or {}).get("window_seconds"),
        }


def window_evidence(db, event, rule):
    host, end = event.get("host_id"), event.get("original_timestamp")
    if not host or not end:
        return []
    start = end - timedelta(seconds=rule["window_seconds"])
    q = db.query(Event).filter(Event.organization_id == event.get("organization_id"),
        Event.host_id == host, Event.original_timestamp.between(start, end))
    if rule["rule_id"] == "RULE-SCAN":
        src, dst, port = (event.get(k) for k in ("source_ip_token", "destination_ip_token", "destination_port"))
        if not src or not dst or port is None:
            return []
        db.flush()
        rows = q.filter_by(event_type="network", source_ip_token=src, destination_ip_token=dst).filter(
            Event.destination_port.isnot(None), Event.destination_port != port)
        by_port = {row.destination_port: row.id for row in rows}
        return list(by_port.values()) if len(by_port) + 1 >= rule["threshold"] else []
    if rule["rule_id"] == "RULE-DISCOVERY":
        def discovery(cmd):
            for i, pattern in enumerate((r"\bwhoami(?:\.exe)?\s+/all\b", r"\bnet(?:\.exe)?\s+user\b",
                                         r"\bnet(?:\.exe)?\s+group\b", r"\bsysteminfo(?:\.exe)?\b")):
                if re.search(pattern, cmd or "", re.I):
                    return i
        current = discovery(event.get("process_command_line_sanitized"))
        if current is None:
            return []
        db.flush()
        found = {}
        for row in q.filter_by(event_type="process", user_id_token=event.get("user_id_token")):
            kind = discovery(row.process_command_line_sanitized)
            if kind is not None and kind != current:
                found[kind] = row.id
        return list(found.values()) if len(found) + 1 >= rule["threshold"] else []
    if not event.get("user_id_token"):
        return []
    db.flush()
    history = q.filter_by(user_id_token=event["user_id_token"], event_type="authentication")
    prior = history.filter_by(event_action="logon_failed").order_by(Event.original_timestamp.desc()).limit(rule["threshold"]).all()
    count = len(prior) + int(event["event_action"] == "logon_failed")
    return [row.id for row in prior] if count >= rule["threshold"] else []


def evaluate_rules(db: Session, normalized: dict) -> list[dict]:
    matches = []
    org = normalized.get("organization_id")
    cache = db.info.get("batch_rules")
    if cache is not None and org not in cache:
        cache[org] = list(effective_rules(db, org))
    for template in cache[org] if cache is not None else effective_rules(db, org):
        rule = template.copy()
        conditions = (rule.pop("logic") or {}).get("match_all", [])
        if not rule["enabled"] or not conditions:
            continue
        if rule["rule_id"] == "RULE-NET-001":
            conditions = [dict(c, value=rule["threshold"] or 44000) if c["field"] == "destination_port" else c for c in conditions]
        if not all(_eval_condition(normalized, c) for c in conditions):
            continue
        if rule["window_seconds"]:
            rule["evidence"] = window_evidence(db, normalized, rule)
            if not rule["evidence"]:
                continue
        cmd = normalized.get("process_command_line_sanitized")
        if cmd and normalized.get("host_id") and db.query(Suppression).filter_by(
            organization_id=normalized.get("organization_id"), rule_id=rule["rule_id"], host=normalized["host_id"],
            command_digest=hashlib.sha256(cmd.encode()).hexdigest()).filter(Suppression.expires > datetime.now(timezone.utc)).first():
            continue
        matches.append(rule)
    return sorted(matches, key=lambda r: WEIGHTS["rule_severity"][r["severity"]], reverse=True)


def window_rule(key, name, kind, action, threshold, seconds, severity, tactic, technique):
    conditions = [{"field": "event_type", "op": "eq", "value": kind}]
    if action:
        conditions.append({"field": "event_action", "op": "eq", "value": action})
    return dict(id=key, name=name, description=name, severity=severity, attack_tactic=tactic,
                attack_technique_id=technique, logic=dict(match_all=conditions, threshold=threshold, window_seconds=seconds))


DEFAULT_RULES = [
    {
        "id": "RULE-RDP", "name": "Lateral Movement via Remote Desktop",
        "description": "Successful remote interactive logon (Windows logon type 10). Verify the source and account.",
        "logic": {"match_all": [
            {"field": "event_type", "op": "eq", "value": "authentication"},
            {"field": "event_action", "op": "eq", "value": "rdp_logon_success"},
        ]},
        "severity": "MEDIUM", "attack_tactic": "Lateral Movement", "attack_technique_id": "T1021.001",
    },
    {
        "id": "RULE-SUDO", "name": "Privilege Escalation via sudo to root",
        "description": "A non-root account ran a command as root through sudo. Check authorization.",
        "logic": {"match_all": [
            {"field": "event_type", "op": "eq", "value": "process"},
            {"field": "process_name", "op": "eq", "value": "sudo"},
            {"field": "event_action", "op": "eq", "value": "sudo_root"},
        ]},
        "severity": "HIGH", "attack_tactic": "Privilege Escalation", "attack_technique_id": "T1548.003",
    },
    window_rule("RULE-BRUTE", "Brute force login", "authentication", "logon_failed", 5, 300, "HIGH", "Credential Access", "T1110.001"),
    window_rule("RULE-SUCCESS", "Login after brute force", "authentication", "logon_success", 5, 300, "CRITICAL", "Initial Access", "T1078"),
    window_rule("RULE-SCAN", "Port scan", "network", None, 15, 60, "HIGH", "Discovery", "T1046"),
    {
        "id": "RULE-AUTH-001",
        "name": "Repeated Authentication Failures",
        "description": "Multiple failed logins in a short window (evaluated by correlation engine, this rule flags the individual failure event).",
        "logic": {"match_all": [
            {"field": "event_type", "op": "eq", "value": "authentication"},
            {"field": "event_action", "op": "eq", "value": "logon_failed"},
        ]},
        "severity": "LOW",
        "attack_tactic": "Credential Access",
        "attack_technique_id": "T1110",
    },
    {
        "id": "RULE-PS-001",
        "name": "Suspicious PowerShell Encoded Command",
        "description": "PowerShell invoked with encoded/download-cradle style arguments.",
        "logic": {"match_all": [
            {"field": "event_type", "op": "eq", "value": "process"},
            {"field": "process_name", "op": "in", "value": ["powershell.exe", "pwsh.exe"]},
            {"field": "process_command_line_sanitized", "op": "contains_any",
             "value": ["-enc", "-EncodedCommand", "-e"]},
        ]},
        "severity": "HIGH",
        "attack_tactic": "Execution",
        "attack_technique_id": "T1059.001",
    },
    {
        "id": "RULE-PROC-001",
        "name": "Suspicious Parent-Child Process Relationship",
        "description": "Office/browser process spawning a shell or scripting interpreter.",
        "logic": {"match_all": [
            {"field": "event_type", "op": "eq", "value": "process"},
            {"field": "process_parent_name", "op": "in",
             "value": ["winword.exe", "excel.exe", "outlook.exe", "chrome.exe"]},
            {"field": "process_name", "op": "in",
             "value": ["powershell.exe", "cmd.exe", "wscript.exe", "mshta.exe"]},
        ]},
        "severity": "HIGH",
        "attack_tactic": "Execution",
        "attack_technique_id": "T1204",
    },
    {
        "id": "RULE-PERSIST-001",
        "name": "Persistence via Scheduled Task Creation",
        "description": "New scheduled task created shortly after suspicious process activity.",
        "logic": {"match_all": [
            {"field": "event_type", "op": "eq", "value": "scheduled_task"},
            {"field": "event_action", "op": "eq", "value": "task_created"},
        ]},
        "severity": "MEDIUM",
        "attack_tactic": "Persistence",
        "attack_technique_id": "T1053.005",
    },
    {
        "id": "RULE-NET-001",
        "name": "Unusual Outbound Destination Port",
        "description": "Outbound connection to a non-standard high port, often used for C2.",
        "logic": {"match_all": [
            {"field": "event_type", "op": "eq", "value": "network"},
            {"field": "destination_port", "op": "gte", "value": 44000},
            {"field": "destination_ip_token", "op": "not_in", "value": ["127.0.0.1", "::1"]},
        ]},
        "severity": "MEDIUM",
        "attack_tactic": "Command and Control",
        "attack_technique_id": "T1571",
    },
    {
        "id": "RULE-DNS-001",
        "name": "DNS Query to High-Risk Free TLD",
        "description": (
            "Query for a domain under a TLD that's free/near-free to register and, precisely "
            "because of that, disproportionately used for phishing and C2 infrastructure "
            "(Freenom's .tk/.ml/.ga/.cf/.gq, plus .xyz/.top which show up constantly in abuse "
            "feeds). This alone is weak signal on a home network with no such traffic baseline -- "
            "it's meant to feed entity risk/statistical scoring alongside other evidence, not "
            "fire in isolation as a verdict."
        ),
        "logic": {"match_all": [
            {"field": "event_type", "op": "eq", "value": "dns"},
            {"field": "dns_query", "op": "endswith",
             "value": [".tk", ".ml", ".ga", ".cf", ".gq", ".xyz", ".top"]},
        ]},
        "severity": "LOW",
        "attack_tactic": "Command and Control",
        "attack_technique_id": "T1071.004",
    },
    {
        "id": "RULE-DNS-002",
        "name": "DNS Query to Dynamic DNS Provider",
        "description": (
            "Query against a free dynamic-DNS provider (duckdns.org, no-ip.*, ddns.net, "
            "dyndns.org, hopto.org, etc). Legitimate uses exist (home NAS/media server "
            "remote access), but these providers let anyone spin up a new hostname pointing "
            "at attacker infrastructure instantly and for free, which is exactly why malware "
            "C2 frameworks favor them over a domain that has to be purchased and can be "
            "seized/sinkholed."
        ),
        "logic": {"match_all": [
            {"field": "event_type", "op": "eq", "value": "dns"},
            {"field": "dns_query", "op": "endswith",
             "value": ["duckdns.org", "no-ip.com", "no-ip.org", "ddns.net", "dyndns.org", "hopto.org"]},
        ]},
        "severity": "MEDIUM",
        "attack_tactic": "Command and Control",
        "attack_technique_id": "T1071.004",
    },
    {
        "id": "RULE-FILE-001",
        "name": "Executable/Script File Downloaded",
        "description": (
            "A browser (or any Mark-of-the-Web-honoring app) saved a file with an "
            "executable/script extension -- Sysmon Event ID 15 (FileCreateStreamHash) is the "
            "reliable signal for this, since it only fires when the download's zone-identifier "
            "alternate data stream is written, and it carries a real SHA-256 (see file_downloaded "
            "vs the generic file_created action, which fires for routine writes too and would "
            "be far too noisy for this check)."
        ),
        "logic": {"match_all": [
            {"field": "event_type", "op": "eq", "value": "file"},
            {"field": "event_action", "op": "eq", "value": "file_downloaded"},
            {"field": "file_name", "op": "endswith",
             "value": [".exe", ".scr", ".js", ".vbs", ".vbe", ".ps1", ".hta", ".bat", ".cmd", ".jar", ".msi", ".wsf"]},
        ]},
        "severity": "MEDIUM",
        "attack_tactic": "Initial Access",
        "attack_technique_id": "T1204.002",
    },
    {
        "id": "RULE-FILE-002",
        "name": "Double File Extension Masquerading",
        "description": (
            "Filename disguises an executable behind a familiar document/image extension "
            "(e.g. invoice.pdf.exe) -- a classic social-engineering trick to get a victim to "
            "double-click something that looks safe in a file listing where the real, "
            "dangerous extension is easy to miss."
        ),
        "logic": {"match_all": [
            {"field": "event_type", "op": "eq", "value": "file"},
            {"field": "file_name", "op": "endswith",
             "value": [".pdf.exe", ".doc.exe", ".docx.exe", ".xls.exe", ".jpg.exe", ".png.exe", ".txt.exe", ".pdf.scr", ".doc.scr"]},
        ]},
        "severity": "HIGH",
        "attack_tactic": "Defense Evasion",
        "attack_technique_id": "T1036.007",
    },
]


def detection(key, name, severity, tactic, technique, fp, *criteria):
    conditions = [dict(field=field, op=op, value=value) for field, op, value in criteria]
    return dict(id="RULE-" + key, name=name, description=name, severity=severity, attack_tactic=tactic,
                attack_technique_id=technique, logic=dict(match_all=conditions, false_positives=fp))


for key, name, action, severity, tactic, technique, fp in [
    ("ACCOUNT", "New local account", "account_created", "MEDIUM", "Persistence", "T1136.001", "Approved provisioning"),
    ("ADMIN", "Local administrators membership changed", "admin_added", "HIGH", "Privilege Escalation", "T1098", "Approved role change"),
    ("RUN", "Run key persistence", "run_key_set", "MEDIUM", "Persistence", "T1547.001", "Login helpers"),
    ("SERVICE", "New service", "service_installed", "MEDIUM", "Persistence", "T1543.003", "Software updates"),
    ("CLEAR", "Security log cleared", "audit_cleared", "CRITICAL", "Defense Evasion", "T1070.001", "Approved maintenance"),
]:
    DEFAULT_RULES.append(detection(key, name, severity, tactic, technique, fp, ("event_action", "eq", action)))

DEFAULT_RULES.extend([
    detection("SCRIPT-EXEC", "Suspicious script execution", "HIGH", "Execution", "T1059.001", "Approved automation",
              ("process_name", "in", ["powershell.exe", "pwsh.exe"]),
              ("process_command_line_sanitized", "contains_any", ["iex", "-w hidden", "downloadstring"])),
    detection("SCRIPT-DOWNLOAD", "Download by script", "HIGH", "Command and Control", "T1105", "Package installation",
              ("process_name", "in", ["powershell.exe", "pwsh.exe"]),
              ("process_command_line_sanitized", "contains_any", ["invoke-webrequest", "downloadstring", "downloadfile", "iwr ", "invoke-restmethod"]),
              ("process_command_line_sanitized", "contains_any", ["http://", "https://"])),
    detection("TOOL-DOWNLOAD", "Tool used to download", "HIGH", "Command and Control", "T1105", "Certificate validation",
              ("process_name", "eq", "certutil.exe"), ("process_command_line_sanitized", "contains_any", ["http://", "https://"])),
    detection("DOUBLE-EXT", "Double extension process", "HIGH", "Defense Evasion", "T1036.007", "Legacy packaging",
              ("event_type", "eq", "process"), ("process_name", "endswith", next(r for r in DEFAULT_RULES if r["id"] == "RULE-FILE-002")["logic"]["match_all"][-1]["value"])),
    window_rule("RULE-DISCOVERY", "Discovery burst", "process", None, 4, 120, "MEDIUM", "Discovery", "T1087"),
    detection("INDICATOR", "Indicator match", "HIGH", "Command and Control", "T1071.004", "Reassigned address or expired feed",
              ("threat_indicator_match", "neq", "")),
])


def seed_default_rules(db: Session) -> int:
    created = 0
    for r in DEFAULT_RULES:
        current = db.get(DetectionRule, r["id"])
        if current and current.version == 1 and current.name == r["name"] and current.id in {
                "RULE-RDP", "RULE-NET-001", "RULE-BRUTE", "RULE-PS-001"}:
            current.version = 2
            current.severity, current.attack_technique_id = r["severity"], r["attack_technique_id"]
            current.logic = r["logic"]
        if not current:
            db.add(DetectionRule(
                id=r["id"], name=r["name"], description=r["description"], logic=r["logic"],
                severity=r["severity"], attack_tactic=r["attack_tactic"],
                attack_technique_id=r["attack_technique_id"], enabled=True, version=2,
            ))
            created += 1
    db.commit()
    return created
