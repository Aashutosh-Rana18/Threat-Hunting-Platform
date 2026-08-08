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

from app.models.security import DetectionRule


def _get_field(normalized: dict, field: str):
    return normalized.get(field)


def _eval_condition(normalized: dict, cond: dict) -> bool:
    field = cond["field"]
    op = cond["op"]
    value = cond["value"]
    actual = _get_field(normalized, field)

    if actual is None:
        return False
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
        return any(str(v).lower() in text for v in value)
    if op == "contains_all":
        text = str(actual).lower()
        return all(str(v).lower() in text for v in value)
    if op == "not_in":
        return actual not in value
    return False


def evaluate_rules(db: Session, normalized: dict) -> list[dict]:
    """Return list of matched-rule evidence dicts. Empty list if nothing matched."""
    matches = []
    rules = db.query(DetectionRule).filter(DetectionRule.enabled == True).all()  # noqa: E712
    for rule in rules:
        logic = rule.logic or {}
        conditions = logic.get("match_all", [])
        if not conditions:
            continue
        if all(_eval_condition(normalized, c) for c in conditions):
            matches.append({
                "rule_id": rule.id,
                "rule_name": rule.name,
                "severity": rule.severity,
                "attack_tactic": rule.attack_tactic,
                "attack_technique_id": rule.attack_technique_id,
            })
    return matches


DEFAULT_RULES = [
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
             "value": ["-enc", "-EncodedCommand", "downloadstring", "iex", "-nop", "-w hidden"]},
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
        "attack_technique_id": "T1071",
    },
]


def seed_default_rules(db: Session) -> int:
    created = 0
    for r in DEFAULT_RULES:
        if not db.query(DetectionRule).filter(DetectionRule.id == r["id"]).first():
            db.add(DetectionRule(
                id=r["id"], name=r["name"], description=r["description"], logic=r["logic"],
                severity=r["severity"], attack_tactic=r["attack_tactic"],
                attack_technique_id=r["attack_technique_id"], enabled=True, version=1,
            ))
            created += 1
    db.commit()
    return created
