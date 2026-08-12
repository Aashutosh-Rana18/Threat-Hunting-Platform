"""Attach evidence to one open investigation per tenant, host and detection."""
from app.models.security import InvestigationLead
from app.models.event import Event
from app.attack_story.engine import build_attack_story, create_investigation_lead

from app.scoring.engine import classify

TECHNIQUES = {
    "T1105": ("Command and Control", "Ingress Tool Transfer"),
    "T1110.001": ("Credential Access", "Password Guessing"),
    "T1136.001": ("Persistence", "Local Account"),
    "T1098": ("Privilege Escalation", "Account Manipulation"),
    "T1547.001": ("Persistence", "Registry Run Keys"),
    "T1543.003": ("Persistence", "Windows Service"),
    "T1087": ("Discovery", "Account Discovery"),
    "T1082": ("Discovery", "System Information Discovery"),
    "T1571": ("Command and Control", "Non-Standard Port"),
    "T1070.001": ("Defense Evasion", "Clear Windows Event Logs"),
    "T1021.001": ("Lateral Movement", "Remote Desktop Protocol"),
    "T1548.003": ("Privilege Escalation", "Sudo and Sudo Caching"),
    "T1110": ("Credential Access", "Brute Force"),
    "T1078": ("Initial Access", "Valid Accounts"),
    "T1059.001": ("Execution", "PowerShell"),
    "T1204": ("Execution", "User Execution"),
    "T1053.005": ("Persistence", "Scheduled Task"),
    "T1071": ("Command and Control", "Application Layer Protocol"),
    "T1046": ("Discovery", "Network Service Discovery"),
    "T1071.004": ("Command and Control", "DNS"),
    "T1204.002": ("Execution", "Malicious File"),
    "T1036.007": ("Defense Evasion", "Double File Extension"),
}


def mappings(ids):
    return [dict(id=i, tactic=t, name=n) for i in ids or []
            for t, n in [TECHNIQUES.get(i, ("Unmapped", "Collector observation"))]]


def record_alert(db, event, rule, score, correlation=None):
    org = event.organization_id
    host = event.host_id or event.source_ip_token or event.id
    key = f"{host}:{rule['rule_id'] if rule else 'STORY'}"
    lead = db.query(InvestigationLead).filter_by(organization_id=org, detection_key=key).filter(
        InvestigationLead.status != "CLOSED").with_for_update().first()
    previous = lead.priority if lead else None
    if correlation:
        ids = correlation["event_ids"]
        if lead and event.id in (lead.event_ids or []):
            return lead, False
        peak = db.query(Event).filter(Event.organization_id == org, Event.id.in_(ids)).order_by(Event.threat_score.desc()).first()
        if peak and peak.threat_score > score["threat_score"]:
            score = dict(threat_score=peak.threat_score, classification=classify(peak.threat_score), reasons=peak.score_reasons)
        story = build_attack_story(db, correlation, score, org)
        if not lead:
            lead = create_investigation_lead(db, story, correlation, score, org)
        lead.attack_story_id = story.id
        story.threat_score = max(lead.threat_score, score["threat_score"])
    else:
        ids = [*rule.get("evidence", []), event.id]
        if not lead:
            lead = InvestigationLead(organization_id=org, title=f"{rule['rule_name']} on {host}",
                                     status="NEW", affected_hosts=[host], notes=[])
            db.add(lead)
    lead.detection_key = key
    if not previous or score["threat_score"] > lead.threat_score:
        lead.threat_score = score["threat_score"]
        lead.priority = score["classification"]
        lead.threat_score_explanation = score["reasons"]
    lead.event_ids = list(dict.fromkeys([*(lead.event_ids or []), *ids]))
    lead.evidence_count = len(lead.event_ids)
    events = db.query(Event).filter(Event.organization_id == org, Event.id.in_(ids)).order_by(Event.ingestion_timestamp).all()
    if not previous:
        lead.first_seen = events[0].ingestion_timestamp
    lead.last_seen = events[-1].ingestion_timestamp
    for field, attr in (("affected_users", "user_id_token"), ("related_processes", "process_name"),
                        ("related_ips", "source_ip_token"), ("related_ips", "destination_ip_token"),
                        ("attack_techniques", "attack_technique_id")):
        values = {getattr(e, attr) for e in events if getattr(e, attr)}
        setattr(lead, field, sorted(set(getattr(lead, field) or []) | values))
    if rule:
        lead.attack_techniques = sorted(set(lead.attack_techniques) | {rule["attack_technique_id"]})
        if rule["rule_id"] == "RULE-DISCOVERY":
            lead.attack_techniques = sorted(set(lead.attack_techniques) | {"T1082"})
    if correlation:
        for member in db.query(InvestigationLead).filter(
                InvestigationLead.organization_id == org, InvestigationLead.status != "CLOSED",
                InvestigationLead.detection_key.startswith(host + ":", autoescape=True),
                InvestigationLead.detection_key != key, InvestigationLead.incident_id.is_(None)):
            if set(member.event_ids or []).intersection(ids):
                member.incident_id = lead.id
                lead.attack_techniques = sorted(set(lead.attack_techniques) | set(member.attack_techniques or []))
    db.flush()
    return lead, previous != lead.priority and lead.priority in {"HIGH", "CRITICAL"}
