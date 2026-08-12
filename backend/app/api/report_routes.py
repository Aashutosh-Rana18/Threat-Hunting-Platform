"""Authenticated incident export using the dashboard's assignment checks."""
from io import BytesIO
from textwrap import wrap

from fastapi import APIRouter, Depends, Response
from pypdf import PdfWriter
from pypdf.generic import NameObject, DictionaryObject, DecodedStreamObject
from sqlalchemy.orm import Session

from app.api.dashboard_routes import get_lead
from app.api.hunting_ai_routes import get_investigation_replay
from app.auth.dependencies import require_permission
from app.database.session import get_db
from app.security.audit import log_action

router = APIRouter(prefix="/api", tags=["reports"])


class IncidentPDF:
    """Text-only report. Encode all untrusted data as hex strings, never as PDF instructions."""
    def __init__(self):
        self.writer = PdfWriter()
        fonts = DictionaryObject()
        for alias, face in (("/Body", "/Courier"), ("/Title", "/Courier-Bold")):
            fonts[NameObject(alias)] = DictionaryObject({
                NameObject(k): NameObject(v) for k, v in {
                    "/Type": "/Font", "/Subtype": "/Type1", "/BaseFont": face,
                    "/Encoding": "/WinAnsiEncoding"}.items()})
        self.resources = DictionaryObject({NameObject("/Font"): fonts})
        self.commands = []
        self.y = 0

    def draw(self, value, x, y, size, bold=False, color=".08 .18 .27"):
        encoded = value.encode("cp1252", "backslashreplace").hex()
        font = "Title" if bold else "Body"
        self.commands.append(f"BT {color} rg /{font} {size} Tf {x} {y} Td <{encoded}> Tj ET")

    def finish_page(self):
        if self.commands:
            stream = DecodedStreamObject()
            stream.set_data(("\n".join(self.commands) + "\n").encode("ascii"))
            self.page.replace_contents(stream)
            self.commands = []

    def next_page(self):
        self.finish_page()
        self.page = self.writer.add_blank_page(width=595, height=842)
        self.page[NameObject("/Resources")] = self.resources
        self.commands.append(".06 .16 .25 rg 0 785 595 57 re f")
        self.draw("SENTINELHUNT  /  INCIDENT REPORT", 40, 808, 13, True, "1 1 1")
        self.draw("CONFIDENTIAL  /  SECURITY OPERATIONS", 40, 30, 9)
        self.draw(f"Page {len(self.writer.pages)}", 485, 30, 9)
        self.y = 758

    def line(self, value, size=10, heading=False):
        text = str(value).encode("cp1252", "backslashreplace").decode("cp1252")
        if self.y < 55 + size + (28 if heading else 0):
            self.next_page()
        if heading:
            self.y -= 8
        for row in wrap(text, width=int(510 / (.6 * size)), break_on_hyphens=False) or [""]:
            if self.y < 55:
                self.next_page()
            self.draw(row, 42, self.y, size, heading, ".02 .39 .35" if heading else ".08 .18 .27")
            self.y -= size + 4
        self.y -= 4

    def write(self, out):
        self.finish_page()
        self.writer.write(out)


@router.get("/leads/{lead_id}/report")
def incident_report(lead_id: str, db: Session = Depends(get_db), user=Depends(require_permission("read_dashboard"))):
    lead = get_lead(lead_id, db, user)
    timeline = get_investigation_replay(lead_id, db, user)["steps"]
    out = BytesIO()
    pdf = IncidentPDF()
    line = pdf.line

    line(lead["title"], 18, True)
    line(f"{lead['priority']}   /   {lead['threat_score']:g} of 100   /   {lead['status']}   /   {lead_id}")
    line(f"First seen {lead['first_seen']}    Last seen {lead['last_seen']}")
    line("Affected systems and users", 12, True)
    line("Hosts   " + (", ".join(lead["affected_hosts"] or []) or "Unknown"))
    line("Users   " + (", ".join(lead["affected_users"] or []) or "Unknown"))
    line("MITRE ATT&CK", 12, True)
    for item in lead["mappings"]:
        line(f"{item['tactic']}   /   {item['id']}   {item['name']}")
    if not lead["mappings"]:
        line("No mapped technique in the evidence.")
    line("Score breakdown", 12, True)
    for reason in lead["threat_score_explanation"] or []:
        line(f"{reason['points']:+g}    {reason['label']}")
    line(f"Timeline   /   {len(timeline)} " + ("event" if len(timeline) == 1 else "events"), 12, True)
    for step in timeline:
        line(f"{step['time']}    {step['description']}    {step['detection_rule'] or ''}")
        line(f"Event {step['event_id']}   Record {(step['origin'] or {}).get('record') or 'unavailable'}   {step['host']}   {step['user'] or '-'}", 9)
    line("Investigation history", 12, True)
    line(f"Assigned to {lead['assigned_analyst'] or 'unassigned'}    Verdict {lead['disposition'] or 'undecided'}")
    from app.models.security import AuditLogEntry
    for action in db.query(AuditLogEntry).filter_by(organization_id=user.organization_id, target=lead_id):
        line(f"{action.actor}    {action.action}    {action.details or ''}", 9)
    line("Recommended actions", 12, True)
    line("Confirm the activity with the asset owner. Preserve endpoint and authentication logs.")
    if "T1110" in (lead["attack_techniques"] or []):
        line("Review successful sessions after failures. Revoke suspicious sessions and reset affected credentials.")
    elif "T1059.001" in (lead["attack_techniques"] or []):
        line("Review the parent process and script logs. Isolate the host if execution was unauthorized.")
    else:
        line("Review related processes and network activity. Contain confirmed incidents and document the outcome.")
    line("Analyst notes", 12, True)
    for note in lead["notes"] or []:
        line(f"{note['at']}    {note['author']}    {note['text']}")
    if not lead["notes"]:
        line("No notes recorded.")
    pdf.write(out)
    log_action(db, user.username, "REPORT_DOWNLOADED", target=lead_id)
    return Response(out.getvalue(), media_type="application/pdf", headers={
        "Content-Disposition": f'attachment; filename="incident-{lead_id}.pdf"', "Cache-Control": "no-store"})
