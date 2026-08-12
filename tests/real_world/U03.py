"""10k alert UI fixture with an isolated application tenant and exact ID checks."""
from desktop import *
from playwright.sync_api import expect

name = "thap-test-" + uuid.uuid4().hex[:12]
identity = str(uuid.uuid4())


def fixture(action):
    script = '''
from app.database.session import SessionLocal
from app.config import get_settings
from app.models.organization import Organization
from app.models.security import InvestigationLead, AuditLogEntry
from app.models.user import User, Role
from app.security.tokens import create_access_token
from sqlalchemy import text
import sys
action, name, uid = sys.argv[1:]
db=SessionLocal()
assert db.get_bind().url.database=='thap_test' and get_settings().ENV != 'production'
assert name.startswith('thap-test-')
if action=='create':
    db.add(Organization(id=uid,name=name))
    db.flush()
    db.add(User(organization_id=uid,username=name,email=name+'@example.invalid',hashed_password='!',role=Role.ADMIN))
    db.execute(text("""INSERT INTO investigation_leads (id,organization_id,title,last_seen,priority,threat_score,status,
         affected_hosts,related_processes,attack_techniques,evidence_count)
       SELECT :name||'-'||n,:org,'Fixture '||n,now()-n*interval '1 second',
        CASE WHEN n%2=1 THEN 'HIGH' ELSE 'MEDIUM' END, 60,
        CASE WHEN n%3=1 THEN 'NEW' ELSE 'CLOSED' END,
        json_build_array('thap-test-host-'||(n%100)||'-x'),json_build_array('thap-test-'||n||'.exe'),
        json_build_array('T1053.005'),1 FROM generate_series(1,10000) n"""),{'name':name,'org':uid})
    db.commit()
    print(create_access_token(name,'ADMIN',uid))
else:
    if db.query(Organization).filter_by(id=uid,name=name).first():
        for entity in (InvestigationLead,AuditLogEntry,User):
            db.query(entity).filter_by(organization_id=uid).delete()
        db.query(Organization).filter_by(id=uid,name=name).delete()
        db.commit()
    assert not db.get(Organization,uid)
    print('removed')
'''
    return subprocess.check_output(DC+["exec","-T","backend","python","-",action,name,identity],
                                   input=script,text=True).splitlines()[-1]


times = {}
try:
    os.environ["THAP_TOKEN"] = fixture("create")
    with dashboard() as page:
        def check(label, action, ids):
            before=time.monotonic()
            action()
            links=page.locator("td a")
            expect(links.first).to_have_attribute("href",re.compile("/"+name+"-"+str(ids[0])+"$"))
            expect(links).to_have_count(len(ids))
            values=links.evaluate_all("links => links.map(a => a.href.split('/').pop())")
            assert values==[name+"-"+str(i) for i in ids], label
            times[label]=round(time.monotonic()-before,3)
        import re
        check("first",lambda:None,range(1,51))
        check("next",page.get_by_role("button",name="Next",exact=True).click,range(51,101))
        check("previous",page.get_by_role("button",name="Previous",exact=True).click,range(1,51))
        check("host",lambda:page.get_by_label("Host",exact=True).fill("thap-test-host-3-x"),range(3,5003,100))
        check("status",page.get_by_role("button",name="NEW",exact=True).click,range(103,10001,300))
        check("process",lambda:page.get_by_label("Host",exact=True).fill("thap-test-9997.exe"),[9997])
        check("severity",lambda:(page.get_by_label("Host",exact=True).fill(""),
                                page.get_by_label("Severity").select_option("MEDIUM")),range(4,304,6))
        page.goto(web+"/analytics")
        page.get_by_text("Experimental ML",exact=False).first.wait_for()
finally:
    assert fixture("remove")=="removed"
result("U03",mode="INJECTED",rows=10000,seconds=times,removed=True,ml_label=True)
