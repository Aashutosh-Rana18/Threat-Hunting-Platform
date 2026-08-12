"""P04. Use the migrated schema, independent arithmetic expectations and real HTTP."""
from time import perf_counter
import json
import sys
import requests
from sqlalchemy import text
from app.config import get_settings
from app.database.session import SessionLocal
from app.models.user import Role, User
from app.security.tokens import create_access_token
from app.services.organization_bootstrap import ensure_default_organization

case, lab = sys.argv[1:]
db = SessionLocal()
assert case == "P04" and lab.startswith("thap-test-")
assert db.get_bind().url.database == "thap_test" and get_settings().ENV != "production"
assert db.scalar(text("select count(*) from events")) == 0
org = ensure_default_organization(db).id
db.add(User(username=lab, email=lab+"@example.invalid", hashed_password="!", role=Role.ADMIN, organization_id=org))
db.commit()
auth = {"Authorization":"Bearer "+create_access_token(lab, "ADMIN",org)}
start = perf_counter()
db.execute(text("SET LOCAL maintenance_work_mem = '384MB'"))
db.execute(text("SET LOCAL work_mem = '64MB'"))
# Bulk load only a freshly migrated disposable DB. Recreate all non-unique
# indexes from their PostgreSQL definitions before exposing any timing result.
indexes = db.execute(text("""SELECT indexname,indexdef FROM pg_indexes
    WHERE schemaname='public' and tablename='events' and indexdef like 'CREATE INDEX %'""")).all()
for index, _ in indexes:
    assert index.replace("_","").isalnum()
    db.execute(text("DROP INDEX "+index))
db.execute(text("""INSERT INTO events(id,organization_id,host_id,process_name,original_timestamp,
          ingestion_timestamp,event_type,source_type,processing_status,severity,threat_score)
    SELECT 'thap-test-'||n, :org, 'thap-test-host-'||(n%1000), 'thap-test-'||((n/1000)%100)||'.exe',
           now()-(10000000-n)*interval '1 millisecond', now()-(10000000-n)*interval '1 millisecond',
           'process','manual','STORED','INFO',0 FROM generate_series(1,10000000) n"""),dict(org=org))
print("loaded", perf_counter()-start)
for index, statement in indexes:
    db.execute(text(statement))
    print(index,perf_counter()-start)
db.execute(text("ANALYZE events"))
db.commit()
count = db.scalar(text("select count(*) from events"))
assert count == 10000000
built = perf_counter()-start
runs = []
for host, proc in [(378,7),(119,15),(2,93),(965,52),(469,33),(691,69),(473,54),(811,20),(123,82),(382,12)]:
    params=dict(host="thap-test-host-"+str(host),process="thap-test-"+str(proc)+".exe",limit=50)
    start=perf_counter()
    response=requests.get("http://127.0.0.1:8000/api/events",headers=auth,params=params,timeout=60)
    response.raise_for_status()
    data = response.json()
    runs.append(round(perf_counter()-start,5))
    expected = ["thap-test-"+str(i*100000+proc*1000+host) for i in range(99,49,-1)]
    assert data["total"] == 100 and [item["id"] for item in data["items"]] == expected
print(json.dumps(dict(lab=lab,mode="INJECTED",count=count,build_seconds=built,secondary_indexes=len(indexes),
                      queries="HTTP events, tenant + exact host and process, first 50 IDs of 100 verified",seconds=runs)))
