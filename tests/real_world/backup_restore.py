"""Encrypted pg_dump and isolated restore. Same Windows user and matching Postgres version."""
from lab import *
import hashlib
import win32crypt

def inventory(database):
    tables = compose("exec","-T","postgres","psql","-U","thap","-d",database,"-At","-c",
                     "SELECT tablename FROM pg_tables WHERE schemaname='public' ORDER BY tablename").splitlines()
    assert tables and all(n.replace("_","").isalnum() for n in tables)
    query=" UNION ALL ".join("SELECT '"+n+"', count(*), md5(string_agg(md5(row_to_json(t)::text),'' order by md5(row_to_json(t)::text))) FROM public."+n+" t" for n in tables)
    return sorted(compose("exec","-T","postgres","psql","-U","thap","-d",database,"-At","-c",query).splitlines())

target="thap-test-"+uuid.uuid4().hex[:10]
before=inventory("thap_test")
cmd=DC+["exec","-T","postgres"]
data=subprocess.check_output(cmd+["pg_dump","-U","thap","-Fc","--no-owner","-d","thap_test"])
assert data.startswith(b"PGDMP")
path=ROOT/".qa"/(target+".dump")
path.write_bytes(win32crypt.CryptProtectData(data,"THAP QA",None,None,None,0))
archive=win32crypt.CryptUnprotectData(path.read_bytes(),None,None,None,0)[1]
assert archive==data
compose("exec","-T","postgres","createdb","-U","thap",target)
try:
    subprocess.run(cmd+["pg_restore","--exit-on-error","--no-owner","-U","thap","-d",target],
                   input=archive,check=True,stderr=subprocess.DEVNULL)
    restored=inventory(target)
    assert before==restored, "Database changed during backup or restore differs"
finally:
    compose("exec","-T","postgres","dropdb","-U","thap",target)
result("restore",tables=len(before),verified_row_digests=before==restored,archive=path.name,
       bytes=len(data),sha256=hashlib.sha256(data).hexdigest(),temporary_database_removed=True)
