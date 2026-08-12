"""Fixture identities live only in the isolated test database."""
from lab import *
import secrets

@contextmanager
def fixture_user(role):
    assert role in ("SOC_ANALYST","VIEWER")
    name="thap-test-"+uuid.uuid4().hex[:10]
    tag=call("POST","/auth/register",json=dict(username=name,email=name+"@example.invalid",
             role=role,password=secrets.token_urlsafe(32)))
    ident=str(uuid.UUID(tag["id"]))
    try:
        code="""import sys
from app.config import get_settings
from sqlalchemy.engine import make_url
from app.security.tokens import create_access_token
s=get_settings()
assert s.ENV.lower()!="production" and make_url(s.DATABASE_URL).database=="thap_test"
print(create_access_token(*sys.argv[1:]))"""
        token=compose("exec","-T","backend","python","-c",code,name,role,tag["organization_id"]).splitlines()[-1]
        headers={"Authorization":"Bearer "+token}
        assert call("GET","/auth/me",headers=headers)["username"]==name
        yield name, headers
    finally:
        sql("DELETE FROM users WHERE username='"+name+"' AND id='"+ident+"' AND email='"+name+"@example.invalid'")
        assert sql("SELECT count(*) FROM users WHERE id='"+ident+"'")=="0"
