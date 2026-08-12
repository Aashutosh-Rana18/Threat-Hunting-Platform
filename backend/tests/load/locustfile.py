"""
Basic load test for THAP core endpoints.

Run:
    pip install locust
    locust -f backend/tests/load/locustfile.py --host=http://localhost:8000

Then open http://localhost:8089, set concurrent users (start with 20) and
spawn rate (start with 2/sec), and click Start. Watch p50/p95/p99 latency
and failure rate in the web UI. This is a starting point, not exhaustive --
extend with ingestion/leads/entities tasks once you have a feel for baseline
throughput.

Authentication: this app always requires a second factor after password
login -- either TOTP MFA if enabled on the account, or email OTP otherwise
(see README.md's "Authentication & RBAC" section; there is no per-user way
to disable email OTP the way MFA can be toggled off, so a plain
username/password login alone can NEVER complete here, regardless of which
account is used). A black-box load test can't complete that OTP step either,
since the code is only ever emailed or logged server-side, never returned in
an API response. So this script does NOT attempt to log in on its own.
Instead, obtain a valid access token once out-of-band (log in through the
UI or `curl`, complete the OTP step, copy the `access_token`), then run:

    LOAD_TEST_TOKEN=<token> locust -f backend/tests/load/locustfile.py --host=http://localhost:8000

Without LOAD_TEST_TOKEN set, only the unauthenticated /api/health task runs
meaningfully -- the others will get 401s, which is expected and not itself
a sign of a problem with the API.
"""
import os

from locust import HttpUser, task, between

LOAD_TEST_TOKEN = os.environ.get("LOAD_TEST_TOKEN")


class ThapUser(HttpUser):
    wait_time = between(1, 3)

    def _auth_headers(self):
        return {"Authorization": f"Bearer {LOAD_TEST_TOKEN}"} if LOAD_TEST_TOKEN else {}

    @task(5)
    def health(self):
        self.client.get("/api/health")

    @task(3)
    def dashboard_summary(self):
        self.client.get("/api/dashboard/summary", headers=self._auth_headers())

    @task(2)
    def events(self):
        self.client.get("/api/events?limit=50", headers=self._auth_headers())

    @task(2)
    def leads(self):
        self.client.get("/api/leads", headers=self._auth_headers())

    @task(1)
    def detection_gaps(self):
        self.client.get("/api/detection-gaps", headers=self._auth_headers())