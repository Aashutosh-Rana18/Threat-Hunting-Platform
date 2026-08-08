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
"""
from locust import HttpUser, task, between


class ThapUser(HttpUser):
    wait_time = between(1, 3)
    token = None

    def on_start(self):
        resp = self.client.post(
            "/api/auth/login",
            data={"username": "admin", "password": "YourStrongPass123!"},
        )
        if resp.status_code == 200:
            body = resp.json()
            if body.get("mfa_required") or body.get("email_otp_required"):
                # Load test account should have MFA/email-OTP disabled so this
                # completes automatically -- otherwise every simulated user
                # stalls waiting on a code that never arrives.
                self.token = None
            else:
                self.token = body.get("access_token")

    def _auth_headers(self):
        return {"Authorization": f"Bearer {self.token}"} if self.token else {}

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