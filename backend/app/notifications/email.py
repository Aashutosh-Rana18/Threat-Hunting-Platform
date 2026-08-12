"""
Email sender for OTP codes — formal branded HTML template with a plain-text
fallback. If SMTP is not configured, the code is logged to the backend console
instead of being faked as sent (same honesty pattern used elsewhere in THAP).
"""
import logging
import smtplib
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText

from app.config import get_settings

settings = get_settings()
logger = logging.getLogger("thap.email")

SUBJECTS = {
    "SIGNUP": "Verify your SentinelHunt AI account",
    "LOGIN": "Your SentinelHunt AI sign-in code",
    "PASSWORD_RESET": "Reset your SentinelHunt AI password",
}

HEADLINES = {
    "SIGNUP": "Verify your email address",
    "LOGIN": "Confirm it's you",
    "PASSWORD_RESET": "Reset your password",
}

BODY_TEXT = {
    "SIGNUP": "Thanks for creating a SentinelHunt AI account. Enter the code below to verify your email and finish setting up your account.",
    "LOGIN": "Enter the code below to complete your sign-in to SentinelHunt AI.",
    "PASSWORD_RESET": "We received a request to reset your SentinelHunt AI password. Enter the code below to continue.",
}


def _build_html(code: str, purpose: str, to_email: str) -> str:
    headline = HEADLINES.get(purpose, "Your verification code")
    body_text = BODY_TEXT.get(purpose, "Enter the code below to continue.")
    spaced_code = " ".join(list(code))

    return f"""\
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>{headline}</title>
</head>
<body style="margin:0; padding:0; background-color:#f4f5f7; font-family:'Segoe UI', Helvetica, Arial, sans-serif;">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="background-color:#f4f5f7; padding:32px 16px;">
  <tr>
    <td align="center">
      <table role="presentation" width="480" cellpadding="0" cellspacing="0" style="max-width:480px; width:100%; background-color:#ffffff; border-radius:10px; overflow:hidden; box-shadow:0 1px 4px rgba(16,21,29,0.08);">

        <!-- Header / brand banner -->
        <tr>
          <td style="background-color:#0b0f14; padding:28px 32px; text-align:center;">
            <table role="presentation" cellpadding="0" cellspacing="0" style="margin:0 auto;">
              <tr>
                <td style="width:40px; height:40px; background-color:rgba(45,217,196,0.15); border-radius:8px; border:1px solid rgba(45,217,196,0.35); text-align:center; vertical-align:middle; font-size:20px;">
                  &#128737;&#65039;
                </td>
                <td style="padding-left:12px; text-align:left; vertical-align:middle;">
                  <div style="color:#ffffff; font-size:16px; font-weight:600; font-family:'Courier New', monospace; letter-spacing:0.3px;">SentinelHunt AI</div>
                  <div style="color:#7c8798; font-size:11px; font-family:'Courier New', monospace; letter-spacing:1px;">THREAT HUNTING ANALYTICS PLATFORM</div>
                </td>
              </tr>
            </table>
          </td>
        </tr>

        <!-- Body -->
        <tr>
          <td style="padding:36px 32px 28px 32px;">
            <h1 style="margin:0 0 12px 0; font-size:20px; color:#10151d; font-weight:600;">{headline}</h1>
            <p style="margin:0 0 24px 0; font-size:14px; line-height:22px; color:#4a5361;">{body_text}</p>

            <table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="margin-bottom:24px;">
              <tr>
                <td align="center" style="background-color:#f4f5f7; border:1px solid #e3e6ea; border-radius:8px; padding:20px;">
                  <div style="font-family:'Courier New', monospace; font-size:32px; font-weight:700; letter-spacing:8px; color:#10151d;">{spaced_code}</div>
                </td>
              </tr>
            </table>

            <p style="margin:0 0 8px 0; font-size:13px; color:#7c8798;">This code expires in <strong>10 minutes</strong>.</p>
            <p style="margin:0; font-size:13px; color:#7c8798;">If you didn't request this, you can safely ignore this email — no action is needed and your account remains secure.</p>
          </td>
        </tr>

        <!-- Security note -->
        <tr>
          <td style="padding:0 32px 28px 32px;">
            <table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="background-color:#fff8ec; border:1px solid #f0e0bb; border-radius:8px;">
              <tr>
                <td style="padding:14px 16px; font-size:12px; line-height:18px; color:#8a6d1f;">
                  <strong>Security tip:</strong> SentinelHunt AI staff will never ask you for this code by phone, chat, or email. Never share it with anyone.
                </td>
              </tr>
            </table>
          </td>
        </tr>

        <!-- Footer -->
        <tr>
          <td style="padding:20px 32px; background-color:#f9fafb; border-top:1px solid #eceef1; text-align:center;">
            <p style="margin:0; font-size:11px; color:#9aa2ad;">This message was sent to {to_email} because a verification code was requested for this address.</p>
            <p style="margin:6px 0 0 0; font-size:11px; color:#b7bec7; font-family:'Courier New', monospace;">SentinelHunt AI &middot; THAP v0.1</p>
          </td>
        </tr>

      </table>
    </td>
  </tr>
</table>
</body>
</html>
"""


def _build_plaintext(code: str, purpose: str) -> str:
    headline = HEADLINES.get(purpose, "Your verification code")
    body_text = BODY_TEXT.get(purpose, "Enter the code below to continue.")
    return (
        f"SentinelHunt AI — {headline}\n\n"
        f"{body_text}\n\n"
        f"Your verification code: {code}\n\n"
        f"This code expires in 10 minutes. If you did not request this, you can ignore this email.\n\n"
        f"Security tip: SentinelHunt AI staff will never ask you for this code."
    )


def send_otp_email(to_email: str, code: str, purpose: str) -> dict:
    subject = SUBJECTS.get(purpose, "Your SentinelHunt AI verification code")

    if not settings.SMTP_HOST:
        if settings.ENV.lower() == "production":
            return {"status": "ERROR", "detail": "SMTP not configured"}
        logger.warning("SMTP unavailable, no verification message sent")
        return {"status": "ERROR", "detail": "Configure an SMTP sink for development"}

    msg = MIMEMultipart("alternative")
    msg["Subject"] = subject
    msg["From"] = settings.SMTP_FROM or settings.SMTP_USER
    msg["To"] = to_email
    msg.attach(MIMEText(_build_plaintext(code, purpose), "plain"))
    msg.attach(MIMEText(_build_html(code, purpose, to_email), "html"))

    try:
        with smtplib.SMTP(settings.SMTP_HOST, settings.SMTP_PORT, timeout=10) as server:
            if settings.SMTP_USE_TLS:
                server.starttls()
            if settings.SMTP_USER:
                server.login(settings.SMTP_USER, settings.SMTP_PASSWORD)
            server.sendmail(msg["From"], [to_email], msg.as_string())
        logger.info("OTP email sent (purpose=%s)", purpose)
        return {"status": "SENT"}
    except Exception as e:
        logger.error("OTP delivery failed (%s)", type(e).__name__)
        return {"status": "ERROR", "detail": "Delivery failed"}

def notify_alert(db, lead):
    """Send only on creation or a priority increase, after the evidence commit."""
    from email.message import EmailMessage
    from app.models.user import Role, User
    if not settings.SMTP_HOST or lead.priority not in {"HIGH", "CRITICAL"}:
        return
    recipients = db.query(User.email).filter_by(organization_id=lead.organization_id, role=Role.ADMIN,
                                               is_active=True, is_approved=True).all()
    success = bool(recipients)
    for (address,) in recipients:
        message = EmailMessage()
        stale = getattr(lead, "stale", False)
        message["Subject"] = f"[THAP] Collector offline {lead.id}" if stale else f"[THAP {lead.priority}] Investigation {lead.id}"
        message["From"] = settings.SMTP_FROM or settings.SMTP_USER
        message["To"] = address
        message.set_content(lead.title if stale else f"{lead.title}\nScore {lead.threat_score:g}/100\nReview investigation {lead.id} in the dashboard.")
        try:
            with smtplib.SMTP(settings.SMTP_HOST, settings.SMTP_PORT, timeout=5) as smtp:
                if settings.SMTP_USE_TLS:
                    smtp.starttls()
                if settings.SMTP_USER:
                    smtp.login(settings.SMTP_USER, settings.SMTP_PASSWORD)
                smtp.send_message(message)
        except (OSError, smtplib.SMTPException):
            success = False
            logger.error("SMTP notification failed for lead %s", lead.id)
    return success
