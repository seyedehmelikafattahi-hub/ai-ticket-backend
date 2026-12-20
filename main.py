import os
import hmac
import json
import time
import secrets
import urllib.request
import urllib.error
import uuid

import psycopg
from psycopg.rows import dict_row
from fastapi import FastAPI, HTTPException, Header, Depends, Request
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import BaseModel
from typing import Optional


app = FastAPI(title="AI Ticket Manager")

DATABASE_URL = os.environ["DATABASE_URL"]
API_TOKEN = os.environ["API_TOKEN"]

ADMIN_PASSWORD = os.getenv("ADMIN_PASSWORD", "")
SESSION_SECRET = os.getenv("SESSION_SECRET", "")
N8N_WEBHOOK_URL = os.getenv("N8N_WEBHOOK_URL", "")

SESSION_COOKIE = "ticket_admin_session"
SESSION_MAX_AGE = 12 * 60 * 60


def get_connection():
    return psycopg.connect(DATABASE_URL, row_factory=dict_row)


def create_database():
    with get_connection() as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS tickets (
                ticket_id TEXT PRIMARY KEY,
                customer_id TEXT,
                subject TEXT,
                message TEXT,
                responsible_team TEXT,
                responsible_subteam TEXT,
                priority TEXT,
                suggested_reply TEXT,
                confidence_score REAL,
                requires_human_review BOOLEAN
            )
        """)


@app.on_event("startup")
def startup():
    create_database()


class Ticket(BaseModel):
    ticket_id: str
    customer_id: Optional[str] = None
    subject: Optional[str] = None
    message: Optional[str] = None
    responsible_team: str
    responsible_subteam: str
    priority: str
    suggested_reply: str
    confidence_score: float
    requires_human_review: bool


class NewTicket(BaseModel):
    subject: str
    message: str
    customer_id: Optional[str] = None


def verify_api_key(x_api_key: str = Header(...)):
    if not secrets.compare_digest(x_api_key, API_TOKEN):
        raise HTTPException(status_code=401, detail="Invalid API key")


def create_session():
    if not SESSION_SECRET:
        raise HTTPException(500, "SESSION_SECRET is not configured")

    payload = str(int(time.time()))
    signature = hmac.new(
        SESSION_SECRET.encode(),
        payload.encode(),
        "sha256"
    ).hexdigest()

    return payload + "." + signature


def valid_session(request: Request):
    if not SESSION_SECRET:
        return False

    token = request.cookies.get(SESSION_COOKIE, "")

    try:
        payload, signature = token.split(".", 1)

        expected = hmac.new(
            SESSION_SECRET.encode(),
            payload.encode(),
            "sha256"
        ).hexdigest()

        if not hmac.compare_digest(signature, expected):
            return False

        created = int(payload)
        return 0 <= time.time() - created <= SESSION_MAX_AGE

    except (ValueError, TypeError):
        return False


def require_admin(request: Request):
    if not valid_session(request):
        raise HTTPException(status_code=401, detail="Login required")


@app.get("/health")
def health():
    return {"message": "AI Ticket Manager API is running"}


@app.get("/", response_class=HTMLResponse)
def dashboard_page():
    return HTML_PAGE


@app.post("/api/login")
def login(data: dict):
    if not ADMIN_PASSWORD or not SESSION_SECRET:
        raise HTTPException(
            status_code=500,
            detail="Admin login environment variables are missing"
        )

    password = str(data.get("password", ""))

    if not hmac.compare_digest(password, ADMIN_PASSWORD):
        raise HTTPException(status_code=401, detail="رمز عبور اشتباه است")

    response = JSONResponse({"success": True})

    response.set_cookie(
        key=SESSION_COOKIE,
        value=create_session(),
        max_age=SESSION_MAX_AGE,
        httponly=True,
        secure=True,
        samesite="strict",
        path="/"
    )

    return response


@app.post("/api/logout")
def logout():
    response = JSONResponse({"success": True})
    response.delete_cookie(SESSION_COOKIE, path="/")
    return response


@app.get("/api/tickets")
def dashboard_tickets(_: None = Depends(require_admin)):
    with get_connection() as conn:
        rows = conn.execute(
            "SELECT * FROM tickets ORDER BY ticket_id DESC"
        ).fetchall()

    return rows


@app.post("/api/submit-ticket")
def submit_ticket(
    ticket: NewTicket,
    _: None = Depends(require_admin)
):
    if not N8N_WEBHOOK_URL:
        raise HTTPException(
            status_code=500,
            detail="N8N_WEBHOOK_URL is not configured"
        )

    ticket_id = "T-" + uuid.uuid4().hex[:8].upper()

    payload = {
        "ticket_id": ticket_id,
        "customer_id": ticket.customer_id or "website-customer",
        "subject": ticket.subject,
        "message": ticket.message
    }

    request_data = urllib.request.Request(
        N8N_WEBHOOK_URL,
        data=json.dumps(
            payload,
            ensure_ascii=False
        ).encode("utf-8"),
        headers={
            "Content-Type": "application/json; charset=utf-8"
        },
        method="POST"
    )

    try:
        with urllib.request.urlopen(request_data, timeout=60) as result:
            response_text = result.read().decode("utf-8")

            try:
                workflow_result = json.loads(response_text)
            except json.JSONDecodeError:
                workflow_result = response_text

    except urllib.error.HTTPError as error:
        detail = error.read().decode("utf-8", errors="replace")

        raise HTTPException(
            status_code=502,
            detail=f"n8n returned HTTP {error.code}: {detail[:500]}"
        )

    except Exception as error:
        raise HTTPException(
            status_code=502,
            detail=f"Could not reach n8n: {str(error)[:300]}"
        )

    return {
        "success": True,
        "ticket_id": ticket_id,
        "workflow_result": workflow_result
    }


@app.post("/tickets")
def create_ticket(
    ticket: Ticket,
    _: None = Depends(verify_api_key)
):
    with get_connection() as conn:
        conn.execute("""
            INSERT INTO tickets (
                ticket_id, customer_id, subject, message,
                responsible_team, responsible_subteam, priority,
                suggested_reply, confidence_score, requires_human_review
            )
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)

            ON CONFLICT (ticket_id) DO UPDATE SET
                customer_id = EXCLUDED.customer_id,
                subject = EXCLUDED.subject,
                message = EXCLUDED.message,
                responsible_team = EXCLUDED.responsible_team,
                responsible_subteam = EXCLUDED.responsible_subteam,
                priority = EXCLUDED.priority,
                suggested_reply = EXCLUDED.suggested_reply,
                confidence_score = EXCLUDED.confidence_score,
                requires_human_review = EXCLUDED.requires_human_review
        """, (
            ticket.ticket_id,
            ticket.customer_id,
            ticket.subject,
            ticket.message,
            ticket.responsible_team,
            ticket.responsible_subteam,
            ticket.priority,
            ticket.suggested_reply,
            ticket.confidence_score,
            ticket.requires_human_review
        ))

    return {
        "success": True,
        "message": "Ticket saved successfully",
        "ticket_id": ticket.ticket_id
    }


@app.get("/tickets")
def get_tickets(_: None = Depends(verify_api_key)):
    with get_connection() as conn:
        rows = conn.execute(
            "SELECT * FROM tickets ORDER BY ticket_id"
        ).fetchall()

    return rows


HTML_PAGE = r"""
<!DOCTYPE html>
<html lang="fa" dir="rtl">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>مدیریت تیکت هوشمند</title>

<style>
*{box-sizing:border-box}
body{margin:0;background:#f4f6fb;color:#20283b;font-family:Tahoma,Arial,sans-serif}
header{background:#17233d;color:white;padding:22px 6%;display:flex;justify-content:space-between;align-items:center}
header h2{margin:0;font-size:20px}
main{max-width:1100px;margin:32px auto;padding:0 18px}
.panel{background:white;border:1px solid #e6e9f0;border-radius:15px;padding:24px;margin-bottom:22px;box-shadow:0 5px 20px #17233d08}
h3{margin-top:0}
input,textarea{width:100%;padding:13px;border:1px solid #dce1eb;border-radius:9px;margin:8px 0 15px;font:inherit}
textarea{min-height:110px;resize:vertical}
button{border:0;border-radius:9px;padding:12px 20px;background:#425be8;color:white;font:inherit;cursor:pointer}
button:hover{opacity:.9}
button:disabled{opacity:.6;cursor:wait}
.secondary{background:#64748b}
.hidden{display:none!important}
.muted{color:#7b8498;font-size:13px}
.message{margin:12px 0;color:#b42318}
.stats{display:grid;grid-template-columns:repeat(3,1fr);gap:14px}
.stat{background:#f5f7ff;padding:18px;border-radius:12px}
.stat strong{display:block;font-size:25px;margin-top:8px}
table{width:100%;border-collapse:collapse;min-width:800px}
th,td{text-align:right;padding:13px;border-bottom:1px solid #edf0f5;font-size:14px;vertical-align:top}
th{color:#68738a;background:#fafbfe}
.table-wrap{overflow-x:auto}
.tag{display:inline-block;background:#eef2ff;color:#3448b5;padding:5px 9px;border-radius:20px;font-size:12px}
.tag.high{background:#fff0ed;color:#b93825}
.tag.medium{background:#fff7df;color:#946200}
.ticket-detail{white-space:pre-wrap;line-height:1.9;max-width:360px}
@media(max-width:650px){
.stats{grid-template-columns:1fr}
header{padding:18px}
main{margin:18px auto}
.panel{padding:17px}
}
</style>
</head>

<body>

<header>
<h2>مدیریت تیکت هوشمند</h2>
<button id="logout" class="secondary hidden" onclick="logout()">خروج</button>
</header>

<main>

<section id="loginPanel" class="panel">
<h3>ورود مدیر</h3>
<p class="muted">برای مشاهده و مدیریت تیکت‌ها وارد شوید.</p>

<form id="loginForm">
<label>رمز عبور مدیر</label>
<input id="password" type="password" required autocomplete="current-password">
<button type="submit">ورود به داشبورد</button>
</form>

<div id="loginError" class="message"></div>
</section>


<section id="dashboard" class="hidden">

<div class="panel">
<h3>نمای کلی</h3>

<div class="stats">
<div class="stat">
تعداد کل تیکت‌ها
<strong id="total">۰</strong>
</div>

<div class="stat">
اولویت بالا
<strong id="high">۰</strong>
</div>

<div class="stat">
نیازمند بررسی انسانی
<strong id="review">۰</strong>
</div>
</div>
</div>


<div class="panel">
<h3>ثبت تیکت جدید</h3>

<form id="ticketForm">

<label>شناسه مشتری</label>
<input id="customer" placeholder="مثلاً C-1001">

<label>موضوع</label>
<input id="subject" required placeholder="موضوع درخواست مشتری">

<label>متن پیام</label>
<textarea id="message" required placeholder="پیام مشتری را بنویسید..."></textarea>

<button type="submit" id="submitButton">
ثبت و تحلیل با هوش مصنوعی
</button>

</form>

<div id="submitMessage" class="message"></div>
</div>


<div class="panel">

<div style="display:flex;justify-content:space-between;align-items:center;gap:12px">
<h3>تیکت‌ها</h3>
<button class="secondary" onclick="loadTickets()">بروزرسانی</button>
</div>

<div class="table-wrap">
<table>

<thead>
<tr>
<th>شناسه تیکت</th>
<th>شناسه مشتری</th>
<th>موضوع و پیام</th>
<th>تیم</th>
<th>اولویت</th>
<th>اطمینان AI</th>
<th>بررسی انسانی</th>
<th>پاسخ پیشنهادی</th>
</tr>
</thead>

<tbody id="ticketRows"></tbody>

</table>
</div>

<div id="listMessage" class="muted"></div>

</div>
</section>
</main>


<script>

const $ = id => document.getElementById(id);

async function api(url, options={}) {
  const response = await fetch(url, {
    credentials: "same-origin",
    ...options,
    headers: {
      "Content-Type":"application/json",
      ...(options.headers||{})
    }
  });

  const data = await response.json().catch(()=>({}));

  if (!response.ok) {
    throw new Error(data.detail || "خطا در ارتباط با سرور");
  }

  return data;
}


function showDashboard(show) {
  $("loginPanel").classList.toggle("hidden", show);
  $("dashboard").classList.toggle("hidden", !show);
  $("logout").classList.toggle("hidden", !show);
}


async function checkLogin() {
  try {
    await api("/api/tickets");
    showDashboard(true);
    await loadTickets();
  } catch {
    showDashboard(false);
  }
}


$("loginForm").addEventListener("submit", async e => {
  e.preventDefault();
  $("loginError").textContent = "";

  try {
    await api("/api/login", {
      method:"POST",
      body:JSON.stringify({
        password:$("password").value
      })
    });

    $("password").value = "";
    showDashboard(true);
    await loadTickets();

  } catch(error) {
    $("loginError").textContent = error.message;
  }
});


async function logout() {
  await api("/api/logout", {
    method:"POST",
    body:"{}"
  });

  showDashboard(false);
}


$("ticketForm").addEventListener("submit", async e => {
  e.preventDefault();

  const button = $("submitButton");
  button.disabled = true;
  button.textContent = "در حال تحلیل...";

  $("submitMessage").textContent = "";

  try {
    const result = await api("/api/submit-ticket", {
      method:"POST",
      body:JSON.stringify({
        customer_id:$("customer").value || null,
        subject:$("subject").value,
        message:$("message").value
      })
    });

    $("submitMessage").textContent =
      "تیکت " + result.ticket_id + " با موفقیت ارسال شد.";

    $("ticketForm").reset();

    await loadTickets();

  } catch(error) {
    $("submitMessage").textContent = error.message;

  } finally {
    button.disabled = false;
    button.textContent = "ثبت و تحلیل با هوش مصنوعی";
  }
});


function esc(value) {
  return String(value ?? "").replace(/[&<>"']/g, c => ({
    "&":"&amp;",
    "<":"&lt;",
    ">":"&gt;",
    '"':"&quot;",
    "'":"&#39;"
  })[c]);
}


async function loadTickets() {
  try {
    const tickets = await api("/api/tickets");

    $("total").textContent = tickets.length;

    $("high").textContent =
      tickets.filter(t=>t.priority==="high").length;

    $("review").textContent =
      tickets.filter(t=>t.requires_human_review).length;

    $("ticketRows").innerHTML = tickets.map(t => `
      <tr>
        <td>${esc(t.ticket_id)}</td>

        <td>${esc(t.customer_id || "-")}</td>

        <td>
          <strong>${esc(t.subject)}</strong>
          <div class="ticket-detail">${esc(t.message)}</div>
        </td>

        <td>
          ${esc(t.responsible_team)}
          <br>
          <span class="muted">${esc(t.responsible_subteam)}</span>
        </td>

        <td>
          <span class="tag ${
            t.priority==="high"?"high":
            t.priority==="medium"?"medium":""
          }">
            ${esc(t.priority)}
          </span>
        </td>

        <td>${Math.round(Number(t.confidence_score||0)*100)}٪</td>

        <td>${t.requires_human_review?"بله":"خیر"}</td>

        <td>
          <div class="ticket-detail">
            ${esc(t.suggested_reply)}
          </div>
        </td>

      </tr>
    `).join("");

    $("listMessage").textContent =
      tickets.length ? "" : "هنوز تیکتی ثبت نشده است.";

  } catch(error) {
    $("listMessage").textContent = error.message;
  }
}


checkLogin();

</script>
</body>
</html>
"""
