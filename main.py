import os
import secrets
import psycopg

from psycopg.rows import dict_row
from fastapi import FastAPI, HTTPException, Header, Depends
from pydantic import BaseModel
from typing import Optional

app = FastAPI(title="AI Ticket Manager API")

DATABASE_URL = os.environ["DATABASE_URL"]
API_TOKEN = os.environ["API_TOKEN"]


def get_connection():
    return psycopg.connect(
        DATABASE_URL,
        row_factory=dict_row
    )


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


def verify_api_key(x_api_key: str = Header(...)):
    if not secrets.compare_digest(x_api_key, API_TOKEN):
        raise HTTPException(status_code=401, detail="Invalid API key")


@app.get("/")
def home():
    return {"message": "AI Ticket Manager API is running"}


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
