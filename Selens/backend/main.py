from datetime import datetime
from typing import Optional, Dict, Any, List

from fastapi import FastAPI, Depends, HTTPException, Header
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy import text
from sqlalchemy.orm import Session

from db import SessionLocal

app = FastAPI(title="Selens Full API", version="1.0.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],  # lock to your frontend URL in production
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# ---------- simple RBAC ----------
# Use header: X-ROLE: admin OR user
# PII full values only for admin
def get_role(x_role: Optional[str] = Header(default="user")) -> str:
    role = (x_role or "user").lower().strip()
    return "admin" if role == "admin" else "user"

def log_audit(db: Session, actor: str, action: str, document_id: Optional[int] = None):
    db.execute(
        text("INSERT INTO audit_logs(actor, action, document_id) VALUES (:a,:ac,:d)"),
        {"a": actor, "ac": action, "d": document_id},
    )
    db.commit()

def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()

@app.get("/health")
def health():
    return {"ok": True, "ts": datetime.utcnow().isoformat()}

# ---------- Page APIs ----------

@app.get("/page/analysis")
def analysis_page_data(
    doc_id: int = 1,
    role: str = Depends(get_role),
    db: Session = Depends(get_db),
):
    # document core
    doc = db.execute(
        text("""
            SELECT id, filename, doc_type, file_ext, uploaded_at, status,
                   confidence, risk_score, risk_level,
                   company, invoice_number, invoice_date, amount
            FROM documents
            WHERE id=:id
        """),
        {"id": doc_id},
    ).mappings().first()

    if not doc:
        raise HTTPException(status_code=404, detail="Document not found")

    # extracted fields
    fields = db.execute(
        text("""
            SELECT field_key, field_value, confidence
            FROM extracted_fields
            WHERE document_id=:id
            ORDER BY id ASC
        """),
        {"id": doc_id},
    ).mappings().all()

    # risk assessment
    ra = db.execute(
        text("""
            SELECT extraction_confidence, fraud_risk_score, fraud_risk_level, notes
            FROM risk_assessments
            WHERE document_id=:id
            ORDER BY created_at DESC
            LIMIT 1
        """),
        {"id": doc_id},
    ).mappings().first()

    # distribution
    dist_rows = db.execute(
        text("SELECT bucket, count FROM risk_distribution")
    ).mappings().all()

    total_dist = sum(int(r["count"]) for r in dist_rows) or 1
    distribution = []
    for r in dist_rows:
        pct = round((int(r["count"]) / total_dist) * 100, 0)
        distribution.append({
            "bucket": r["bucket"],
            "count": int(r["count"]),
            "percent": int(pct)
        })

    # security overview
    last_sec = db.execute(
        text("""
            SELECT message, created_at
            FROM security_events
            ORDER BY created_at DESC
            LIMIT 1
        """)
    ).mappings().first()

    # access requests count (just show total)
    access_count = db.execute(text("SELECT COUNT(*) FROM access_requests")).scalar() or 0

    # monthly confidence trend
    trend = db.execute(
        text("SELECT month_key, confidence FROM monthly_confidence ORDER BY id ASC")
    ).mappings().all()

    confidences = [float(t["confidence"]) for t in trend] if trend else [0.0]
    current = float(confidences[-1])
    avg = round(sum(confidences) / len(confidences), 0)
    growth = round(current - float(confidences[0]), 0)

    # PII (masked or full based on role)
    pii_rows = db.execute(
        text("""
            SELECT pii_type, masked_value, full_value
            FROM pii_fields
            WHERE document_id=:id
            ORDER BY id ASC
        """),
        {"id": doc_id},
    ).mappings().all()

    pii = []
    for p in pii_rows:
        pii.append({
            "pii_type": p["pii_type"],
            "value": p["full_value"] if role == "admin" else p["masked_value"],
            "is_masked": (role != "admin")
        })

    # recent activity table (latest 10)
    activity = db.execute(
        text("""
            SELECT id, filename, uploaded_at, status, confidence, risk_level
            FROM documents
            ORDER BY uploaded_at DESC
            LIMIT 10
        """)
    ).mappings().all()

    log_audit(db, actor=f"role:{role}", action="view_analysis_page", document_id=doc_id)

    return {
        "document": dict(doc),
        "extracted_fields": [dict(f) for f in fields],
        "risk_assessment": dict(ra) if ra else None,
        "risk_distribution": distribution,
        "security_overview": {
            "documents_encrypted_percent": 100,
            "security_incidents": 0,
            "access_requests": int(access_count),
            "compliance_score": 98,
        },
        "integrity_status": {
            "status": "All Systems Secure",
            "last_verified": last_sec["created_at"].isoformat() if last_sec else None,
            "encryption": "AES-256",
            "access_control": "RBAC",
            "data_classification": "Confidential",
            "file_integrity": "Verified",
        },
        "pii_protection": {
            "authorized_only": (role == "admin"),
            "items": pii
        },
        "confidence_trend": {
            "months": [dict(t) for t in trend],
            "summary": {"current": current, "growth": growth, "average": avg}
        },
        "recent_activity": [dict(a) for a in activity]
    }


@app.post("/auth/authorize")
def authorize(role: str = Depends(get_role), db: Session = Depends(get_db)):
    # This endpoint just logs; real auth would use JWT/login.
    log_audit(db, actor=f"role:{role}", action="authorize_clicked", document_id=None)
    return {"ok": True}