-- PostgreSQL schema for full Selens flow

DROP TABLE IF EXISTS audit_logs;
DROP TABLE IF EXISTS pii_fields;
DROP TABLE IF EXISTS monthly_confidence;
DROP TABLE IF EXISTS access_requests;
DROP TABLE IF EXISTS security_events;
DROP TABLE IF EXISTS risk_distribution;
DROP TABLE IF EXISTS risk_assessments;
DROP TABLE IF EXISTS extracted_fields;
DROP TABLE IF EXISTS documents;

CREATE TABLE documents (
  id              BIGSERIAL PRIMARY KEY,
  filename        TEXT NOT NULL,
  doc_type        TEXT NOT NULL, -- invoice/contract/receipt/tax_document
  file_ext        TEXT NOT NULL DEFAULT 'PDF',
  uploaded_at     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  status          TEXT NOT NULL CHECK (status IN ('processed','failed','queued')),
  confidence      NUMERIC(5,2) CHECK (confidence >= 0 AND confidence <= 100),
  risk_score      NUMERIC(5,2) CHECK (risk_score >= 0 AND risk_score <= 100),
  risk_level      TEXT NOT NULL CHECK (risk_level IN ('low','medium','high')),
  amount          NUMERIC(12,2),
  company         TEXT,
  invoice_number  TEXT,
  invoice_date    DATE
);

CREATE TABLE extracted_fields (
  id          BIGSERIAL PRIMARY KEY,
  document_id BIGINT NOT NULL REFERENCES documents(id) ON DELETE CASCADE,
  field_key   TEXT NOT NULL,  -- "invoice_number", "company", "invoice_date", "amount"
  field_value TEXT NOT NULL,
  confidence  NUMERIC(5,2) CHECK (confidence >= 0 AND confidence <= 100),
  created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE risk_assessments (
  id                    BIGSERIAL PRIMARY KEY,
  document_id           BIGINT NOT NULL REFERENCES documents(id) ON DELETE CASCADE,
  extraction_confidence NUMERIC(5,2) NOT NULL CHECK (extraction_confidence >= 0 AND extraction_confidence <= 100),
  fraud_risk_score      NUMERIC(5,2) NOT NULL CHECK (fraud_risk_score >= 0 AND fraud_risk_score <= 100),
  fraud_risk_level      TEXT NOT NULL CHECK (fraud_risk_level IN ('low','medium','high')),
  notes                 TEXT NOT NULL,
  created_at            TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Distribution for whole system
CREATE TABLE risk_distribution (
  id          BIGSERIAL PRIMARY KEY,
  bucket      TEXT NOT NULL CHECK (bucket IN ('low','medium','high')),
  count       INT NOT NULL CHECK (count >= 0),
  updated_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE security_events (
  id          BIGSERIAL PRIMARY KEY,
  event_type  TEXT NOT NULL, -- "integrity_check","encryption","incident","policy"
  severity    TEXT NOT NULL CHECK (severity IN ('info','warning','critical')),
  message     TEXT NOT NULL,
  created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE access_requests (
  id          BIGSERIAL PRIMARY KEY,
  requester   TEXT NOT NULL,
  purpose     TEXT NOT NULL,
  status      TEXT NOT NULL CHECK (status IN ('approved','pending','rejected')),
  created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Monthly trend for confidence
CREATE TABLE monthly_confidence (
  id          BIGSERIAL PRIMARY KEY,
  month_key   TEXT NOT NULL,  -- "Oct","Nov","Dec","Jan","Feb","Mar"
  confidence  NUMERIC(5,2) NOT NULL CHECK (confidence >= 0 AND confidence <= 100)
);

-- PII fields per doc (stored masked; full value only returned for authorized role)
CREATE TABLE pii_fields (
  id            BIGSERIAL PRIMARY KEY,
  document_id   BIGINT NOT NULL REFERENCES documents(id) ON DELETE CASCADE,
  pii_type      TEXT NOT NULL, -- full_name, id_number, address, phone, email
  masked_value  TEXT NOT NULL,
  full_value    TEXT NOT NULL
);

CREATE TABLE audit_logs (
  id            BIGSERIAL PRIMARY KEY,
  actor         TEXT NOT NULL,
  action        TEXT NOT NULL,
  document_id   BIGINT,
  created_at    TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- -------------------
-- Seed sample data
-- -------------------
INSERT INTO documents (filename, doc_type, file_ext, uploaded_at, status, confidence, risk_score, risk_level,
                       amount, company, invoice_number, invoice_date)
VALUES
('Invoice_Q1_2026.pdf','invoice','PDF','2026-03-04 14:34:00+05:30','processed',94.00,12.00,'low',15847.50,'Acme Corporation Ltd.','INV-2026-003487','2026-02-28'),
('Contract_Agreement.pdf','contract','PDF','2026-03-04 14:28:00+05:30','processed',92.00,10.00,'low',NULL,'Zenith Partners','CTR-2026-001102','2026-02-20'),
('Receipt_0348.pdf','receipt','PDF','2026-03-04 14:15:00+05:30','processed',87.00,46.00,'medium',2480.00,'FoodMart','RCP-0348','2026-02-27'),
('Tax_Document.pdf','tax_document','PDF','2026-03-04 13:52:00+05:30','processed',96.00,8.00,'low',NULL,'Gov Tax Dept','TAX-2026-7781','2026-02-15');

-- extracted fields for invoice doc id 1 (assumes id starts at 1)
INSERT INTO extracted_fields (document_id, field_key, field_value, confidence) VALUES
(1,'invoice_number','INV-2026-003487',98.0),
(1,'company','Acme Corporation Ltd.',95.0),
(1,'invoice_date','February 28, 2026',93.0),
(1,'amount','$15,847.50',97.0);

INSERT INTO risk_assessments (document_id, extraction_confidence, fraud_risk_score, fraud_risk_level, notes)
VALUES
(1,94.0,12.0,'low','No suspicious patterns detected');

-- system distribution (matches your screenshot numbers)
INSERT INTO risk_distribution (bucket, count) VALUES
('low', 2456),
('medium', 368),
('high', 23);

-- security overview numbers in your screenshots
INSERT INTO security_events (event_type, severity, message, created_at) VALUES
('integrity_check','info','All systems secure. Integrity verified.','2026-03-04 14:34:00+05:30');

INSERT INTO access_requests (requester, purpose, status) VALUES
('auditor@company.com','PII access review','approved'),
('ops@company.com','Fraud investigation','pending');

-- confidence trend
INSERT INTO monthly_confidence (month_key, confidence) VALUES
('Oct',87),
('Nov',89),
('Dec',88),
('Jan',90),
('Feb',91),
('Mar',94);

-- PII fields for document 1
INSERT INTO pii_fields (document_id, pii_type, masked_value, full_value) VALUES
(1,'full_name','J████████ M██████ A██████','John Michael Anderson'),
(1,'id_number','SSN: •••-••-6789','SSN: 123-45-6789'),
(1,'address','742 E██████ T█████, S███████, CA █████','742 Evergreen Terrace, Springfield, CA 90210'),
(1,'phone','+1 (•••) •••-4567','+1 (415) 555-4567'),
(1,'email','j.•██████@████.com','john.anderson@acme.com');