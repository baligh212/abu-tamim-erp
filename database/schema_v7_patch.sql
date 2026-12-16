-- =====================================================================
-- ترقية مخطط PostgreSQL إلى الإصدار v7.0.0 (مطالبات الضمان وفهارس الأسطول)
-- آمن للتشغيل فوق قاعدة v6/v5 قائمة أو قاعدة جديدة دون أي بيانات جاهزة
-- =====================================================================

CREATE SEQUENCE IF NOT EXISTS warranty_claim_number_seq START 1;

CREATE TABLE IF NOT EXISTS warranty_claims (
    id            UUID NOT NULL DEFAULT gen_random_uuid(),
    account_id    UUID NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    claim_no      VARCHAR(30) NOT NULL
                  DEFAULT ('WC-' || LPAD(nextval('warranty_claim_number_seq')::text, 6, '0')),
    ticket_id     UUID NOT NULL,
    customer_name VARCHAR(150) NOT NULL,
    device_model  VARCHAR(150) NOT NULL,
    imei          VARCHAR(40),
    issue         TEXT NOT NULL,
    status        VARCHAR(25) NOT NULL DEFAULT 'open'
                  CHECK (status IN ('open','in_progress','awaiting_parts','closed')),
    resolution    TEXT,
    closed_at     TIMESTAMPTZ,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (account_id, id),
    UNIQUE (account_id, claim_no),
    CONSTRAINT fk_warranty_claims_ticket FOREIGN KEY (account_id, ticket_id)
        REFERENCES repair_tickets(account_id, id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_warranty_claims_ticket ON warranty_claims(account_id, ticket_id);
CREATE INDEX IF NOT EXISTS idx_warranty_claims_imei ON warranty_claims(account_id, imei);
