-- =====================================================================
-- ترقية مخطط PostgreSQL إلى الإصدار v6.0.0 (متعدد الحسابات ومعزول بـ account_id)
-- آمن للتشغيل فوق قاعدة v5 قائمة أو قاعدة جديدة دون أي بيانات جاهزة
-- =====================================================================

-- ١. خطط تقسيط فواتير البيع وجدول الأقساط (بنفس عملة الفاتورة حصراً)
CREATE TABLE IF NOT EXISTS installment_plans (
    id UUID NOT NULL DEFAULT gen_random_uuid(),
    account_id UUID NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    plan_no VARCHAR(30) NOT NULL,
    invoice_id UUID NOT NULL,
    customer_id UUID,
    currency VARCHAR(3) NOT NULL CHECK (currency IN ('YER','SAR','USD')),
    total_scheduled NUMERIC(14,2) NOT NULL CHECK (total_scheduled > 0),
    frequency VARCHAR(15) NOT NULL DEFAULT 'monthly' CHECK (frequency IN ('monthly','weekly')),
    status VARCHAR(15) NOT NULL DEFAULT 'active' CHECK (status IN ('active','completed','cancelled')),
    notes TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (account_id, id),
    UNIQUE (account_id, plan_no),
    FOREIGN KEY (account_id, invoice_id) REFERENCES invoices(account_id, id) ON DELETE RESTRICT
);

CREATE TABLE IF NOT EXISTS installment_items (
    id UUID NOT NULL DEFAULT gen_random_uuid(),
    account_id UUID NOT NULL,
    plan_id UUID NOT NULL,
    seq_no INT NOT NULL CHECK (seq_no > 0),
    due_date DATE NOT NULL,
    amount NUMERIC(14,2) NOT NULL CHECK (amount > 0),
    paid_amount NUMERIC(14,2) NOT NULL DEFAULT 0 CHECK (paid_amount >= 0 AND paid_amount <= amount),
    paid_at TIMESTAMPTZ,
    PRIMARY KEY (account_id, id),
    UNIQUE (account_id, plan_id, seq_no),
    FOREIGN KEY (account_id, plan_id) REFERENCES installment_plans(account_id, id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_installment_items_due ON installment_items(account_id, due_date);

-- ٢. محاضر إقفال ومطابقة الصندوق اليومي (Z-Report)
CREATE TABLE IF NOT EXISTS cash_closings (
    id UUID NOT NULL DEFAULT gen_random_uuid(),
    account_id UUID NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    closing_no VARCHAR(30) NOT NULL,
    currency VARCHAR(3) NOT NULL CHECK (currency IN ('YER','SAR','USD')),
    expected_balance NUMERIC(14,2) NOT NULL,
    counted_balance NUMERIC(14,2) NOT NULL,
    variance NUMERIC(14,2) NOT NULL,
    journal_entry_id UUID,
    notes TEXT,
    closed_by UUID,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (account_id, id),
    UNIQUE (account_id, closing_no),
    FOREIGN KEY (account_id, journal_entry_id)
        REFERENCES journal_entries(account_id, id) ON DELETE SET NULL (journal_entry_id)
);

-- ٣. لقطات المزامنة الاختيارية المعزولة لكل حساب نشاط + سجل التدقيق الأمني
CREATE TABLE IF NOT EXISTS account_snapshots (
    account_id UUID PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE,
    app_version VARCHAR(20) NOT NULL DEFAULT '6.0.0',
    snapshot_json JSONB NOT NULL,
    updated_by UUID,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS audit_logs (
    id UUID NOT NULL DEFAULT gen_random_uuid(),
    account_id UUID NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    user_id UUID,
    action VARCHAR(120) NOT NULL,
    details TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (account_id, id)
);
CREATE INDEX IF NOT EXISTS idx_audit_logs_account_time ON audit_logs(account_id, created_at DESC);
