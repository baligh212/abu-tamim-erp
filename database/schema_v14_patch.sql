-- =====================================================================
-- ترقية مخطط PostgreSQL إلى الإصدار v14.0.0
-- حجوزات مواعيد الصيانة السريعة، التحويلات بين الفروع والبضاعة في الطريق،
-- عقود الاستبدال المعياري Trade-In، تتبع دفعات ضمان الموردين، ومطابقة البنوك.
-- =====================================================================

-- ١. حقول الحد الأدنى للبيع وضمان المورد والدفعات
ALTER TABLE products ADD COLUMN IF NOT EXISTS min_sale_price NUMERIC(16,2) NOT NULL DEFAULT 0;
ALTER TABLE products ADD COLUMN IF NOT EXISTS supplier_warranty_days INTEGER NOT NULL DEFAULT 0;
ALTER TABLE purchases ADD COLUMN IF NOT EXISTS supplier_warranty_days INTEGER NOT NULL DEFAULT 90;
ALTER TABLE purchases ADD COLUMN IF NOT EXISTS warranty_until DATE;

-- ٢. جدول حجوزات مواعيد الورشة والصيانة السريعة (٣٠ دقيقة)
CREATE TABLE IF NOT EXISTS repair_bookings (
    id              UUID NOT NULL DEFAULT gen_random_uuid(),
    account_id      UUID NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    customer_name   VARCHAR(150) NOT NULL,
    customer_phone  VARCHAR(40) NOT NULL,
    device_model    VARCHAR(160) NOT NULL,
    issue_desc      VARCHAR(400),
    slot_date       DATE NOT NULL,
    slot_time       VARCHAR(16) NOT NULL,
    is_express      BOOLEAN NOT NULL DEFAULT TRUE,
    status          VARCHAR(40) NOT NULL DEFAULT 'confirmed',
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (account_id, id)
);
CREATE INDEX IF NOT EXISTS idx_repair_bookings_slot ON repair_bookings(account_id, slot_date, slot_time);

-- ٣. جدول أوامر التحويل وطلب البضاعة بين الفروع باعتماد مزدوج (In-Transit Stock)
CREATE TABLE IF NOT EXISTS inter_branch_transfers (
    id              UUID NOT NULL DEFAULT gen_random_uuid(),
    account_id      UUID NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    req_no          VARCHAR(40) NOT NULL,
    from_warehouse  VARCHAR(120) NOT NULL,
    to_warehouse    VARCHAR(120) NOT NULL,
    product_name    VARCHAR(180) NOT NULL,
    requested_qty   INTEGER NOT NULL CHECK (requested_qty > 0),
    received_qty    INTEGER NOT NULL DEFAULT 0,
    shipped_imeis   JSONB NOT NULL DEFAULT '[]'::jsonb,
    missing_imeis   JSONB NOT NULL DEFAULT '[]'::jsonb,
    status          VARCHAR(40) NOT NULL DEFAULT 'requested',
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (account_id, id)
);

-- ٤. جدول مطابقة كشوف الحساب البنكية والمحافظ الإلكترونية
CREATE TABLE IF NOT EXISTS bank_reconciliations (
    id              UUID NOT NULL DEFAULT gen_random_uuid(),
    account_id      UUID NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    fin_account     VARCHAR(140) NOT NULL,
    currency        VARCHAR(3) NOT NULL CHECK (currency IN ('YER','SAR','USD')),
    matched_count   INTEGER NOT NULL DEFAULT 0,
    unmatched_count INTEGER NOT NULL DEFAULT 0,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (account_id, id)
);

DO $$
BEGIN
  IF to_regclass('public.account_snapshots') IS NOT NULL THEN
    ALTER TABLE account_snapshots ALTER COLUMN app_version SET DEFAULT '14.0.0';
  END IF;
END $$;
