-- =====================================================================
-- ترقية مخطط PostgreSQL إلى الإصدار v13.0.0
-- جلسات دفع التاجر الموثقة، تقييمات رضا العملاء (CSAT)، أرشيف المستندات،
-- مصفوفة توافق قطع الغيار، العروض الموسمية، ومنع تكرار طلبات الأوفلاين.
-- =====================================================================

-- ١. منع تكرار طلبات المتجر الإلكتروني المرفوعة من طابور عدم الاتصال (Idempotency)
ALTER TABLE storefront_orders ADD COLUMN IF NOT EXISTS client_order_uid VARCHAR(80);
CREATE UNIQUE INDEX IF NOT EXISTS idx_storefront_orders_client_uid
  ON storefront_orders(account_id, client_order_uid) WHERE client_order_uid IS NOT NULL;

-- ٢. حقول توافق الموديلات لقطع الغيار وحقول الحملات الموسمية للكوبونات
ALTER TABLE products ADD COLUMN IF NOT EXISTS is_spare_part BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE products ADD COLUMN IF NOT EXISTS compatible_models JSONB NOT NULL DEFAULT '[]'::jsonb;
ALTER TABLE products ADD COLUMN IF NOT EXISTS part_grade VARCHAR(40);
ALTER TABLE products ADD COLUMN IF NOT EXISTS shelf_location VARCHAR(60);
ALTER TABLE products ADD COLUMN IF NOT EXISTS part_min_stock INTEGER NOT NULL DEFAULT 0;

ALTER TABLE discount_vouchers ADD COLUMN IF NOT EXISTS campaign_name VARCHAR(120);
ALTER TABLE discount_vouchers ADD COLUMN IF NOT EXISTS start_date DATE;
ALTER TABLE discount_vouchers ADD COLUMN IF NOT EXISTS per_customer_limit INTEGER NOT NULL DEFAULT 0;
ALTER TABLE discount_vouchers ADD COLUMN IF NOT EXISTS target_category VARCHAR(100);

-- ٣. جلسات الدفع الإلكتروني لحساب التاجر وإشعارات الحوالات المحلية
CREATE TABLE IF NOT EXISTS merchant_payment_sessions (
    session_token  VARCHAR(80) PRIMARY KEY,
    account_id     UUID NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    ref_kind       VARCHAR(30) NOT NULL,
    ref_id         VARCHAR(80) NOT NULL,
    sub_item_id    VARCHAR(80),
    title          VARCHAR(200) NOT NULL,
    customer_name  VARCHAR(150),
    amount         NUMERIC(16,2) NOT NULL CHECK (amount >= 0),
    currency       VARCHAR(3) NOT NULL CHECK (currency IN ('YER','SAR','USD')),
    status         VARCHAR(30) NOT NULL DEFAULT 'pending'
                   CHECK (status IN ('pending','manual_reported','paid_verified','reconciled','expired')),
    transfer_ref   VARCHAR(140),
    gateway_tx_id  VARCHAR(140),
    webhook_json   JSONB,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_merchant_pay_acc ON merchant_payment_sessions(account_id, created_at DESC);

-- ٤. تقييمات رضا العملاء بعد التسليم المرتبطة بالفنيين (CSAT)
CREATE TABLE IF NOT EXISTS customer_ratings (
    id             UUID NOT NULL DEFAULT gen_random_uuid(),
    account_id     UUID NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    ticket_no      VARCHAR(40) NOT NULL,
    engineer_name  VARCHAR(150),
    customer_name  VARCHAR(150),
    stars          SMALLINT NOT NULL CHECK (stars BETWEEN 1 AND 5),
    tags_json      JSONB NOT NULL DEFAULT '[]'::jsonb,
    comment        VARCHAR(600),
    created_at     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (account_id, id)
);

-- ٥. أرشيف مستندات وتراخيص وعقود المحل
CREATE TABLE IF NOT EXISTS store_documents (
    id                 UUID NOT NULL DEFAULT gen_random_uuid(),
    account_id         UUID NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    doc_no             VARCHAR(40) NOT NULL,
    category           VARCHAR(100) NOT NULL,
    ref_no             VARCHAR(100),
    title              VARCHAR(200) NOT NULL,
    party_name         VARCHAR(150),
    issue_date         DATE,
    expiry_date        DATE,
    alert_days_before  INTEGER NOT NULL DEFAULT 30,
    notes              VARCHAR(500),
    created_at         TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (account_id, id)
);

DO $$
BEGIN
  IF to_regclass('public.account_snapshots') IS NOT NULL THEN
    ALTER TABLE account_snapshots ALTER COLUMN app_version SET DEFAULT '13.0.0';
  END IF;
END $$;
