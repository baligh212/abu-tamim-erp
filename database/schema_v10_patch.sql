-- =====================================================================
-- ترقية مخطط PostgreSQL إلى الإصدار v10.0.0
-- المحلات المتعددة للمالك، التوصيل والسائقون، إقفال السنة المالية،
-- بوابة العميل الخفيفة، وختم تحقق فاتورة QR. لا تُحفظ مفاتيح واتساب في القاعدة.
-- =====================================================================

-- ١. محلات المالك المتعددة تحت نفس الحساب (Multi-Store Owner Hub)
CREATE TABLE IF NOT EXISTS owner_stores (
    id                UUID NOT NULL DEFAULT gen_random_uuid(),
    account_id        UUID NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    store_code        VARCHAR(40) NOT NULL,
    name              VARCHAR(180) NOT NULL,
    store_type        VARCHAR(100),
    default_currency  VARCHAR(3) NOT NULL DEFAULT 'YER' CHECK (default_currency IN ('YER','SAR','USD')),
    snapshot_json     JSONB NOT NULL DEFAULT '{}'::jsonb,
    updated_at        TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    created_at        TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (account_id, id),
    UNIQUE (account_id, store_code)
);

-- ٢. فهرس البوابات العامة للتتبع وتطبيق العميل الخفيف (يعمل مع اللقطات والجداول العلاقية معاً)
CREATE TABLE IF NOT EXISTS public_portal_tokens (
    token         VARCHAR(96) PRIMARY KEY,
    account_id    UUID NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    token_kind    VARCHAR(20) NOT NULL CHECK (token_kind IN ('repair_track','customer_portal')),
    public_json   JSONB NOT NULL DEFAULT '{}'::jsonb,
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_public_portal_account ON public_portal_tokens(account_id, token_kind);

-- ٣. السائقون وطلبات التوصيل الخارجية (Delivery & Drivers)
CREATE TABLE IF NOT EXISTS drivers (
    id          UUID NOT NULL DEFAULT gen_random_uuid(),
    account_id  UUID NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    name        VARCHAR(150) NOT NULL,
    phone       VARCHAR(40) NOT NULL,
    vehicle     VARCHAR(100),
    is_active   BOOLEAN NOT NULL DEFAULT TRUE,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (account_id, id)
);

CREATE TABLE IF NOT EXISTS delivery_orders (
    id              UUID NOT NULL DEFAULT gen_random_uuid(),
    account_id      UUID NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    delivery_no     VARCHAR(30) NOT NULL,
    invoice_id      UUID,
    driver_id       UUID,
    customer_name   VARCHAR(150) NOT NULL,
    customer_phone  VARCHAR(40),
    address         VARCHAR(400) NOT NULL,
    currency        VARCHAR(3) NOT NULL CHECK (currency IN ('YER','SAR','USD')),
    delivery_fee    NUMERIC(16,2) NOT NULL DEFAULT 0 CHECK (delivery_fee >= 0),
    cod_amount      NUMERIC(16,2) NOT NULL DEFAULT 0 CHECK (cod_amount >= 0),
    cod_settled     BOOLEAN NOT NULL DEFAULT FALSE,
    status          VARCHAR(30) NOT NULL DEFAULT 'pending',
    notes           TEXT,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (account_id, id),
    UNIQUE (account_id, delivery_no)
);

-- ٤. إقفالات السنة المالية والأرصدة الافتتاحية المرحلة (Fiscal Year Closings)
CREATE TABLE IF NOT EXISTS fiscal_closings (
    id                     UUID NOT NULL DEFAULT gen_random_uuid(),
    account_id             UUID NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    closing_no             VARCHAR(30) NOT NULL,
    fiscal_year_label      VARCHAR(20) NOT NULL,
    closed_through_date    DATE NOT NULL,
    opening_balances_json  JSONB NOT NULL DEFAULT '{}'::jsonb,
    closed_by              UUID,
    created_at             TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (account_id, id),
    UNIQUE (account_id, closing_no)
);

-- ٥. ختم التحقق الرقمي لفاتورة QR دون إنترنت
ALTER TABLE invoices ADD COLUMN IF NOT EXISTS qr_seal VARCHAR(32);

DO $$
BEGIN
  IF to_regclass('public.account_snapshots') IS NOT NULL THEN
    ALTER TABLE account_snapshots ALTER COLUMN app_version SET DEFAULT '10.0.0';
  END IF;
END $$;
