-- =====================================================================
-- ترقية مخطط PostgreSQL إلى الإصدار v12.0.0
-- المتجر الإلكتروني العام وطلبات واتساب، الباقات الذكية، قسائم الخصم،
-- المصروفات الدورية، اشتراكات الصيانة الدورية، ووسائل الدفع المحلية.
-- =====================================================================

-- ١. واجهة المتجر الإلكتروني العام المرتبط بالمخزون وطلبات واتساب
CREATE TABLE IF NOT EXISTS public_storefronts (
    slug           VARCHAR(80) PRIMARY KEY,
    account_id     UUID NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    business_name  VARCHAR(180) NOT NULL,
    whatsapp       VARCHAR(40),
    welcome_note   VARCHAR(500),
    zones_json     JSONB NOT NULL DEFAULT '[]'::jsonb,
    catalog_json   JSONB NOT NULL DEFAULT '[]'::jsonb,
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_public_storefronts_acc ON public_storefronts(account_id);

CREATE TABLE IF NOT EXISTS storefront_orders (
    id              UUID NOT NULL DEFAULT gen_random_uuid(),
    account_id      UUID NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    slug            VARCHAR(80) NOT NULL,
    customer_name   VARCHAR(150) NOT NULL,
    customer_phone  VARCHAR(40) NOT NULL,
    address         VARCHAR(400),
    currency        VARCHAR(3) NOT NULL CHECK (currency IN ('YER','SAR','USD')),
    total           NUMERIC(16,2) NOT NULL DEFAULT 0 CHECK (total >= 0),
    order_code      TEXT,
    items_json      JSONB NOT NULL DEFAULT '[]'::jsonb,
    status          VARCHAR(30) NOT NULL DEFAULT 'new',
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (account_id, id)
);

-- ٢. الباقات الذكية (Product Bundles)
CREATE TABLE IF NOT EXISTS product_bundles (
    id               UUID NOT NULL DEFAULT gen_random_uuid(),
    account_id       UUID NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    bundle_code      VARCHAR(40) NOT NULL,
    name             VARCHAR(180) NOT NULL,
    currency         VARCHAR(3) NOT NULL CHECK (currency IN ('YER','SAR','USD')),
    bundle_price     NUMERIC(16,2) NOT NULL CHECK (bundle_price > 0),
    components_json  JSONB NOT NULL DEFAULT '[]'::jsonb,
    show_online      BOOLEAN NOT NULL DEFAULT TRUE,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (account_id, id),
    UNIQUE (account_id, bundle_code)
);

-- ٣. قسائم الخصم وبطاقات الهدايا المرقّمة (Vouchers & Gift Cards)
CREATE TABLE IF NOT EXISTS discount_vouchers (
    id            UUID NOT NULL DEFAULT gen_random_uuid(),
    account_id    UUID NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    code          VARCHAR(40) NOT NULL,
    title         VARCHAR(150),
    voucher_kind  VARCHAR(20) NOT NULL CHECK (voucher_kind IN ('fixed','pct','gift')),
    value         NUMERIC(16,2) NOT NULL CHECK (value > 0),
    currency      VARCHAR(3) NOT NULL CHECK (currency IN ('YER','SAR','USD')),
    expiry_date   DATE,
    max_uses      INTEGER NOT NULL DEFAULT 0,
    used_count    INTEGER NOT NULL DEFAULT 0,
    used_amount   NUMERIC(16,2) NOT NULL DEFAULT 0,
    status        VARCHAR(20) NOT NULL DEFAULT 'active',
    created_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (account_id, id),
    UNIQUE (account_id, code)
);

-- ٤. عقود الصيانة الدورية والمصروفات الدورية الثابتة
CREATE TABLE IF NOT EXISTS service_subscriptions (
    id             UUID NOT NULL DEFAULT gen_random_uuid(),
    account_id     UUID NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    sub_no         VARCHAR(30) NOT NULL,
    customer_name  VARCHAR(150) NOT NULL,
    phone          VARCHAR(40),
    plan_title     VARCHAR(180) NOT NULL,
    devices_desc   VARCHAR(300),
    fee            NUMERIC(16,2) NOT NULL CHECK (fee > 0),
    currency       VARCHAR(3) NOT NULL CHECK (currency IN ('YER','SAR','USD')),
    billing_cycle  VARCHAR(30) NOT NULL DEFAULT 'monthly',
    max_visits     INTEGER NOT NULL DEFAULT 0,
    used_visits    INTEGER NOT NULL DEFAULT 0,
    next_due_date  DATE,
    status         VARCHAR(20) NOT NULL DEFAULT 'active',
    created_at     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (account_id, id)
);

CREATE TABLE IF NOT EXISTS recurring_expenses (
    id              UUID NOT NULL DEFAULT gen_random_uuid(),
    account_id      UUID NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    title           VARCHAR(180) NOT NULL,
    category        VARCHAR(100) NOT NULL,
    billing_cycle   VARCHAR(30) NOT NULL DEFAULT 'monthly',
    amount          NUMERIC(16,2) NOT NULL CHECK (amount > 0),
    currency        VARCHAR(3) NOT NULL CHECK (currency IN ('YER','SAR','USD')),
    next_due_date   DATE,
    last_posted_at  DATE,
    is_active       BOOLEAN NOT NULL DEFAULT TRUE,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (account_id, id)
);

DO $$
BEGIN
  IF to_regclass('public.account_snapshots') IS NOT NULL THEN
    ALTER TABLE account_snapshots ALTER COLUMN app_version SET DEFAULT '12.0.0';
  END IF;
END $$;
