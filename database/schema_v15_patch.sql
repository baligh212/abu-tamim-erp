-- =====================================================================
-- ترقية مخطط PostgreSQL إلى الإصدار v15.0.0
-- المزامنة التفاضلية للسجلات (Delta Sync)، كاونتر الرصيد والشحن،
-- تفكيك الأجهزة لقطع خلع، الصيانة الخارجية بالباطن، عُهدة وبوكسات الورشة،
-- رحلات المندوب الميداني، وحقول الضامن القانونية للأقساط.
-- =====================================================================

-- ١. سجل المزامنة التفاضلية للسجلات المتغيرة (Delta Sync Log)
CREATE TABLE IF NOT EXISTS sync_deltas (
    id           BIGSERIAL PRIMARY KEY,
    account_id   UUID NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    revision     INTEGER NOT NULL,
    device_id    VARCHAR(80),
    device_name  VARCHAR(140),
    ops_json     JSONB NOT NULL,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_sync_deltas_acc_rev ON sync_deltas(account_id, revision ASC);

-- ٢. حقول الهوية والضامن الكفيل على خطط التقسيط
ALTER TABLE installment_plans ADD COLUMN IF NOT EXISTS buyer_id_number VARCHAR(80);
ALTER TABLE installment_plans ADD COLUMN IF NOT EXISTS guarantor_name VARCHAR(150);
ALTER TABLE installment_plans ADD COLUMN IF NOT EXISTS guarantor_id_number VARCHAR(80);
ALTER TABLE installment_plans ADD COLUMN IF NOT EXISTS guarantor_phone VARCHAR(40);

-- ٣. محافظ وشرائح شحن الاتصالات والعمليات الفورية
CREATE TABLE IF NOT EXISTS telecom_operators (
    id                 UUID NOT NULL DEFAULT gen_random_uuid(),
    account_id         UUID NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    name               VARCHAR(140) NOT NULL,
    currency           VARCHAR(3) NOT NULL CHECK (currency IN ('YER','SAR','USD')),
    balance            NUMERIC(16,2) NOT NULL DEFAULT 0,
    default_margin_pct NUMERIC(6,2) NOT NULL DEFAULT 3,
    low_alert          NUMERIC(16,2) NOT NULL DEFAULT 0,
    created_at         TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (account_id, id)
);

CREATE TABLE IF NOT EXISTS telecom_transactions (
    id             UUID NOT NULL DEFAULT gen_random_uuid(),
    account_id     UUID NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    tx_no          VARCHAR(40) NOT NULL,
    operator_name  VARCHAR(140) NOT NULL,
    service_kind   VARCHAR(120) NOT NULL,
    target_phone   VARCHAR(40),
    stock_deducted NUMERIC(16,2) NOT NULL DEFAULT 0,
    sale_amount    NUMERIC(16,2) NOT NULL DEFAULT 0,
    net_profit     NUMERIC(16,2) NOT NULL DEFAULT 0,
    currency       VARCHAR(3) NOT NULL CHECK (currency IN ('YER','SAR','USD')),
    created_at     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (account_id, id)
);

-- ٤. أوامر تفكيك الأجهزة التالفة إلى قطع غيار خلع أصلية
CREATE TABLE IF NOT EXISTS device_harvests (
    id                 UUID NOT NULL DEFAULT gen_random_uuid(),
    account_id         UUID NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    harvest_no         VARCHAR(40) NOT NULL,
    source_device_name VARCHAR(180) NOT NULL,
    source_imei        VARCHAR(40),
    source_cost        NUMERIC(16,2) NOT NULL DEFAULT 0,
    currency           VARCHAR(3) NOT NULL CHECK (currency IN ('YER','SAR','USD')),
    compatible_model   VARCHAR(140),
    parts_json         JSONB NOT NULL DEFAULT '[]'::jsonb,
    notes              VARCHAR(400),
    created_at         TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (account_id, id)
);

-- ٥. الصيانة الخارجية بالباطن مع الورش الشريكة
CREATE TABLE IF NOT EXISTS outsourced_repairs (
    id             UUID NOT NULL DEFAULT gen_random_uuid(),
    account_id     UUID NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    out_no         VARCHAR(40) NOT NULL,
    ticket_no      VARCHAR(40) NOT NULL,
    device_model   VARCHAR(160) NOT NULL,
    lab_name       VARCHAR(150) NOT NULL,
    customer_price NUMERIC(16,2) NOT NULL DEFAULT 0,
    lab_cost       NUMERIC(16,2) NOT NULL DEFAULT 0,
    currency       VARCHAR(3) NOT NULL CHECK (currency IN ('YER','SAR','USD')),
    qc_passed      BOOLEAN NOT NULL DEFAULT FALSE,
    status         VARCHAR(60) NOT NULL DEFAULT 'sent',
    sent_date      DATE NOT NULL DEFAULT CURRENT_DATE,
    returned_date  DATE,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (account_id, id)
);

-- ٦. عُهدة معدات الورشة واشتراكات بوكسات السوفتوير
CREATE TABLE IF NOT EXISTS workshop_assets (
    id                 UUID NOT NULL DEFAULT gen_random_uuid(),
    account_id         UUID NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    asset_no           VARCHAR(40) NOT NULL,
    asset_kind         VARCHAR(30) NOT NULL CHECK (asset_kind IN ('tool','license')),
    name               VARCHAR(160) NOT NULL,
    serial_or_user     VARCHAR(120),
    custodian          VARCHAR(140),
    cost               NUMERIC(16,2) NOT NULL DEFAULT 0,
    accumulated_dep    NUMERIC(16,2) NOT NULL DEFAULT 0,
    currency           VARCHAR(3) NOT NULL CHECK (currency IN ('YER','SAR','USD')),
    expiry_date        DATE,
    useful_life_months INTEGER NOT NULL DEFAULT 0,
    status             VARCHAR(40) NOT NULL DEFAULT 'active',
    created_at         TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (account_id, id)
);

-- ٧. رحلات المندوب الميداني وتحصيل الجملة (Van-Sales)
CREATE TABLE IF NOT EXISTS van_sales_trips (
    id               UUID NOT NULL DEFAULT gen_random_uuid(),
    account_id       UUID NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    trip_no          VARCHAR(40) NOT NULL,
    rep_name         VARCHAR(140) NOT NULL,
    route_name       VARCHAR(160),
    loaded_json      JSONB NOT NULL DEFAULT '[]'::jsonb,
    collections_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    status           VARCHAR(60) NOT NULL DEFAULT 'active',
    created_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    closed_at        TIMESTAMPTZ,
    PRIMARY KEY (account_id, id)
);

DO $$
BEGIN
  IF to_regclass('public.account_snapshots') IS NOT NULL THEN
    ALTER TABLE account_snapshots ALTER COLUMN app_version SET DEFAULT '15.0.0';
  END IF;
END $$;
