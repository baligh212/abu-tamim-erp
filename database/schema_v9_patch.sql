-- =====================================================================
-- ترقية مخطط PostgreSQL إلى الإصدار v9.0.0
-- استرداد كلمة السر بالبريد، التتبع العام لتذاكر الصيانة، تعدد الفروع،
-- الموارد البشرية والحضور والرواتب، أوامر الشراء، ونقاط الولاء.
-- =====================================================================

-- ١. رموز استرداد كلمة السر عبر البريد الإلكتروني (مجزأة بـ SHA-256، صالحة لـ 15 دقيقة)
CREATE TABLE IF NOT EXISTS password_reset_tokens (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    account_id  UUID NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    user_id     UUID NOT NULL,
    token_hash  CHAR(64) NOT NULL UNIQUE,
    expires_at  TIMESTAMPTZ NOT NULL,
    used_at     TIMESTAMPTZ,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    FOREIGN KEY (account_id, user_id) REFERENCES users(account_id, id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_pw_reset_user ON password_reset_tokens(account_id, user_id, expires_at DESC);

-- ٢. رمز التتبع العام لتذاكر الصيانة (لفتح الرابط من واتساب دون تسجيل دخول)
ALTER TABLE repair_tickets ADD COLUMN IF NOT EXISTS public_track_token VARCHAR(80) UNIQUE;
CREATE INDEX IF NOT EXISTS idx_repair_tickets_track_token ON repair_tickets(public_track_token) WHERE public_track_token IS NOT NULL;

-- ٣. الفروع داخل الحساب الواحد
CREATE TABLE IF NOT EXISTS branches (
    id           UUID NOT NULL DEFAULT gen_random_uuid(),
    account_id   UUID NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    name         VARCHAR(150) NOT NULL,
    address      VARCHAR(300),
    phone        VARCHAR(40),
    manager_name VARCHAR(120),
    warehouse_id UUID,
    is_main      BOOLEAN NOT NULL DEFAULT FALSE,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (account_id, id)
);

-- ٤. سجل حضور الموظفين ومسيرات الرواتب وعمولات الفنيين
CREATE TABLE IF NOT EXISTS staff_attendance (
    id          UUID NOT NULL DEFAULT gen_random_uuid(),
    account_id  UUID NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    staff_name  VARCHAR(150) NOT NULL,
    work_date   DATE NOT NULL DEFAULT CURRENT_DATE,
    check_in    VARCHAR(10),
    check_out   VARCHAR(10),
    hours       NUMERIC(6,2) NOT NULL DEFAULT 0,
    status      VARCHAR(20) NOT NULL DEFAULT 'present',
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (account_id, id)
);

CREATE TABLE IF NOT EXISTS payroll_runs (
    id                UUID NOT NULL DEFAULT gen_random_uuid(),
    account_id        UUID NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    payroll_no        VARCHAR(30) NOT NULL,
    month_period      CHAR(7) NOT NULL,
    staff_name        VARCHAR(150) NOT NULL,
    currency          VARCHAR(3) NOT NULL CHECK (currency IN ('YER','SAR','USD')),
    base_salary       NUMERIC(16,2) NOT NULL DEFAULT 0,
    auto_commission   NUMERIC(16,2) NOT NULL DEFAULT 0,
    bonus             NUMERIC(16,2) NOT NULL DEFAULT 0,
    deductions        NUMERIC(16,2) NOT NULL DEFAULT 0,
    net_paid          NUMERIC(16,2) NOT NULL CHECK (net_paid > 0),
    journal_entry_id  UUID,
    paid_at           TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (account_id, id),
    UNIQUE (account_id, payroll_no)
);

-- ٥. أوامر الشراء للموردين (Purchase Orders)
CREATE TABLE IF NOT EXISTS purchase_orders (
    id            UUID NOT NULL DEFAULT gen_random_uuid(),
    account_id    UUID NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    po_no         VARCHAR(30) NOT NULL,
    supplier_id   UUID,
    supplier_name VARCHAR(150) NOT NULL,
    currency      VARCHAR(3) NOT NULL CHECK (currency IN ('YER','SAR','USD')),
    status        VARCHAR(25) NOT NULL DEFAULT 'sent' CHECK (status IN ('draft','sent','received','cancelled')),
    total         NUMERIC(16,2) NOT NULL DEFAULT 0 CHECK (total >= 0),
    items_json    JSONB NOT NULL DEFAULT '[]'::jsonb,
    notes         TEXT,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (account_id, id),
    UNIQUE (account_id, po_no)
);

-- ٦. رصيد نقاط الولاء للعملاء
ALTER TABLE customers ADD COLUMN IF NOT EXISTS loyalty_points INTEGER NOT NULL DEFAULT 0 CHECK (loyalty_points >= 0);

DO $$
BEGIN
  IF to_regclass('public.account_snapshots') IS NOT NULL THEN
    ALTER TABLE account_snapshots ALTER COLUMN app_version SET DEFAULT '9.0.0';
  END IF;
END $$;

-- =====================================================================
-- ملحق v9.0.0 (المزايا الست): شراء أجهزة مستعملة Buyback/KYC،
-- مرتجعات موردين RMA، صرافة عملات داخلية، شرائح تسعير، وتوقيع/صور
-- استلام الصيانة. (طباعة البلوتوث ESC/POS واجهة فقط، لا مخطط لها.)
-- آمن لإعادة التشغيل (IF NOT EXISTS / فحص القيود قبل إضافتها)،
-- وكل جدول مقيد بـ account_id بمفاتيح مركبة، والعملات منفصلة:
-- كل مستند وقيد بعملة واحدة، والصرافة قيدان متوازنان (واحد لكل عملة).
-- تنبيه حجم: signature_data وintake_photos_json بيانات ثنائية بصيغة
-- data URL داخل قاعدة البيانات؛ حدود الحجم أدناه إلزامية حتى لا
-- تتضخم اللقطات/النسخ. الأفضل صور مصغرة مضغوطة، ولا تُخزَّن صور
-- خام كبيرة هنا. بيانات هوية البائع (KYC) حساسة: لا تُعرض في أي
-- مسار عام، والوصول لها داخل حساب النشاط فقط.
-- =====================================================================

-- ٧. شرائح التسعير: سعر جملة وسعر فني للمنتج (بجانب sale_price
--    المفرد القائم) وتصنيف العميل. NULL في سعر الشريحة = يُستخدم
--    سعر المفرد عند البيع من الخادم إن لم يُرسل unit_price.
ALTER TABLE products ADD COLUMN IF NOT EXISTS price_wholesale NUMERIC(16,2);
ALTER TABLE products ADD COLUMN IF NOT EXISTS price_technician NUMERIC(16,2);
ALTER TABLE customers ADD COLUMN IF NOT EXISTS customer_tier VARCHAR(15) NOT NULL DEFAULT 'retail';

-- ٨. توقيع العميل وصور استلام الجهاز على تذكرة الصيانة
ALTER TABLE repair_tickets ADD COLUMN IF NOT EXISTS signature_data TEXT;
ALTER TABLE repair_tickets ADD COLUMN IF NOT EXISTS intake_photos_json JSONB NOT NULL DEFAULT '[]'::jsonb;

DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'chk_products_price_wholesale') THEN
    ALTER TABLE products ADD CONSTRAINT chk_products_price_wholesale
      CHECK (price_wholesale IS NULL OR price_wholesale >= 0);
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'chk_products_price_technician') THEN
    ALTER TABLE products ADD CONSTRAINT chk_products_price_technician
      CHECK (price_technician IS NULL OR price_technician >= 0);
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'chk_customers_customer_tier') THEN
    ALTER TABLE customers ADD CONSTRAINT chk_customers_customer_tier
      CHECK (customer_tier IN ('retail','wholesale','technician'));
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'chk_tickets_signature_size') THEN
    ALTER TABLE repair_tickets ADD CONSTRAINT chk_tickets_signature_size
      CHECK (signature_data IS NULL OR octet_length(signature_data) <= 262144);
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'chk_tickets_intake_photos') THEN
    ALTER TABLE repair_tickets ADD CONSTRAINT chk_tickets_intake_photos
      CHECK (jsonb_typeof(intake_photos_json) = 'array'
             AND octet_length(intake_photos_json::text) <= 2097152);
  END IF;
  -- مفاتيح مركبة لجداول v9 الأولى (فروع/رواتب/أوامر شراء) إن غابت
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'fk_branches_warehouse') THEN
    ALTER TABLE branches ADD CONSTRAINT fk_branches_warehouse
      FOREIGN KEY (account_id, warehouse_id)
      REFERENCES warehouses(account_id, id) ON DELETE SET NULL (warehouse_id);
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'fk_payroll_journal') THEN
    ALTER TABLE payroll_runs ADD CONSTRAINT fk_payroll_journal
      FOREIGN KEY (account_id, journal_entry_id)
      REFERENCES journal_entries(account_id, id) ON DELETE SET NULL (journal_entry_id);
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'fk_purchase_orders_supplier') THEN
    ALTER TABLE purchase_orders ADD CONSTRAINT fk_purchase_orders_supplier
      FOREIGN KEY (account_id, supplier_id)
      REFERENCES suppliers(account_id, id) ON DELETE SET NULL (supplier_id);
  END IF;
END $$;

ALTER TABLE branches ADD COLUMN IF NOT EXISTS updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW();
ALTER TABLE staff_attendance ADD COLUMN IF NOT EXISTS updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW();
ALTER TABLE payroll_runs ADD COLUMN IF NOT EXISTS updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW();
ALTER TABLE purchase_orders ADD COLUMN IF NOT EXISTS updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW();

-- ٩. عقود شراء أجهزة مستعملة من عملاء (Buyback + KYC)
CREATE SEQUENCE IF NOT EXISTS buyback_number_seq START 1;
CREATE TABLE IF NOT EXISTS buyback_contracts (
    id               UUID NOT NULL DEFAULT gen_random_uuid(),
    account_id       UUID NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    contract_no      VARCHAR(30) NOT NULL
                     DEFAULT ('BB-' || LPAD(nextval('buyback_number_seq')::text, 6, '0')),
    seller_name      VARCHAR(150) NOT NULL,
    seller_id_number VARCHAR(60) NOT NULL,
    seller_phone     VARCHAR(30),
    device_model     VARCHAR(150) NOT NULL,
    imei             VARCHAR(30) NOT NULL,
    battery_health   INTEGER CHECK (battery_health IS NULL OR battery_health BETWEEN 0 AND 100),
    inspection_json  JSONB NOT NULL DEFAULT '{}'::jsonb
                     CHECK (octet_length(inspection_json::text) <= 65536),
    inspection_notes TEXT,
    currency         VARCHAR(3) NOT NULL DEFAULT 'YER'
                     CHECK (currency IN ('YER','SAR','USD')),
    purchase_price   NUMERIC(16,2) NOT NULL CHECK (purchase_price > 0),
    refurb_cost      NUMERIC(16,2) NOT NULL DEFAULT 0 CHECK (refurb_cost >= 0),
    paid_amount      NUMERIC(16,2) NOT NULL DEFAULT 0
                     CHECK (paid_amount >= 0 AND paid_amount <= purchase_price),
    payment_method   VARCHAR(30) NOT NULL DEFAULT 'cash'
                     CHECK (payment_method IN ('cash','transfer','wallet','other')),
    product_id       UUID,
    product_imei_id  UUID,
    warehouse_id     UUID,
    status           VARCHAR(20) NOT NULL DEFAULT 'draft'
                     CHECK (status IN ('draft','purchased','in_refurb','ready_for_sale','sold','rejected','cancelled')),
    journal_entry_id UUID,
    purchased_at     TIMESTAMPTZ,
    notes            TEXT,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (account_id, id),
    UNIQUE (account_id, contract_no),
    CONSTRAINT fk_buyback_product FOREIGN KEY (account_id, product_id)
        REFERENCES products(account_id, id) ON DELETE SET NULL (product_id),
    CONSTRAINT fk_buyback_product_imei FOREIGN KEY (account_id, product_imei_id)
        REFERENCES product_imeis(account_id, id) ON DELETE SET NULL (product_imei_id),
    CONSTRAINT fk_buyback_warehouse FOREIGN KEY (account_id, warehouse_id)
        REFERENCES warehouses(account_id, id) ON DELETE SET NULL (warehouse_id),
    CONSTRAINT fk_buyback_journal FOREIGN KEY (account_id, journal_entry_id)
        REFERENCES journal_entries(account_id, id) ON DELETE SET NULL (journal_entry_id)
);
-- لا عقدان نشطان لنفس IMEI داخل الحساب (إعادة الشراء بعد البيع مسموحة)
CREATE UNIQUE INDEX IF NOT EXISTS uq_buyback_active_imei
    ON buyback_contracts(account_id, imei)
    WHERE status IN ('draft','purchased','in_refurb','ready_for_sale');
CREATE INDEX IF NOT EXISTS idx_buyback_account_status
    ON buyback_contracts(account_id, status, created_at DESC);

-- ١٠. مرتجعات موردين RMA (قطعة معيبة تُرسل للمورد ثم خصم/استبدال/رد)
CREATE SEQUENCE IF NOT EXISTS supplier_rma_number_seq START 1;
CREATE TABLE IF NOT EXISTS supplier_rma (
    id                     UUID NOT NULL DEFAULT gen_random_uuid(),
    account_id             UUID NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    rma_no                 VARCHAR(30) NOT NULL
                           DEFAULT ('RMA-' || LPAD(nextval('supplier_rma_number_seq')::text, 6, '0')),
    supplier_id            UUID,
    supplier_name          VARCHAR(150) NOT NULL,
    product_id             UUID,
    product_imei_id        UUID,
    imei                   VARCHAR(30),
    part_name              VARCHAR(200) NOT NULL,
    qty                    INTEGER NOT NULL DEFAULT 1 CHECK (qty > 0),
    unit_value             NUMERIC(16,2) NOT NULL DEFAULT 0 CHECK (unit_value >= 0),
    total_value            NUMERIC(16,2) GENERATED ALWAYS AS (qty * unit_value) STORED,
    currency               VARCHAR(3) NOT NULL DEFAULT 'YER'
                           CHECK (currency IN ('YER','SAR','USD')),
    reason                 TEXT,
    status                 VARCHAR(25) NOT NULL DEFAULT 'sent'
                           CHECK (status IN ('draft','sent','credited','replaced','refunded','rejected','cancelled')),
    resolution             VARCHAR(15) NOT NULL DEFAULT 'pending'
                           CHECK (resolution IN ('pending','credit','replacement','refund','none')),
    resolved_amount        NUMERIC(16,2) CHECK (resolved_amount IS NULL OR resolved_amount >= 0),
    replacement_product_id UUID,
    replacement_imei       VARCHAR(30),
    stock_deducted         BOOLEAN NOT NULL DEFAULT FALSE,
    journal_entry_id       UUID,
    resolution_journal_id  UUID,
    sent_at                TIMESTAMPTZ,
    resolved_at            TIMESTAMPTZ,
    notes                  TEXT,
    created_at             TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at             TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (account_id, id),
    UNIQUE (account_id, rma_no),
    CONSTRAINT fk_rma_supplier FOREIGN KEY (account_id, supplier_id)
        REFERENCES suppliers(account_id, id) ON DELETE SET NULL (supplier_id),
    CONSTRAINT fk_rma_product FOREIGN KEY (account_id, product_id)
        REFERENCES products(account_id, id) ON DELETE SET NULL (product_id),
    CONSTRAINT fk_rma_product_imei FOREIGN KEY (account_id, product_imei_id)
        REFERENCES product_imeis(account_id, id) ON DELETE SET NULL (product_imei_id),
    CONSTRAINT fk_rma_replacement_product FOREIGN KEY (account_id, replacement_product_id)
        REFERENCES products(account_id, id) ON DELETE SET NULL (replacement_product_id),
    CONSTRAINT fk_rma_journal FOREIGN KEY (account_id, journal_entry_id)
        REFERENCES journal_entries(account_id, id) ON DELETE SET NULL (journal_entry_id),
    CONSTRAINT fk_rma_resolution_journal FOREIGN KEY (account_id, resolution_journal_id)
        REFERENCES journal_entries(account_id, id) ON DELETE SET NULL (resolution_journal_id)
);
CREATE INDEX IF NOT EXISTS idx_supplier_rma_account_status
    ON supplier_rma(account_id, status, created_at DESC);

-- ١١. صرافة عملات داخلية بين حسابات الشجرة (صندوق/بنك/محفظة).
--     قيدان متوازنان منفصلان عبر حساب مقاصة (1150): قيد بعملة
--     المصدر وقيد بعملة الهدف؛ لا يُجمع مبلغا العملتين أبداً.
CREATE SEQUENCE IF NOT EXISTS currency_exchange_number_seq START 1;
CREATE TABLE IF NOT EXISTS currency_exchanges (
    id               UUID NOT NULL DEFAULT gen_random_uuid(),
    account_id       UUID NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    exchange_no      VARCHAR(30) NOT NULL
                     DEFAULT ('FX-' || LPAD(nextval('currency_exchange_number_seq')::text, 6, '0')),
    from_currency    VARCHAR(3) NOT NULL CHECK (from_currency IN ('YER','SAR','USD')),
    to_currency      VARCHAR(3) NOT NULL CHECK (to_currency IN ('YER','SAR','USD')),
    from_account_code VARCHAR(20) NOT NULL DEFAULT '1000',
    to_account_code   VARCHAR(20) NOT NULL DEFAULT '1000',
    amount_from      NUMERIC(16,2) NOT NULL CHECK (amount_from > 0),
    exchange_rate    NUMERIC(18,8) NOT NULL CHECK (exchange_rate > 0),
    amount_to        NUMERIC(16,2) NOT NULL CHECK (amount_to > 0),
    fee_amount       NUMERIC(16,2) NOT NULL DEFAULT 0 CHECK (fee_amount >= 0),
    journal_from_id  UUID,
    journal_to_id    UUID,
    notes            TEXT,
    exchanged_at     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    created_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (account_id, id),
    UNIQUE (account_id, exchange_no),
    CHECK (from_currency <> to_currency),
    CONSTRAINT fk_fx_from_account FOREIGN KEY (account_id, from_account_code)
        REFERENCES chart_accounts(account_id, code) ON DELETE RESTRICT,
    CONSTRAINT fk_fx_to_account FOREIGN KEY (account_id, to_account_code)
        REFERENCES chart_accounts(account_id, code) ON DELETE RESTRICT,
    CONSTRAINT fk_fx_journal_from FOREIGN KEY (account_id, journal_from_id)
        REFERENCES journal_entries(account_id, id) ON DELETE SET NULL (journal_from_id),
    CONSTRAINT fk_fx_journal_to FOREIGN KEY (account_id, journal_to_id)
        REFERENCES journal_entries(account_id, id) ON DELETE SET NULL (journal_to_id)
);
CREATE INDEX IF NOT EXISTS idx_currency_exchanges_account
    ON currency_exchanges(account_id, created_at DESC);
