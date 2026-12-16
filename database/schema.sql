-- =====================================================================
-- منصة إدارة متاجر وصيانة هواتف — ERP v17.0.0 (عامة لأي نشاط)
-- مخطط PostgreSQL متعدد الحسابات: كل نشاط (account) معزول تماماً عن
-- غيره، وكل جدول تشغيلي مرتبط بـ account_id مع مفاتيح مركبة تمنع
-- الإشارة إلى سجلات حساب آخر.
--
-- - بداية فارغة: لا بيانات جاهزة ولا تجريبية ولا منتجات ولا أسعار.
--   شجرة الحسابات والمستودع الرئيسي يُنشآن لكل حساب عند التسجيل
--   من الخادم (تسميات فقط وأرصدة صفر)، وليسا مزروعين هنا.
-- - العملات YER / SAR / USD منفصلة تماماً ولا تُجمع في رقم واحد.
--   كل مستند وكل قيد يومية بعملة واحدة، وسطور القيد تحمل عملة
--   القيد نفسها بمفتاح مركب يمنع خلط العملات داخل القيد الواحد.
-- - فواتير محل عادية دون أي ضريبة مضافة، ولا أي رقم ضريبي مفروض:
--   الرقم الضريبي في عقود الشركات حقل اختياري يدخله المستخدم بنفسه
--   إن أراد، ويبقى فارغاً افتراضياً.
-- - إضافات v5: عقود شركات B2B (contracts) وأجهزة أسطولها
--   (contract_devices) وفواتير عقود مرتبطة محاسبياً
--   (contract_invoices)، وإشعارات دائن مرقمة على مرتجعات البيع
--   تعكس الإيراد والتكلفة وتعيد IMEI للمخزون دون أي ضريبة.
-- - كلمات السر لا تُحفظ إلا مجزأة (password_hash بصيغة scrypt مع ملح).
-- =====================================================================

CREATE EXTENSION IF NOT EXISTS "pgcrypto";

-- تسلسلات ترقيم المستندات (الرقم فريد داخل كل حساب)
CREATE SEQUENCE IF NOT EXISTS invoice_number_seq START 1;
CREATE SEQUENCE IF NOT EXISTS purchase_number_seq START 1;
CREATE SEQUENCE IF NOT EXISTS repair_ticket_number_seq START 1;
CREATE SEQUENCE IF NOT EXISTS journal_entry_number_seq START 1;
CREATE SEQUENCE IF NOT EXISTS sale_return_number_seq START 1;
CREATE SEQUENCE IF NOT EXISTS contract_number_seq START 1;
CREATE SEQUENCE IF NOT EXISTS credit_note_number_seq START 1;

-- ---------------------------------------------------------------------
-- الحسابات (الأنشطة) والمستخدمون والجلسات
-- ---------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS accounts (
    id            UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    business_name VARCHAR(200) NOT NULL,
    business_type VARCHAR(60),
    phone         VARCHAR(30),
    address       VARCHAR(300),
    is_active     BOOLEAN NOT NULL DEFAULT TRUE,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS users (
    id            UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    account_id    UUID NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    name          VARCHAR(150) NOT NULL,
    email         VARCHAR(200) NOT NULL,
    -- تجزئة scrypt فقط بصيغة: scrypt$N$r$p$<salt_b64>$<hash_b64>
    password_hash TEXT NOT NULL,
    role          VARCHAR(15) NOT NULL DEFAULT 'owner'
                  CHECK (role IN ('owner','staff')),
    is_active     BOOLEAN NOT NULL DEFAULT TRUE,
    last_login_at TIMESTAMPTZ,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_users_account_id UNIQUE (account_id, id)
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_users_email_lower ON users (LOWER(email));
CREATE INDEX IF NOT EXISTS idx_users_account ON users(account_id);

-- جلسات: يُحفظ تجزئة الرمز فقط (SHA-256)، لا الرمز نفسه
CREATE TABLE IF NOT EXISTS sessions (
    id         UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    account_id UUID NOT NULL,
    user_id    UUID NOT NULL,
    token_hash VARCHAR(64) NOT NULL UNIQUE,
    expires_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT fk_sessions_user FOREIGN KEY (account_id, user_id)
        REFERENCES users(account_id, id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(account_id, user_id);
CREATE INDEX IF NOT EXISTS idx_sessions_expires ON sessions(expires_at);

-- ---------------------------------------------------------------------
-- الإعدادات لكل حساب — مفتاح/قيمة
-- ---------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS settings (
    account_id UUID NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    key        VARCHAR(80) NOT NULL,
    value      TEXT NOT NULL DEFAULT '',
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (account_id, key)
);

-- ---------------------------------------------------------------------
-- شجرة الحسابات المحاسبية لكل نشاط (تسميات فقط، أرصدة افتتاحية صفر)
-- ---------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS chart_accounts (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    account_id      UUID NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    code            VARCHAR(20) NOT NULL,
    name            VARCHAR(150) NOT NULL,
    account_type    VARCHAR(20) NOT NULL
                    CHECK (account_type IN ('asset','liability','equity','revenue','expense')),
    parent_code     VARCHAR(20),
    currency        VARCHAR(3) CHECK (currency IS NULL OR currency IN ('YER','SAR','USD')),
    opening_balance NUMERIC(16,2) NOT NULL DEFAULT 0 CHECK (opening_balance >= 0),
    is_active       BOOLEAN NOT NULL DEFAULT TRUE,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_chart_account_code UNIQUE (account_id, code),
    CONSTRAINT fk_chart_parent FOREIGN KEY (account_id, parent_code)
        REFERENCES chart_accounts(account_id, code) ON DELETE SET NULL (parent_code)
);
CREATE INDEX IF NOT EXISTS idx_chart_account ON chart_accounts(account_id);

-- ---------------------------------------------------------------------
-- المستودعات
-- ---------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS warehouses (
    id         UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    account_id UUID NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    code       VARCHAR(30) NOT NULL,
    name       VARCHAR(120) NOT NULL,
    location   VARCHAR(200),
    is_main    BOOLEAN NOT NULL DEFAULT FALSE,
    is_active  BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_warehouses_account_id UNIQUE (account_id, id),
    CONSTRAINT uq_warehouses_code UNIQUE (account_id, code)
);
CREATE INDEX IF NOT EXISTS idx_warehouses_account ON warehouses(account_id);

-- ---------------------------------------------------------------------
-- العملاء والموردون (يُدخلهم المستخدم، لا بيانات جاهزة)
-- ---------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS customers (
    id         UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    account_id UUID NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    name       VARCHAR(150) NOT NULL,
    phone      VARCHAR(30),
    address    VARCHAR(300),
    notes      TEXT,
    is_active  BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_customers_account_id UNIQUE (account_id, id)
);
CREATE INDEX IF NOT EXISTS idx_customers_account ON customers(account_id, name);

CREATE TABLE IF NOT EXISTS suppliers (
    id         UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    account_id UUID NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    name       VARCHAR(150) NOT NULL,
    phone      VARCHAR(30),
    address    VARCHAR(300),
    notes      TEXT,
    is_active  BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_suppliers_account_id UNIQUE (account_id, id)
);
CREATE INDEX IF NOT EXISTS idx_suppliers_account ON suppliers(account_id, name);

-- ---------------------------------------------------------------------
-- المنتجات: تتبع بالكمية أو برقم IMEI أو خدمة بلا مخزون.
-- السعر والتكلفة يدخلهما المستخدم (قابلة للترك فارغة حتى تُدخل).
-- ---------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS products (
    id            UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    account_id    UUID NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    sku           VARCHAR(60),
    name          VARCHAR(200) NOT NULL,
    category      VARCHAR(80),
    tracking_type VARCHAR(10) NOT NULL DEFAULT 'qty'
                  CHECK (tracking_type IN ('qty','imei','service')),
    currency      VARCHAR(3) NOT NULL DEFAULT 'YER'
                  CHECK (currency IN ('YER','SAR','USD')),
    sale_price    NUMERIC(16,2) CHECK (sale_price IS NULL OR sale_price >= 0),
    cost_price    NUMERIC(16,2) CHECK (cost_price IS NULL OR cost_price >= 0),
    qty_on_hand   INTEGER NOT NULL DEFAULT 0 CHECK (qty_on_hand >= 0),
    warehouse_id  UUID,
    notes         TEXT,
    is_active     BOOLEAN NOT NULL DEFAULT TRUE,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_products_account_id UNIQUE (account_id, id),
    CONSTRAINT uq_products_sku UNIQUE (account_id, sku),
    CONSTRAINT fk_products_warehouse FOREIGN KEY (account_id, warehouse_id)
        REFERENCES warehouses(account_id, id) ON DELETE SET NULL (warehouse_id)
);
CREATE INDEX IF NOT EXISTS idx_products_account ON products(account_id, name);
CREATE INDEX IF NOT EXISTS idx_products_warehouse ON products(account_id, warehouse_id);

-- أجهزة مفردة برقم IMEI فريد داخل الحساب
CREATE TABLE IF NOT EXISTS product_imeis (
    id           UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    account_id   UUID NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    product_id   UUID NOT NULL,
    imei         VARCHAR(30) NOT NULL,
    status       VARCHAR(15) NOT NULL DEFAULT 'in_stock'
                 CHECK (status IN ('in_stock','reserved','sold','damaged','returned')),
    warehouse_id UUID,
    currency     VARCHAR(3) NOT NULL DEFAULT 'YER'
                 CHECK (currency IN ('YER','SAR','USD')),
    cost         NUMERIC(16,2) CHECK (cost IS NULL OR cost >= 0),
    notes        TEXT,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_imeis_account_id UNIQUE (account_id, id),
    CONSTRAINT uq_imeis_imei UNIQUE (account_id, imei),
    CONSTRAINT fk_imeis_product FOREIGN KEY (account_id, product_id)
        REFERENCES products(account_id, id) ON DELETE RESTRICT,
    CONSTRAINT fk_imeis_warehouse FOREIGN KEY (account_id, warehouse_id)
        REFERENCES warehouses(account_id, id) ON DELETE SET NULL (warehouse_id)
);
CREATE INDEX IF NOT EXISTS idx_imeis_product ON product_imeis(account_id, product_id);
CREATE INDEX IF NOT EXISTS idx_imeis_status ON product_imeis(account_id, status);

-- ---------------------------------------------------------------------
-- الفواتير (بيع POS أو تسليم صيانة) — فاتورة محل عادية دون ضريبة.
-- كل فاتورة بعملة واحدة فقط.
-- ---------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS invoices (
    id            UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    account_id    UUID NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    invoice_no    VARCHAR(30) NOT NULL
                  DEFAULT ('INV-' || LPAD(nextval('invoice_number_seq')::text, 6, '0')),
    kind          VARCHAR(10) NOT NULL CHECK (kind IN ('sale','repair','contract')),
    customer_id   UUID,
    customer_name VARCHAR(150),
    currency      VARCHAR(3) NOT NULL DEFAULT 'YER'
                  CHECK (currency IN ('YER','SAR','USD')),
    subtotal      NUMERIC(16,2) NOT NULL DEFAULT 0 CHECK (subtotal >= 0),
    discount      NUMERIC(16,2) NOT NULL DEFAULT 0 CHECK (discount >= 0),
    total         NUMERIC(16,2) NOT NULL DEFAULT 0 CHECK (total >= 0),
    paid_amount   NUMERIC(16,2) NOT NULL DEFAULT 0 CHECK (paid_amount >= 0),
    remaining     NUMERIC(16,2) GENERATED ALWAYS AS (total - paid_amount) STORED,
    status        VARCHAR(20) NOT NULL DEFAULT 'issued'
                  CHECK (status IN ('issued','paid','partial','cancelled',
                                    'partially_returned','returned')),
    source_ref    VARCHAR(60),
    notes         TEXT,
    issued_at     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    created_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_invoices_account_id UNIQUE (account_id, id),
    CONSTRAINT uq_invoices_no UNIQUE (account_id, invoice_no),
    CONSTRAINT fk_invoices_customer FOREIGN KEY (account_id, customer_id)
        REFERENCES customers(account_id, id) ON DELETE SET NULL (customer_id),
    CONSTRAINT chk_invoice_discount CHECK (discount <= subtotal),
    CONSTRAINT chk_invoice_paid CHECK (paid_amount <= total)
);
CREATE INDEX IF NOT EXISTS idx_invoices_account ON invoices(account_id, issued_at DESC);
CREATE INDEX IF NOT EXISTS idx_invoices_customer ON invoices(account_id, customer_id);

CREATE TABLE IF NOT EXISTS invoice_items (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    account_id  UUID NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    invoice_id  UUID NOT NULL,
    product_id  UUID,
    description VARCHAR(250) NOT NULL,
    imei        VARCHAR(30),
    qty         INTEGER NOT NULL DEFAULT 1 CHECK (qty > 0),
    unit_price  NUMERIC(16,2) NOT NULL DEFAULT 0 CHECK (unit_price >= 0),
    unit_cost   NUMERIC(16,2) CHECK (unit_cost IS NULL OR unit_cost >= 0),
    line_total  NUMERIC(16,2) GENERATED ALWAYS AS (qty * unit_price) STORED,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_invoice_items_account_id UNIQUE (account_id, id),
    CONSTRAINT fk_invoice_items_invoice FOREIGN KEY (account_id, invoice_id)
        REFERENCES invoices(account_id, id) ON DELETE CASCADE,
    CONSTRAINT fk_invoice_items_product FOREIGN KEY (account_id, product_id)
        REFERENCES products(account_id, id) ON DELETE SET NULL (product_id)
);
CREATE INDEX IF NOT EXISTS idx_invoice_items_inv ON invoice_items(account_id, invoice_id);

-- ---------------------------------------------------------------------
-- مرتجعات البيع: مرتبطة بفاتورة بيع أصلية وبعملتها نفسها.
-- refund_amount ما رُدّ نقداً للعميل، والباقي يُخفّض من دينه إن وجد.
-- ---------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS sale_returns (
    id            UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    account_id    UUID NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    return_no     VARCHAR(30) NOT NULL
                  DEFAULT ('RET-' || LPAD(nextval('sale_return_number_seq')::text, 6, '0')),
    -- إشعار دائن مرقم لكل مرتجع (دون أي ضريبة) وروابط قيوده العكسية
    credit_note_no VARCHAR(30) NOT NULL
                  DEFAULT ('CN-' || LPAD(nextval('credit_note_number_seq')::text, 6, '0')),
    journal_entry_id      UUID,
    cost_journal_entry_id UUID,
    invoice_id    UUID NOT NULL,
    customer_id   UUID,
    customer_name VARCHAR(150),
    currency      VARCHAR(3) NOT NULL DEFAULT 'YER'
                  CHECK (currency IN ('YER','SAR','USD')),
    total         NUMERIC(16,2) NOT NULL DEFAULT 0 CHECK (total >= 0),
    refund_amount NUMERIC(16,2) NOT NULL DEFAULT 0 CHECK (refund_amount >= 0),
    status        VARCHAR(15) NOT NULL DEFAULT 'completed'
                  CHECK (status IN ('completed','cancelled')),
    reason        TEXT,
    notes         TEXT,
    returned_at   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    created_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_sale_returns_account_id UNIQUE (account_id, id),
    CONSTRAINT uq_sale_returns_no UNIQUE (account_id, return_no),
    CONSTRAINT uq_sale_returns_credit_note UNIQUE (account_id, credit_note_no),
    CONSTRAINT fk_sale_returns_invoice FOREIGN KEY (account_id, invoice_id)
        REFERENCES invoices(account_id, id) ON DELETE RESTRICT,
    CONSTRAINT fk_sale_returns_customer FOREIGN KEY (account_id, customer_id)
        REFERENCES customers(account_id, id) ON DELETE SET NULL (customer_id),
    CONSTRAINT chk_return_refund CHECK (refund_amount <= total)
);
CREATE INDEX IF NOT EXISTS idx_sale_returns_account ON sale_returns(account_id, returned_at DESC);
CREATE INDEX IF NOT EXISTS idx_sale_returns_invoice ON sale_returns(account_id, invoice_id);

CREATE TABLE IF NOT EXISTS sale_return_items (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    account_id      UUID NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    return_id       UUID NOT NULL,
    invoice_item_id UUID,
    product_id      UUID,
    description     VARCHAR(250) NOT NULL,
    imei            VARCHAR(30),
    qty             INTEGER NOT NULL DEFAULT 1 CHECK (qty > 0),
    unit_price      NUMERIC(16,2) NOT NULL DEFAULT 0 CHECK (unit_price >= 0),
    unit_cost       NUMERIC(16,2) CHECK (unit_cost IS NULL OR unit_cost >= 0),
    restocked       BOOLEAN NOT NULL DEFAULT TRUE,
    line_total      NUMERIC(16,2) GENERATED ALWAYS AS (qty * unit_price) STORED,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT fk_return_items_return FOREIGN KEY (account_id, return_id)
        REFERENCES sale_returns(account_id, id) ON DELETE CASCADE,
    CONSTRAINT fk_return_items_invoice_item FOREIGN KEY (account_id, invoice_item_id)
        REFERENCES invoice_items(account_id, id) ON DELETE SET NULL (invoice_item_id),
    CONSTRAINT fk_return_items_product FOREIGN KEY (account_id, product_id)
        REFERENCES products(account_id, id) ON DELETE SET NULL (product_id)
);
CREATE INDEX IF NOT EXISTS idx_return_items_return ON sale_return_items(account_id, return_id);

-- عملة المرتجع يجب أن تطابق عملة فاتورته الأصلية
CREATE OR REPLACE FUNCTION check_sale_return_currency() RETURNS trigger AS $$
DECLARE v_currency VARCHAR(3);
BEGIN
    SELECT currency INTO v_currency FROM invoices
     WHERE account_id = NEW.account_id AND id = NEW.invoice_id;
    IF v_currency IS NOT NULL AND v_currency <> NEW.currency THEN
        RAISE EXCEPTION 'عملة المرتجع % تختلف عن عملة الفاتورة %: العملات لا تُخلط',
            NEW.currency, v_currency USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_sale_returns_currency ON sale_returns;
CREATE TRIGGER trg_sale_returns_currency
    BEFORE INSERT OR UPDATE OF currency, invoice_id ON sale_returns
    FOR EACH ROW EXECUTE FUNCTION check_sale_return_currency();

-- ---------------------------------------------------------------------
-- تذاكر الصيانة: حالات كاملة وضمان ومطالبة ضمان مرتبطة بالتذكرة الأصلية
-- ---------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS repair_tickets (
    id                 UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    account_id         UUID NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    ticket_no          VARCHAR(30) NOT NULL
                       DEFAULT ('REP-' || LPAD(nextval('repair_ticket_number_seq')::text, 6, '0')),
    customer_id        UUID,
    customer_name      VARCHAR(150) NOT NULL,
    customer_phone     VARCHAR(30),
    device_model       VARCHAR(150) NOT NULL,
    imei_or_serial     VARCHAR(40),
    problem            TEXT,
    diagnosis          TEXT,
    status             VARCHAR(25) NOT NULL DEFAULT 'received'
                       CHECK (status IN ('received','diagnosing','awaiting_approval',
                                         'approved','rejected','awaiting_parts',
                                         'in_repair','quality_check','ready',
                                         'delivered','returned_unrepaired','cancelled')),
    currency           VARCHAR(3) NOT NULL DEFAULT 'YER'
                       CHECK (currency IN ('YER','SAR','USD')),
    estimated_cost     NUMERIC(16,2) CHECK (estimated_cost IS NULL OR estimated_cost >= 0),
    labor_fee          NUMERIC(16,2) NOT NULL DEFAULT 0 CHECK (labor_fee >= 0),
    discount           NUMERIC(16,2) NOT NULL DEFAULT 0 CHECK (discount >= 0),
    approved_at        TIMESTAMPTZ,
    approved_note      TEXT,
    delivered_at       TIMESTAMPTZ,
    invoice_id         UUID,
    technician_name    VARCHAR(120),
    -- الضمان: عدد الأيام يحدده النشاط، وتاريخ الانتهاء يُحسب عند التسليم
    warranty_days      INTEGER NOT NULL DEFAULT 0 CHECK (warranty_days >= 0),
    warranty_until     DATE,
    warranty_notes     TEXT,
    is_warranty_claim  BOOLEAN NOT NULL DEFAULT FALSE,
    original_ticket_id UUID,
    notes              TEXT,
    created_at         TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at         TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_tickets_account_id UNIQUE (account_id, id),
    CONSTRAINT uq_tickets_no UNIQUE (account_id, ticket_no),
    CONSTRAINT fk_tickets_customer FOREIGN KEY (account_id, customer_id)
        REFERENCES customers(account_id, id) ON DELETE SET NULL (customer_id),
    CONSTRAINT fk_tickets_invoice FOREIGN KEY (account_id, invoice_id)
        REFERENCES invoices(account_id, id) ON DELETE SET NULL (invoice_id),
    CONSTRAINT fk_tickets_original FOREIGN KEY (account_id, original_ticket_id)
        REFERENCES repair_tickets(account_id, id) ON DELETE SET NULL (original_ticket_id),
    CONSTRAINT chk_ticket_warranty_claim CHECK (
        NOT is_warranty_claim OR original_ticket_id IS NOT NULL
    )
);
CREATE INDEX IF NOT EXISTS idx_tickets_account_status ON repair_tickets(account_id, status);
CREATE INDEX IF NOT EXISTS idx_tickets_customer ON repair_tickets(account_id, customer_id);
CREATE INDEX IF NOT EXISTS idx_tickets_warranty ON repair_tickets(account_id, warranty_until);

CREATE TABLE IF NOT EXISTS repair_payments (
    id         UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    account_id UUID NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    ticket_id  UUID NOT NULL,
    amount     NUMERIC(16,2) NOT NULL CHECK (amount > 0),
    currency   VARCHAR(3) NOT NULL DEFAULT 'YER'
               CHECK (currency IN ('YER','SAR','USD')),
    method     VARCHAR(30) NOT NULL DEFAULT 'cash'
               CHECK (method IN ('cash','transfer','wallet','other')),
    notes      TEXT,
    paid_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT fk_repair_payments_ticket FOREIGN KEY (account_id, ticket_id)
        REFERENCES repair_tickets(account_id, id) ON DELETE RESTRICT
);
CREATE INDEX IF NOT EXISTS idx_repair_payments_t ON repair_payments(account_id, ticket_id);

CREATE TABLE IF NOT EXISTS repair_parts (
    id         UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    account_id UUID NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    ticket_id  UUID NOT NULL,
    product_id UUID,
    name       VARCHAR(200) NOT NULL,
    qty        INTEGER NOT NULL DEFAULT 1 CHECK (qty > 0),
    unit_cost  NUMERIC(16,2) NOT NULL DEFAULT 0 CHECK (unit_cost >= 0),
    unit_price NUMERIC(16,2) NOT NULL DEFAULT 0 CHECK (unit_price >= 0),
    currency   VARCHAR(3) NOT NULL DEFAULT 'YER'
               CHECK (currency IN ('YER','SAR','USD')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT fk_repair_parts_ticket FOREIGN KEY (account_id, ticket_id)
        REFERENCES repair_tickets(account_id, id) ON DELETE RESTRICT,
    CONSTRAINT fk_repair_parts_product FOREIGN KEY (account_id, product_id)
        REFERENCES products(account_id, id) ON DELETE SET NULL (product_id)
);
CREATE INDEX IF NOT EXISTS idx_repair_parts_t ON repair_parts(account_id, ticket_id);

-- ---------------------------------------------------------------------
-- المشتريات وبنودها (كل عملية شراء بعملة واحدة)
-- ---------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS purchases (
    id            UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    account_id    UUID NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    purchase_no   VARCHAR(30) NOT NULL
                  DEFAULT ('PUR-' || LPAD(nextval('purchase_number_seq')::text, 6, '0')),
    supplier_id   UUID,
    supplier_name VARCHAR(150),
    currency      VARCHAR(3) NOT NULL DEFAULT 'YER'
                  CHECK (currency IN ('YER','SAR','USD')),
    total         NUMERIC(16,2) NOT NULL DEFAULT 0 CHECK (total >= 0),
    paid_amount   NUMERIC(16,2) NOT NULL DEFAULT 0 CHECK (paid_amount >= 0),
    remaining     NUMERIC(16,2) GENERATED ALWAYS AS (total - paid_amount) STORED,
    status        VARCHAR(15) NOT NULL DEFAULT 'received'
                  CHECK (status IN ('received','paid','partial','cancelled')),
    notes         TEXT,
    purchased_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    created_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_purchases_account_id UNIQUE (account_id, id),
    CONSTRAINT uq_purchases_no UNIQUE (account_id, purchase_no),
    CONSTRAINT fk_purchases_supplier FOREIGN KEY (account_id, supplier_id)
        REFERENCES suppliers(account_id, id) ON DELETE SET NULL (supplier_id),
    CONSTRAINT chk_purchase_paid CHECK (paid_amount <= total)
);
CREATE INDEX IF NOT EXISTS idx_purchases_account ON purchases(account_id, purchased_at DESC);
CREATE INDEX IF NOT EXISTS idx_purchases_supplier ON purchases(account_id, supplier_id);

CREATE TABLE IF NOT EXISTS purchase_items (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    account_id  UUID NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    purchase_id UUID NOT NULL,
    product_id  UUID,
    description VARCHAR(250) NOT NULL,
    imei        VARCHAR(30),
    qty         INTEGER NOT NULL DEFAULT 1 CHECK (qty > 0),
    unit_cost   NUMERIC(16,2) NOT NULL DEFAULT 0 CHECK (unit_cost >= 0),
    line_total  NUMERIC(16,2) GENERATED ALWAYS AS (qty * unit_cost) STORED,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT fk_purchase_items_purchase FOREIGN KEY (account_id, purchase_id)
        REFERENCES purchases(account_id, id) ON DELETE CASCADE,
    CONSTRAINT fk_purchase_items_product FOREIGN KEY (account_id, product_id)
        REFERENCES products(account_id, id) ON DELETE SET NULL (product_id)
);
CREATE INDEX IF NOT EXISTS idx_purchase_items_p ON purchase_items(account_id, purchase_id);

-- ---------------------------------------------------------------------
-- الحركات النقدية (دخل/مصروف/قبض/دفع/رد مرتجع) — لكل حركة عملتها
-- ---------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS transactions (
    id           UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    account_id   UUID NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    type         VARCHAR(15) NOT NULL
                 CHECK (type IN ('income','expense','receipt','payment','refund')),
    amount       NUMERIC(16,2) NOT NULL CHECK (amount > 0),
    currency     VARCHAR(3) NOT NULL DEFAULT 'YER'
                 CHECK (currency IN ('YER','SAR','USD')),
    account_code VARCHAR(20),
    category     VARCHAR(100),
    party_name   VARCHAR(150),
    method       VARCHAR(30) NOT NULL DEFAULT 'cash'
                 CHECK (method IN ('cash','transfer','wallet','other')),
    ref_type     VARCHAR(30),
    ref_id       UUID,
    notes        TEXT,
    occurred_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    created_at   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT fk_transactions_chart FOREIGN KEY (account_id, account_code)
        REFERENCES chart_accounts(account_id, code) ON DELETE SET NULL (account_code)
);
CREATE INDEX IF NOT EXISTS idx_transactions_account ON transactions(account_id, occurred_at DESC);
CREATE INDEX IF NOT EXISTS idx_transactions_cur ON transactions(account_id, currency);

-- ---------------------------------------------------------------------
-- الديون: على عميل أو لمورد، بعملة واحدة، والمتبقي محسوب تلقائياً
-- ---------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS debts (
    id            UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    account_id    UUID NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    party_type    VARCHAR(10) NOT NULL CHECK (party_type IN ('customer','supplier')),
    customer_id   UUID,
    supplier_id   UUID,
    party_name    VARCHAR(150),
    currency      VARCHAR(3) NOT NULL DEFAULT 'YER'
                  CHECK (currency IN ('YER','SAR','USD')),
    amount        NUMERIC(16,2) NOT NULL CHECK (amount > 0),
    paid_amount   NUMERIC(16,2) NOT NULL DEFAULT 0 CHECK (paid_amount >= 0),
    remaining     NUMERIC(16,2) GENERATED ALWAYS AS (amount - paid_amount) STORED,
    status        VARCHAR(15) NOT NULL DEFAULT 'open'
                  CHECK (status IN ('open','partial','settled','cancelled')),
    ref_type      VARCHAR(30),
    ref_id        UUID,
    due_date      DATE,
    notes         TEXT,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT fk_debts_customer FOREIGN KEY (account_id, customer_id)
        REFERENCES customers(account_id, id) ON DELETE SET NULL (customer_id),
    CONSTRAINT fk_debts_supplier FOREIGN KEY (account_id, supplier_id)
        REFERENCES suppliers(account_id, id) ON DELETE SET NULL (supplier_id),
    CONSTRAINT chk_debt_paid CHECK (paid_amount <= amount),
    CONSTRAINT chk_debt_party CHECK (
        (party_type = 'customer' AND supplier_id IS NULL) OR
        (party_type = 'supplier' AND customer_id IS NULL)
    )
);
CREATE INDEX IF NOT EXISTS idx_debts_account_status ON debts(account_id, status, currency);

-- ---------------------------------------------------------------------
-- القيود اليومية المزدوجة: كل قيد بعملة واحدة وسطوره متوازنة.
-- سطر القيد يحمل عملته، والمفتاح المركب (account_id, journal_entry_id,
-- currency) يفرض مطابقتها لعملة القيد — فلا تُخلط عملتان في قيد واحد.
-- التوازن يُفرض بمشغّل مؤجل حتى نهاية المعاملة.
-- ---------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS journal_entries (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    account_id  UUID NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    entry_no    VARCHAR(30) NOT NULL
                DEFAULT ('JE-' || LPAD(nextval('journal_entry_number_seq')::text, 6, '0')),
    entry_date  DATE NOT NULL DEFAULT CURRENT_DATE,
    description TEXT NOT NULL,
    currency    VARCHAR(3) NOT NULL DEFAULT 'YER'
                CHECK (currency IN ('YER','SAR','USD')),
    source_type VARCHAR(30),
    source_ref  VARCHAR(60),
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_journal_entries_account_id UNIQUE (account_id, id),
    CONSTRAINT uq_journal_entries_no UNIQUE (account_id, entry_no),
    CONSTRAINT uq_journal_entries_currency UNIQUE (account_id, id, currency)
);
CREATE INDEX IF NOT EXISTS idx_journal_entries_account
    ON journal_entries(account_id, entry_date DESC, currency);

CREATE TABLE IF NOT EXISTS journal_lines (
    id               UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    account_id       UUID NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    journal_entry_id UUID NOT NULL,
    account_code     VARCHAR(20) NOT NULL,
    currency         VARCHAR(3) NOT NULL DEFAULT 'YER'
                     CHECK (currency IN ('YER','SAR','USD')),
    debit            NUMERIC(16,2) NOT NULL DEFAULT 0 CHECK (debit >= 0),
    credit           NUMERIC(16,2) NOT NULL DEFAULT 0 CHECK (credit >= 0),
    memo             TEXT,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT fk_journal_lines_entry FOREIGN KEY (account_id, journal_entry_id, currency)
        REFERENCES journal_entries(account_id, id, currency) ON DELETE CASCADE,
    CONSTRAINT fk_journal_lines_chart FOREIGN KEY (account_id, account_code)
        REFERENCES chart_accounts(account_id, code) ON DELETE RESTRICT,
    CONSTRAINT chk_line_debit_xor_credit CHECK (
        (debit > 0 AND credit = 0) OR (credit > 0 AND debit = 0)
    )
);
CREATE INDEX IF NOT EXISTS idx_journal_lines_entry ON journal_lines(account_id, journal_entry_id);
CREATE INDEX IF NOT EXISTS idx_journal_lines_acct ON journal_lines(account_id, account_code, currency);

-- إن كان لحساب الشجرة عملة محددة، يجب أن تطابق عملة سطر القيد
CREATE OR REPLACE FUNCTION check_journal_line_chart_currency() RETURNS trigger AS $$
DECLARE v_currency VARCHAR(3);
BEGIN
    SELECT currency INTO v_currency FROM chart_accounts
     WHERE account_id = NEW.account_id AND code = NEW.account_code;
    IF v_currency IS NOT NULL AND v_currency <> NEW.currency THEN
        RAISE EXCEPTION 'عملة حساب الشجرة % تختلف عن عملة سطر القيد %: العملات لا تُخلط',
            v_currency, NEW.currency USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_journal_lines_chart_currency ON journal_lines;
CREATE TRIGGER trg_journal_lines_chart_currency
    BEFORE INSERT OR UPDATE OF account_code, currency ON journal_lines
    FOR EACH ROW EXECUTE FUNCTION check_journal_line_chart_currency();

-- فرض توازن القيد: مجموع المدين = مجموع الدائن وأكبر من صفر.
CREATE OR REPLACE FUNCTION check_journal_entry_balanced() RETURNS trigger AS $$
DECLARE
    v_entry_id UUID;
    v_debit    NUMERIC(16,2);
    v_credit   NUMERIC(16,2);
BEGIN
    v_entry_id := COALESCE(NEW.journal_entry_id, OLD.journal_entry_id);
    IF NOT EXISTS (SELECT 1 FROM journal_entries WHERE id = v_entry_id) THEN
        RETURN NULL;
    END IF;
    SELECT COALESCE(SUM(debit),0), COALESCE(SUM(credit),0)
      INTO v_debit, v_credit
      FROM journal_lines WHERE journal_entry_id = v_entry_id;
    IF v_debit <> v_credit OR v_debit = 0 THEN
        RAISE EXCEPTION 'قيد يومية غير متوازن: مدين % ودائن %', v_debit, v_credit
            USING ERRCODE = 'check_violation';
    END IF;
    RETURN NULL;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_journal_lines_balanced ON journal_lines;
CREATE CONSTRAINT TRIGGER trg_journal_lines_balanced
    AFTER INSERT OR UPDATE OR DELETE ON journal_lines
    DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW EXECUTE FUNCTION check_journal_entry_balanced();

-- قيد بلا أي سطور مرفوض أيضاً عند نهاية المعاملة
CREATE OR REPLACE FUNCTION check_journal_entry_has_lines() RETURNS trigger AS $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM journal_lines WHERE journal_entry_id = NEW.id) THEN
        RAISE EXCEPTION 'قيد يومية بلا سطور: %', NEW.entry_no
            USING ERRCODE = 'check_violation';
    END IF;
    RETURN NULL;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_journal_entries_has_lines ON journal_entries;
CREATE CONSTRAINT TRIGGER trg_journal_entries_has_lines
    AFTER INSERT ON journal_entries
    DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW EXECUTE FUNCTION check_journal_entry_has_lines();


-- =====================================================================
-- إضافات v5.0.0: عقود شركات B2B وأجهزة أسطولها وفواتير عقود مرتبطة
-- محاسبياً، وروابط قيود إشعارات الدائن. كلها داخل عزل account_id
-- نفسه وبمفاتيح مركبة تمنع الإشارة إلى سجلات حساب آخر.
-- هذا القسم آمن لإعادة التشغيل على قاعدة v4 قائمة.
-- =====================================================================

-- عقد شركة (صيانة/توريد لأسطول أجهزة) — قيمة واحدة بعملة واحدة،
-- والرقم الضريبي اختياري تماماً يدخله المستخدم إن أراد (لا قيمة
-- جاهزة ولا إلزام).
CREATE TABLE IF NOT EXISTS contracts (
    id               UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    account_id       UUID NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    contract_no      VARCHAR(30) NOT NULL
                     DEFAULT ('CON-' || LPAD(nextval('contract_number_seq')::text, 6, '0')),
    customer_id      UUID,
    company_name     VARCHAR(200) NOT NULL,
    company_tax_number VARCHAR(40),
    contact_name     VARCHAR(150),
    contact_phone    VARCHAR(30),
    contact_email    VARCHAR(200),
    -- وصف الأسطول/الأجهزة المشمولة وعددها كما يدخله المستخدم
    fleet_description TEXT,
    devices_count    INTEGER NOT NULL DEFAULT 0 CHECK (devices_count >= 0),
    service_description TEXT,
    start_date       DATE NOT NULL,
    end_date         DATE NOT NULL,
    contract_value   NUMERIC(16,2) NOT NULL DEFAULT 0 CHECK (contract_value >= 0),
    currency         VARCHAR(3) NOT NULL DEFAULT 'YER'
                     CHECK (currency IN ('YER','SAR','USD')),
    billing_cycle    VARCHAR(15) NOT NULL DEFAULT 'annual'
                     CHECK (billing_cycle IN ('monthly','quarterly','semiannual','annual','one_time')),
    status           VARCHAR(15) NOT NULL DEFAULT 'draft'
                     CHECK (status IN ('draft','active','suspended','expired','completed','cancelled')),
    notes            TEXT,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_contracts_account_id UNIQUE (account_id, id),
    CONSTRAINT uq_contracts_no UNIQUE (account_id, contract_no),
    CONSTRAINT fk_contracts_customer FOREIGN KEY (account_id, customer_id)
        REFERENCES customers(account_id, id) ON DELETE SET NULL (customer_id),
    CONSTRAINT chk_contract_dates CHECK (end_date >= start_date)
);
CREATE INDEX IF NOT EXISTS idx_contracts_account_status
    ON contracts(account_id, status, end_date);

-- أجهزة أسطول العقد المفردة (اختيارية): موديل ورقم IMEI إن وجد.
-- تُستخدم أيضاً في فحص ضمان/تغطية IMEI داخل الحساب نفسه.
CREATE TABLE IF NOT EXISTS contract_devices (
    id           UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    account_id   UUID NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    contract_id  UUID NOT NULL,
    device_model VARCHAR(150) NOT NULL,
    imei         VARCHAR(30),
    status       VARCHAR(15) NOT NULL DEFAULT 'covered'
                 CHECK (status IN ('covered','removed','replaced')),
    notes        TEXT,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_contract_devices_account_id UNIQUE (account_id, id),
    CONSTRAINT fk_contract_devices_contract FOREIGN KEY (account_id, contract_id)
        REFERENCES contracts(account_id, id) ON DELETE CASCADE
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_contract_devices_imei
    ON contract_devices(account_id, contract_id, imei) WHERE imei IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_contract_devices_contract
    ON contract_devices(account_id, contract_id);
CREATE INDEX IF NOT EXISTS idx_contract_devices_imei
    ON contract_devices(account_id, imei);

-- فواتير العقد: كل فاتورة عقد هي فاتورة عادية (kind='contract')
-- مرتبطة هنا بعقدها وفترتها، وتُقيّد محاسبياً عند إصدارها من الخادم
-- (نقد/ذمم مقابل إيرادات عقود الشركات) بعملة العقد نفسها.
CREATE TABLE IF NOT EXISTS contract_invoices (
    id           UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    account_id   UUID NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    contract_id  UUID NOT NULL,
    invoice_id   UUID NOT NULL,
    period_start DATE,
    period_end   DATE,
    amount       NUMERIC(16,2) NOT NULL CHECK (amount > 0),
    currency     VARCHAR(3) NOT NULL DEFAULT 'YER'
                 CHECK (currency IN ('YER','SAR','USD')),
    notes        TEXT,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_contract_invoices_account_id UNIQUE (account_id, id),
    CONSTRAINT uq_contract_invoices_invoice UNIQUE (account_id, invoice_id),
    CONSTRAINT fk_contract_invoices_contract FOREIGN KEY (account_id, contract_id)
        REFERENCES contracts(account_id, id) ON DELETE RESTRICT,
    CONSTRAINT fk_contract_invoices_invoice FOREIGN KEY (account_id, invoice_id)
        REFERENCES invoices(account_id, id) ON DELETE RESTRICT,
    CONSTRAINT chk_contract_invoice_period CHECK (
        period_start IS NULL OR period_end IS NULL OR period_end >= period_start
    )
);
CREATE INDEX IF NOT EXISTS idx_contract_invoices_contract
    ON contract_invoices(account_id, contract_id, created_at DESC);

-- عملة فاتورة العقد يجب أن تطابق عملة عقدها
CREATE OR REPLACE FUNCTION check_contract_invoice_currency() RETURNS trigger AS $$
DECLARE v_currency VARCHAR(3);
BEGIN
    SELECT currency INTO v_currency FROM contracts
     WHERE account_id = NEW.account_id AND id = NEW.contract_id;
    IF v_currency IS NOT NULL AND v_currency <> NEW.currency THEN
        RAISE EXCEPTION 'عملة فاتورة العقد % تختلف عن عملة العقد %: العملات لا تُخلط',
            NEW.currency, v_currency USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_contract_invoices_currency ON contract_invoices;
CREATE TRIGGER trg_contract_invoices_currency
    BEFORE INSERT OR UPDATE OF currency, contract_id ON contract_invoices
    FOR EACH ROW EXECUTE FUNCTION check_contract_invoice_currency();

-- ترقية قاعدة v4 قائمة: أعمدة إشعار الدائن وروابط قيوده (بلا مساس
-- بالبيانات)، وقبول نوع فاتورة 'contract'. على قاعدة جديدة هذه
-- الخطوات بلا أثر لأن الجداول أُنشئت بها أصلاً.
ALTER TABLE sale_returns ADD COLUMN IF NOT EXISTS credit_note_no VARCHAR(30)
    DEFAULT ('CN-' || LPAD(nextval('credit_note_number_seq')::text, 6, '0'));
ALTER TABLE sale_returns ADD COLUMN IF NOT EXISTS journal_entry_id UUID;
ALTER TABLE sale_returns ADD COLUMN IF NOT EXISTS cost_journal_entry_id UUID;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint
                    WHERE conname = 'uq_sale_returns_credit_note') THEN
        ALTER TABLE sale_returns
            ADD CONSTRAINT uq_sale_returns_credit_note UNIQUE (account_id, credit_note_no);
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint
                    WHERE conname = 'fk_sale_returns_journal') THEN
        ALTER TABLE sale_returns
            ADD CONSTRAINT fk_sale_returns_journal
            FOREIGN KEY (account_id, journal_entry_id)
            REFERENCES journal_entries(account_id, id) ON DELETE SET NULL (journal_entry_id);
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint
                    WHERE conname = 'fk_sale_returns_cost_journal') THEN
        ALTER TABLE sale_returns
            ADD CONSTRAINT fk_sale_returns_cost_journal
            FOREIGN KEY (account_id, cost_journal_entry_id)
            REFERENCES journal_entries(account_id, id) ON DELETE SET NULL (cost_journal_entry_id);
    END IF;
END $$;

DO $$
DECLARE c RECORD;
BEGIN
    FOR c IN
        SELECT conname FROM pg_constraint
         WHERE conrelid = 'invoices'::regclass AND contype = 'c'
           AND pg_get_constraintdef(oid) LIKE '%kind%'
    LOOP
        EXECUTE format('ALTER TABLE invoices DROP CONSTRAINT %I', c.conname);
    END LOOP;
    ALTER TABLE invoices ADD CONSTRAINT invoices_kind_check
        CHECK (kind IN ('sale','repair','contract'));
END $$;

-- =====================================================================
-- لا بيانات تأسيسية هنا إطلاقاً. عند تسجيل حساب جديد ينشئ الخادم
-- لذلك الحساب وحده: شجرة حسابات (تسميات، أرصدة صفر) ومستودعاً
-- رئيسياً وإعداد اسم النشاط. ما عدا ذلك يبدأ فارغاً بالكامل.
-- ملاحظة ترقية: هذا مخطط v5 لقاعدة جديدة، وقسم إضافات v5 أسفل
-- جداول القيود آمن لإعادة التشغيل على قاعدة v4 قائمة (يضيف الجداول
-- والأعمدة الجديدة فقط ولا يمس البيانات). ترحيل بيانات v3 أحادية
-- المحل يحتاج خطوة ترحيل منفصلة تُربط فيها السجلات بحساب واحد.
-- =====================================================================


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
    app_version VARCHAR(20) NOT NULL DEFAULT '8.0.0',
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


-- =====================================================================
-- ترقية مخطط PostgreSQL إلى الإصدار v8.0.0
-- فهارس الأداء لاتجاه المبيعات اليومي (7-Day Trend) وسجل الأمان
-- آمن للتشغيل فوق قاعدة v7/v6/v5 قائمة أو قاعدة جديدة دون أي بيانات جاهزة
-- =====================================================================

CREATE INDEX IF NOT EXISTS idx_invoices_account_currency_date
    ON invoices(account_id, currency, issued_at DESC)
    WHERE status <> 'cancelled';

CREATE INDEX IF NOT EXISTS idx_sessions_user_active
    ON sessions(account_id, user_id, expires_at DESC);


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


-- =====================================================================
-- ترقية مخطط PostgreSQL إلى الإصدار v11.0.0
-- تتبع مراجعات الأجهزة للمزامنة متعددة الأجهزة، واستعادة جميع محلات المالك،
-- ومناطق التوصيل، وربط ختم QR لإيصالات الصيانة والفواتير.
-- =====================================================================

-- ١. تتبع الجهاز والمراجعة في لقطات المزامنة لمنع تعارض الأجهزة المتعددة
ALTER TABLE account_snapshots ADD COLUMN IF NOT EXISTS sync_revision BIGINT NOT NULL DEFAULT 0;
ALTER TABLE account_snapshots ADD COLUMN IF NOT EXISTS last_device_id VARCHAR(64);
ALTER TABLE account_snapshots ADD COLUMN IF NOT EXISTS last_device_name VARCHAR(120);

-- ٢. سجل الأجهزة المربوطة بالحساب للمزامنة متعددة الأجهزة
CREATE TABLE IF NOT EXISTS sync_devices (
    account_id    UUID NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    device_id     VARCHAR(64) NOT NULL,
    device_name   VARCHAR(120) NOT NULL,
    app_version   VARCHAR(20) NOT NULL DEFAULT '11.0.0',
    last_sync_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (account_id, device_id)
);

-- ٣. مناطق التوصيل الجاهزة
CREATE TABLE IF NOT EXISTS delivery_zones (
    id           UUID NOT NULL DEFAULT gen_random_uuid(),
    account_id   UUID NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    name         VARCHAR(120) NOT NULL,
    default_fee  NUMERIC(16,2) NOT NULL DEFAULT 0 CHECK (default_fee >= 0),
    created_at   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (account_id, id)
);

-- ٤. ختم التحقق الرقمي لتذاكر الصيانة وفواتير البيع
ALTER TABLE repair_tickets ADD COLUMN IF NOT EXISTS qr_seal VARCHAR(32);

DO $$
BEGIN
  IF to_regclass('public.account_snapshots') IS NOT NULL THEN
    ALTER TABLE account_snapshots ALTER COLUMN app_version SET DEFAULT '11.0.0';
  END IF;
END $$;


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

-- =====================================================================
-- ترقية مخطط PostgreSQL إلى الإصدار v16.0.0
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


-- =====================================================================
-- ترقية مخطط PostgreSQL إلى الإصدار v16.0.0
-- دعم فهرسة تطبيق العملاء الموحد (customer.html) وتحديث إصدار اللقطات
-- =====================================================================

CREATE INDEX IF NOT EXISTS idx_public_portal_tokens_acc_kind
    ON public_portal_tokens(account_id, token_kind);

DO $$
BEGIN
  IF to_regclass('public.account_snapshots') IS NOT NULL THEN
    ALTER TABLE account_snapshots ALTER COLUMN app_version SET DEFAULT '16.0.0';
  END IF;
END $$;


-- =====================================================================
-- ترقية مخطط PostgreSQL إلى الإصدار v17.0.0
-- منظومة إدارة التطبيقات المركزية عبر السيرفر (Server App Management Console)
-- =====================================================================

ALTER TABLE users ADD COLUMN IF NOT EXISTS is_super_admin BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE accounts ADD COLUMN IF NOT EXISTS plan_tier VARCHAR(30) NOT NULL DEFAULT 'pro';
ALTER TABLE accounts ADD COLUMN IF NOT EXISTS max_devices INTEGER NOT NULL DEFAULT 10;
ALTER TABLE accounts ADD COLUMN IF NOT EXISTS subscription_expires_at DATE;
ALTER TABLE accounts ADD COLUMN IF NOT EXISTS admin_notes TEXT;

DO $$
BEGIN
  IF to_regclass('public.sync_devices') IS NOT NULL THEN
    ALTER TABLE sync_devices ADD COLUMN IF NOT EXISTS is_blocked BOOLEAN NOT NULL DEFAULT FALSE;
    ALTER TABLE sync_devices ADD COLUMN IF NOT EXISTS last_ip VARCHAR(64);
  END IF;
  IF to_regclass('public.public_storefronts') IS NOT NULL THEN
    ALTER TABLE public_storefronts ADD COLUMN IF NOT EXISTS is_enabled BOOLEAN NOT NULL DEFAULT TRUE;
  END IF;
  IF to_regclass('public.account_snapshots') IS NOT NULL THEN
    ALTER TABLE account_snapshots ALTER COLUMN app_version SET DEFAULT '17.0.0';
  END IF;
END $$;

CREATE TABLE IF NOT EXISTS server_admin_sessions (
    id              BIGSERIAL PRIMARY KEY,
    admin_label     VARCHAR(150) NOT NULL,
    user_id         BIGINT,
    token_hash      VARCHAR(64) NOT NULL UNIQUE,
    ip_address      VARCHAR(64),
    expires_at      TIMESTAMPTZ NOT NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_server_admin_sessions_exp ON server_admin_sessions(expires_at);

CREATE TABLE IF NOT EXISTS server_app_config (
    id              SMALLINT PRIMARY KEY DEFAULT 1 CHECK (id = 1),
    config_json     JSONB NOT NULL DEFAULT '{}'::jsonb,
    updated_by      VARCHAR(150),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

INSERT INTO server_app_config (id, config_json, updated_by)
VALUES (
    1,
    '{
      "platform_title": "منصة أبوتميم السحابية للتطبيقات",
      "support_whatsapp": "",
      "maintenance_mode": false,
      "maintenance_message": "نجري حالياً تحديثاً مجدولاً للسيرفر لتحسين الأداء — يمكنك متابعة العمل محلياً أوفلاين كالمعتاد.",
      "allow_public_registration": true,
      "default_easy_mode": true,
      "enable_voice": true,
      "enable_ai_diag": true,
      "enable_storefront": true,
      "enable_delta_sync": true,
      "merchant_banner_text": "",
      "merchant_banner_type": "info",
      "customer_ordering_open": true,
      "customer_booking_open": true,
      "customer_loyalty_open": true,
      "customer_ratings_open": true,
      "customer_promo_banner": "",
      "min_merchant_version": "15.0.0",
      "max_snapshot_mb": 8
    }'::jsonb,
    'system_boot'
) ON CONFLICT (id) DO NOTHING;

CREATE TABLE IF NOT EXISTS server_app_releases (
    id              BIGSERIAL PRIMARY KEY,
    app_target      VARCHAR(40) NOT NULL,
    version_name    VARCHAR(30) NOT NULL,
    version_code    INTEGER NOT NULL DEFAULT 1,
    download_url    TEXT NOT NULL,
    sha256_hash     VARCHAR(80),
    file_size_mb    NUMERIC(8,2),
    is_mandatory    BOOLEAN NOT NULL DEFAULT FALSE,
    is_active       BOOLEAN NOT NULL DEFAULT TRUE,
    release_notes   TEXT,
    published_by    VARCHAR(150),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_server_app_releases_target ON server_app_releases(app_target, is_active, version_code DESC);

CREATE TABLE IF NOT EXISTS server_broadcasts (
    id              BIGSERIAL PRIMARY KEY,
    target_audience VARCHAR(30) NOT NULL DEFAULT 'all',
    level           VARCHAR(20) NOT NULL DEFAULT 'info',
    title           VARCHAR(180) NOT NULL,
    body            TEXT NOT NULL,
    action_url      TEXT,
    is_active       BOOLEAN NOT NULL DEFAULT TRUE,
    expires_at      TIMESTAMPTZ,
    created_by      VARCHAR(150),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_server_broadcasts_active ON server_broadcasts(is_active, created_at DESC);

CREATE TABLE IF NOT EXISTS server_admin_logs (
    id              BIGSERIAL PRIMARY KEY,
    actor           VARCHAR(150) NOT NULL,
    action          VARCHAR(100) NOT NULL,
    target          VARCHAR(180),
    details         TEXT,
    ip_address      VARCHAR(64),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_server_admin_logs_created ON server_admin_logs(created_at DESC);
