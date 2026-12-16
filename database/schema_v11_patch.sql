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
