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
