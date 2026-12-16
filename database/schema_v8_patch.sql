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

-- إصدار لقطات المزامنة الافتراضي v8 (إن وُجد الجدول من ترقية سابقة)
DO $$
BEGIN
  IF to_regclass('public.account_snapshots') IS NOT NULL THEN
    ALTER TABLE account_snapshots ALTER COLUMN app_version SET DEFAULT '8.0.0';
  END IF;
END $$;
