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
