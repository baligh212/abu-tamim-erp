/**
 * منصة إدارة متاجر وصيانة هواتف — ERP v16.1.0 (عامة لأي نشاط)
 * خادم API اختياري متعدد الحسابات (Node.js / Express + PostgreSQL).
 *
 * - حسابات متعددة معزولة: كل استعلام تشغيلي مقيد بـ account_id
 *   المأخوذ من جلسة المستخدم، ولا يُقبل من جسم الطلب أبداً.
 * - كلمات السر مجزأة بـ scrypt مع ملح عشوائي (crypto المدمجة،
 *   دون اعتماديات جديدة)، ورمز الجلسة يُحفظ مجزأً (SHA-256) فقط.
 * - لا أسرار مضمّنة: اتصال قاعدة البيانات من DATABASE_URL فقط،
 *   ولا أي مفتاح ذكاء اصطناعي في الخادم.
 * - العملات YER / SAR / USD منفصلة تماماً: كل مستند وقيد بعملة
 *   واحدة، والتقارير مجمعة لكل عملة على حدة ولا تُجمع أبداً.
 * - فواتير محل عادية دون أي ضريبة مضافة، ولا أي رقم ضريبي مفروض:
 *   الرقم الضريبي في عقود الشركات اختياري يدخله المستخدم بنفسه.
 * - إضافات v9: استرداد كلمة سر بالبريد (رمز 6 أرقام مجزأ، 15 دقيقة،
 *   إبطال الرموز السابقة والجلسات)، تتبع صيانة عام برمز، فروع/رواتب/
 *   أوامر شراء/ولاء في المخطط وCRUD، وشراء مستعمل Buyback/KYC
 *   ومرتجعات موردين RMA وصرافة عملات داخلية بمسارات ذرية وقيود
 *   متوازنة لكل عملة، وشرائح تسعير (مفرد/جملة/فني)، وتوقيع/صور
 *   استلام على التذاكر بحدود حجم. طباعة البلوتوث واجهة فقط.
 * - إضافات v6: جسر مزامنة لقطة معزول لكل حساب (/api/sync/push|pull)،
 *   إقفال صندوق Z بقيد تسوية اختياري، سجل تدقيق، وجداول تقسيط في
 *   المخطط (database/schema_v6_patch.sql لترقية قاعدة v5 قائمة).
 * - إضافات v5: عقود شركات B2B وفواتيرها المرتبطة محاسبياً، فحص
 *   ضمان/تغطية IMEI داخل سجلات الحساب نفسه فقط (ويعيد «غير موجود»
 *   بصدق إن لم يوجد)، وإشعارات دائن مرقمة على مرتجعات البيع تعكس
 *   الإيراد والتكلفة وتعيد IMEI للمخزون دون أي ضريبة.
 * - يخدم ملفات الواجهة الثابتة فقط (index.html والبيان والأيقونات)
 *   ليعمل كـ PWA عند الاستضافة؛ لا يخدم كود الخادم ولا ملفات .env.
 * - بداية فارغة: لا منتجات ولا أسعار ولا عملاء جاهزة. عند التسجيل
 *   تُنشأ للحساب الجديد شجرة حسابات (تسميات، أرصدة صفر) ومستودع
 *   رئيسي فقط.
 */
'use strict';

const express = require('express');
const cors = require('cors');
const crypto = require('crypto');
const path = require('path');
const { promisify } = require('util');
const { Pool } = require('pg');

const scryptAsync = promisify(crypto.scrypt);

const app = express();
app.disable('x-powered-by');
app.use(cors(process.env.CORS_ORIGIN ? { origin: process.env.CORS_ORIGIN } : {}));
// حد 8mb لأن لقطة مزامنة v6 تحمل حالة الحساب كاملة (مع شعار اختياري)؛
// بقية النقاط صغيرة بطبيعتها ويحميها التحقق من الحقول.
app.use(express.json({
  // ملاحظة Serverless: Vercel يرفض جسم الطلب فوق ~4.5MB قبل وصوله هنا،
  // فالحد الفعلي هناك 4.5MB مهما ضُبط؛ BODY_LIMIT للتجاوز عند الحاجة.
  limit: process.env.BODY_LIMIT || '8mb',
  verify: (req, _res, buf) => {
    if (req.originalUrl && req.originalUrl.startsWith('/api/payments/merchant/webhook')) {
      req.rawBody = buf;
    }
  },
}));

const DATABASE_URL = process.env.DATABASE_URL || '';
// على Serverless (Vercel) كل نسخة دالة تفتح تجميعتها الخاصة، لذا اتصال
// واحد لكل نسخة مع رابط Neon المجمّع (pooler)؛ محلياً تبقى 10.
// يمكن التجاوز بمتغير PG_POOL_MAX دون تعديل الكود.
const PG_POOL_MAX = Math.max(1, Number(process.env.PG_POOL_MAX) || (process.env.VERCEL ? 1 : 10));
const pool = DATABASE_URL
  ? new Pool({
    connectionString: DATABASE_URL,
    max: PG_POOL_MAX,
    idleTimeoutMillis: 30000,
    connectionTimeoutMillis: 10000,
  })
  : null;

// وعد ترحيل المخطط التلقائي (AUTO_MIGRATE): يُسند عند تحميل الوحدة قبل
// تصدير التطبيق، وأول طلب /api ينتظره حتى لا يسبق إنشاء الجداول —
// مهم خصوصاً عند الإقلاع البارد في Serverless.
let autoMigratePromise = null;
app.use('/api', (req, res, next) => {
  if (!autoMigratePromise) return next();
  autoMigratePromise.then(() => next(), () => next());
});

const VERSION = '16.1.0';
const CURRENCIES = ['YER', 'SAR', 'USD'];
const SESSION_TTL_DAYS = Math.max(1, Number(process.env.SESSION_TTL_DAYS) || 30);

// أكواد شجرة الحسابات المستخدمة في القيود التلقائية (تُنشأ عند التسجيل)
const ACC = {
  cash: '1000',
  receivables: '1100',
  inventory: '1200',
  payables: '2000',
  salesRevenue: '4000',
  salesReturns: '4010',
  repairRevenue: '4100',
  contractRevenue: '4200',
  cogs: '5000',
  repairPartsCost: '5100',
  fxClearing: '1150',
  otherDebts: '2100',
  opex: '5200',
};

// شجرة حسابات تأسيسية لكل حساب جديد: تسميات فقط وأرصدة صفر
const DEFAULT_CHART = [
  ['1000', 'الصندوق', 'asset'],
  ['1010', 'البنك والمحافظ الإلكترونية', 'asset'],
  ['1100', 'ذمم العملاء', 'asset'],
  ['1150', 'مقاصة صرافة عملات', 'asset'],
  ['1200', 'المخزون', 'asset'],
  ['2000', 'ذمم الموردين', 'liability'],
  ['2100', 'ديون مستحقة أخرى', 'liability'],
  ['3000', 'رأس المال', 'equity'],
  ['4000', 'إيرادات المبيعات', 'revenue'],
  ['4010', 'مرتجعات المبيعات', 'revenue'],
  ['4100', 'إيرادات الصيانة', 'revenue'],
  ['4200', 'إيرادات عقود الشركات', 'revenue'],
  ['5000', 'تكلفة البضاعة المباعة', 'expense'],
  ['5100', 'تكلفة قطع غيار الصيانة', 'expense'],
  ['5200', 'مصروفات تشغيلية', 'expense'],
];

// ---------------------------------------------------------------------
// أدوات تحقق ومساعدة
// ---------------------------------------------------------------------
class HttpError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}

const round2 = (n) => Math.round((Number(n) + Number.EPSILON) * 100) / 100;

function requireDb() {
  if (!pool) {
    throw new HttpError(
      503,
      'قاعدة البيانات غير مهيأة: عيّن متغير البيئة DATABASE_URL ثم أعد تشغيل الخادم'
    );
  }
  return pool;
}

function validCurrency(value, fallback = 'YER') {
  const c = value === undefined || value === null || value === '' ? fallback : String(value).toUpperCase();
  if (!CURRENCIES.includes(c)) {
    throw new HttpError(400, `عملة غير مدعومة: ${value} (المسموح: YER, SAR, USD)`);
  }
  return c;
}

function validAmount(value, field, { min = 0, required = false } = {}) {
  if (value === undefined || value === null || value === '') {
    if (required) throw new HttpError(400, `الحقل ${field} مطلوب`);
    return null;
  }
  const n = Number(value);
  if (!Number.isFinite(n) || n < min) {
    throw new HttpError(400, `قيمة غير صالحة للحقل ${field}: يجب أن تكون رقماً لا يقل عن ${min}`);
  }
  return round2(n);
}

function validQty(value, field = 'qty') {
  const n = Number(value);
  if (!Number.isInteger(n) || n <= 0) {
    throw new HttpError(400, `قيمة غير صالحة للحقل ${field}: يجب أن تكون عدداً صحيحاً موجباً`);
  }
  return n;
}

function validString(value, field, { required = false, max = 300 } = {}) {
  if (value === undefined || value === null || value === '') {
    if (required) throw new HttpError(400, `الحقل ${field} مطلوب`);
    return null;
  }
  const s = String(value).trim();
  if (required && !s) throw new HttpError(400, `الحقل ${field} مطلوب`);
  if (s.length > max) throw new HttpError(400, `الحقل ${field} أطول من ${max} حرفاً`);
  return s;
}

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
function validId(value, field = 'id') {
  if (!value || !UUID_RE.test(String(value))) {
    throw new HttpError(400, `معرّف غير صالح للحقل ${field}`);
  }
  return String(value);
}

function validMethod(value) {
  const m = value === undefined || value === null || value === '' ? 'cash' : String(value);
  if (!['cash', 'transfer', 'wallet', 'other'].includes(m)) {
    throw new HttpError(400, 'طريقة دفع غير مدعومة (cash, transfer, wallet, other)');
  }
  return m;
}

function validDate(value, field, { required = false } = {}) {
  if (value === undefined || value === null || value === '') {
    if (required) throw new HttpError(400, `الحقل ${field} مطلوب بصيغة YYYY-MM-DD`);
    return null;
  }
  const str = String(value).trim();
  const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(str);
  if (!m) throw new HttpError(400, `صيغة التاريخ في ${field} يجب أن تكون YYYY-MM-DD`);
  const d = new Date(Date.UTC(Number(m[1]), Number(m[2]) - 1, Number(m[3])));
  if (d.getUTCFullYear() !== Number(m[1]) || d.getUTCMonth() !== Number(m[2]) - 1
      || d.getUTCDate() !== Number(m[3])) {
    throw new HttpError(400, `تاريخ غير حقيقي في الحقل ${field}`);
  }
  return str;
}

/** تنفيذ دالة داخل معاملة ذرية واحدة: نجاح كامل أو تراجع كامل. */
async function withTransaction(fn) {
  const db = requireDb();
  const client = await db.connect();
  try {
    await client.query('BEGIN');
    const result = await fn(client);
    await client.query('COMMIT');
    return result;
  } catch (err) {
    await client.query('ROLLBACK').catch(() => {});
    throw err;
  } finally {
    client.release();
  }
}

// ---------------------------------------------------------------------
// كلمات السر والجلسات
// ---------------------------------------------------------------------
const SCRYPT = { N: 16384, r: 8, p: 1, keylen: 64 };

async function hashPassword(password) {
  const salt = crypto.randomBytes(16);
  const hash = await scryptAsync(password, salt, SCRYPT.keylen, SCRYPT);
  return ['scrypt', SCRYPT.N, SCRYPT.r, SCRYPT.p,
    salt.toString('base64'), hash.toString('base64')].join('$');
}

async function verifyPassword(password, stored) {
  const parts = String(stored || '').split('$');
  if (parts.length !== 6 || parts[0] !== 'scrypt') return false;
  const [, n, r, p, saltB64, hashB64] = parts;
  const expected = Buffer.from(hashB64, 'base64');
  const actual = await scryptAsync(
    password, Buffer.from(saltB64, 'base64'), expected.length,
    { N: Number(n), r: Number(r), p: Number(p) }
  );
  return actual.length === expected.length && crypto.timingSafeEqual(actual, expected);
}

const hashToken = (token) => crypto.createHash('sha256').update(token).digest('hex');

async function createSession(db, accountId, userId) {
  const token = crypto.randomBytes(32).toString('base64url');
  const expiresAt = new Date(Date.now() + SESSION_TTL_DAYS * 24 * 60 * 60 * 1000);
  await db.query(
    `INSERT INTO sessions (account_id, user_id, token_hash, expires_at)
     VALUES ($1, $2, $3, $4)`,
    [accountId, userId, hashToken(token), expiresAt]
  );
  return { token, expires_at: expiresAt.toISOString() };
}

/** وسيط مصادقة: يقرأ رمز Bearer ويضع req.auth = {accountId, userId, role}. */
async function requireAuth(req, res, next) {
  try {
    const header = req.get('authorization') || '';
    const token = header.startsWith('Bearer ') ? header.slice(7).trim() : '';
    if (!token) throw new HttpError(401, 'يلزم تسجيل الدخول: أرسل رمز الجلسة في ترويسة Authorization');
    const db = requireDb();
    const r = await db.query(
      `SELECT s.account_id, s.user_id, u.role, u.name, u.email, a.business_name
         FROM sessions s
         JOIN users u ON u.account_id = s.account_id AND u.id = s.user_id
         JOIN accounts a ON a.id = s.account_id
        WHERE s.token_hash = $1 AND s.expires_at > NOW()
          AND u.is_active AND a.is_active`,
      [hashToken(token)]
    );
    if (r.rowCount === 0) throw new HttpError(401, 'جلسة غير صالحة أو منتهية: سجّل الدخول مجدداً');
    const row = r.rows[0];
    req.auth = {
      accountId: row.account_id,
      userId: row.user_id,
      role: row.role,
      name: row.name,
      email: row.email,
      businessName: row.business_name,
    };
    next();
  } catch (err) { next(err); }
}

// حد بسيط لمحاولات الدخول/التسجيل في الذاكرة (يُستبدل بحل أقوى قبل النشر العام)
const authAttempts = new Map();
function rateLimitAuth(req, res, next) {
  const key = `${req.ip || 'unknown'}:${String((req.body && req.body.email) || '').toLowerCase()}`;
  const now = Date.now();
  const windowMs = 15 * 60 * 1000;
  const list = (authAttempts.get(key) || []).filter((t) => now - t < windowMs);
  if (list.length >= 20) {
    return next(new HttpError(429, 'محاولات كثيرة: انتظر قليلاً ثم حاول مجدداً'));
  }
  list.push(now);
  authAttempts.set(key, list);
  return next();
}

// ---------------------------------------------------------------------
// قيود وحركات وديون — كلها داخل حساب الجلسة
// ---------------------------------------------------------------------
/**
 * إنشاء قيد يومية متوازن بعملة واحدة داخل حساب محدد.
 * lines: [{account_code, debit, credit, memo}] — تُحذف السطور الصفرية،
 * ويُرفض القيد إن لم يتساوَ المدين والدائن (ويفرضه أيضاً مشغّل قاعدة البيانات،
 * والمفتاح المركب يمنع سطراً بعملة مختلفة عن عملة القيد).
 */
async function postJournal(client, accountId, { description, currency, sourceType, sourceRef, lines }) {
  const clean = lines
    .map((l) => ({
      account_code: l.account_code,
      debit: round2(l.debit || 0),
      credit: round2(l.credit || 0),
      memo: l.memo || null,
    }))
    .filter((l) => l.debit > 0 || l.credit > 0);
  if (clean.length === 0) return null;
  const debit = round2(clean.reduce((s, l) => s + l.debit, 0));
  const credit = round2(clean.reduce((s, l) => s + l.credit, 0));
  if (debit !== credit) {
    throw new HttpError(400, `قيد غير متوازن: مدين ${debit} ودائن ${credit}`);
  }
  const entry = await client.query(
    `INSERT INTO journal_entries (account_id, description, currency, source_type, source_ref)
     VALUES ($1, $2, $3, $4, $5) RETURNING *`,
    [accountId, description, currency, sourceType || null, sourceRef || null]
  );
  for (const line of clean) {
    await client.query(
      `INSERT INTO journal_lines (account_id, journal_entry_id, account_code, currency, debit, credit, memo)
       VALUES ($1, $2, $3, $4, $5, $6, $7)`,
      [accountId, entry.rows[0].id, line.account_code, currency, line.debit, line.credit, line.memo]
    );
  }
  return entry.rows[0];
}

async function recordTransaction(client, accountId, { type, amount, currency, category, partyName, method, refType, refId, notes, accountCode }) {
  if (!amount || amount <= 0) return null;
  const r = await client.query(
    `INSERT INTO transactions (account_id, type, amount, currency, account_code, category, party_name, method, ref_type, ref_id, notes)
     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11) RETURNING *`,
    [accountId, type, amount, currency, accountCode || ACC.cash, category || null, partyName || null,
     method || 'cash', refType || null, refId || null, notes || null]
  );
  return r.rows[0];
}

async function recordDebt(client, accountId, { partyType, customerId, supplierId, partyName, currency, amount, refType, refId, notes }) {
  if (!amount || amount <= 0) return null;
  const r = await client.query(
    `INSERT INTO debts (account_id, party_type, customer_id, supplier_id, party_name, currency, amount, ref_type, ref_id, notes)
     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10) RETURNING *`,
    [accountId, partyType, customerId || null, supplierId || null, partyName || null,
     currency, amount, refType || null, refId || null, notes || null]
  );
  return r.rows[0];
}

// ---------------------------------------------------------------------
// الصحة (عامة، بلا بيانات أي حساب)
// ---------------------------------------------------------------------
async function healthHandler(req, res, next) {
  try {
    let db = 'not_configured';
    if (pool) {
      await pool.query('SELECT 1');
      db = 'ok';
    }
    res.json({
      status: 'ok',
      service: 'منصة إدارة متاجر وصيانة هواتف ERP',
      version: VERSION,
      database: db,
      currencies: CURRENCIES,
    });
  } catch (err) {
    next(err);
  }
}
app.get('/api/health', healthHandler);
app.get('/health', healthHandler);

// ---------------------------------------------------------------------
// ملفات الواجهة الثابتة (PWA) — قائمة بيضاء صريحة فقط: الصفحة
// والبيان وعامل الخدمة ومجلد الأصول (الشعار والأيقونات). كود
// الخادم والمخطط وملفات البيئة وFlutter لا تُخدم أبداً.
// ---------------------------------------------------------------------
const PLATFORM_ROOT = path.join(__dirname, '..');
function sendPlatformFile(res, relative, contentType) {
  res.set('Cache-Control', 'no-cache');
  if (contentType) res.type(contentType);
  res.sendFile(path.join(PLATFORM_ROOT, relative));
}
app.get(['/', '/index.html'], (req, res) => sendPlatformFile(res, 'index.html', 'text/html'));
app.get(['/customer', '/customer.html'], (req, res) => sendPlatformFile(res, 'customer.html', 'text/html'));
app.get('/manifest.json', (req, res) => sendPlatformFile(res, 'manifest.json', 'application/manifest+json'));
app.get('/customer-manifest.json', (req, res) => sendPlatformFile(res, 'customer-manifest.json', 'application/manifest+json'));
app.get('/sw.js', (req, res) => {
  res.set('Service-Worker-Allowed', '/');
  sendPlatformFile(res, 'sw.js', 'application/javascript');
});
app.use('/assets', express.static(path.join(PLATFORM_ROOT, 'assets'), {
  index: false,
  fallthrough: true,
  maxAge: '7d',
}));

// ---------------------------------------------------------------------
// التسجيل والدخول والخروج
// ---------------------------------------------------------------------
function validEmail(value) {
  const email = validString(value, 'email', { required: true, max: 200 }).toLowerCase();
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
    throw new HttpError(400, 'صيغة البريد الإلكتروني غير صالحة');
  }
  return email;
}

function validPassword(value) {
  if (typeof value !== 'string' || value.length < 8) {
    throw new HttpError(400, 'كلمة السر يجب أن تكون 8 أحرف على الأقل');
  }
  if (value.length > 200) throw new HttpError(400, 'كلمة السر طويلة جداً');
  return value;
}

app.post('/api/auth/register', rateLimitAuth, async (req, res, next) => {
  try {
    const body = req.body || {};
    const businessName = validString(body.business_name, 'business_name', { required: true, max: 200 });
    const name = validString(body.name, 'name', { required: true, max: 150 });
    const email = validEmail(body.email);
    const password = validPassword(body.password);
    const passwordHash = await hashPassword(password);

    const result = await withTransaction(async (client) => {
      const accRes = await client.query(
        `INSERT INTO accounts (business_name, business_type, phone, address)
         VALUES ($1, $2, $3, $4) RETURNING *`,
        [businessName,
         validString(body.business_type, 'business_type', { max: 60 }),
         validString(body.phone, 'phone', { max: 30 }),
         validString(body.address, 'address', { max: 300 })]
      );
      const account = accRes.rows[0];
      const userRes = await client.query(
        `INSERT INTO users (account_id, name, email, password_hash, role)
         VALUES ($1, $2, $3, $4, 'owner') RETURNING id, account_id, name, email, role, created_at`,
        [account.id, name, email, passwordHash]
      );
      // تأسيس الحساب: شجرة حسابات (تسميات/صفر) + مستودع رئيسي + إعدادات
      for (const [code, chartName, type] of DEFAULT_CHART) {
        await client.query(
          `INSERT INTO chart_accounts (account_id, code, name, account_type, opening_balance)
           VALUES ($1, $2, $3, $4, 0)`,
          [account.id, code, chartName, type]
        );
      }
      await client.query(
        `INSERT INTO warehouses (account_id, code, name, is_main)
         VALUES ($1, 'MAIN', 'المستودع الرئيسي', TRUE)`,
        [account.id]
      );
      await client.query(
        `INSERT INTO settings (account_id, key, value) VALUES
           ($1, 'business_name', $2), ($1, 'app_version', $3)`,
        [account.id, businessName, VERSION]
      );
      const session = await createSession(client, account.id, userRes.rows[0].id);
      return { account, user: userRes.rows[0], session };
    });

    res.status(201).json({
      message: 'تم إنشاء الحساب',
      account: { id: result.account.id, business_name: result.account.business_name },
      user: result.user,
      token: result.session.token,
      expires_at: result.session.expires_at,
    });
  } catch (err) { next(err); }
});

app.post('/api/auth/login', rateLimitAuth, async (req, res, next) => {
  try {
    const body = req.body || {};
    const email = validEmail(body.email);
    const password = typeof body.password === 'string' ? body.password : '';
    const db = requireDb();
    const r = await db.query(
      `SELECT u.id, u.account_id, u.name, u.email, u.role, u.password_hash,
              a.business_name
         FROM users u JOIN accounts a ON a.id = u.account_id
        WHERE LOWER(u.email) = $1 AND u.is_active AND a.is_active`,
      [email]
    );
    const user = r.rows[0];
    // تحقق حتى عند غياب المستخدم لتقليل فروق التوقيت
    const ok = user
      ? await verifyPassword(password, user.password_hash)
      : await verifyPassword(password, await hashPassword('dummy-password'));
    if (!user || !ok) throw new HttpError(401, 'البريد أو كلمة السر غير صحيحة');
    await db.query('UPDATE users SET last_login_at = NOW() WHERE id = $1', [user.id]);
    const session = await createSession(db, user.account_id, user.id);
    res.json({
      message: 'تم تسجيل الدخول',
      account: { id: user.account_id, business_name: user.business_name },
      user: { id: user.id, name: user.name, email: user.email, role: user.role },
      token: session.token,
      expires_at: session.expires_at,
    });
  } catch (err) { next(err); }
});

app.post('/api/auth/logout', requireAuth, async (req, res, next) => {
  try {
    const token = (req.get('authorization') || '').slice(7).trim();
    await requireDb().query('DELETE FROM sessions WHERE token_hash = $1', [hashToken(token)]);
    res.json({ message: 'تم تسجيل الخروج' });
  } catch (err) { next(err); }
});

app.get('/api/auth/me', requireAuth, (req, res) => {
  res.json({
    account: { id: req.auth.accountId, business_name: req.auth.businessName },
    user: { id: req.auth.userId, name: req.auth.name, email: req.auth.email, role: req.auth.role },
    version: VERSION,
  });
});

// تغيير كلمة سر المستخدم الحالي وإبطال الجلسات الأخرى أمنياً (v8.0.0)
app.post('/api/auth/change-password', requireAuth, rateLimitAuth, async (req, res, next) => {
  try {
    const { accountId, userId } = req.auth;
    const currentPassword = String((req.body && req.body.current_password) || '');
    const newPassword = validPassword(req.body && req.body.new_password);
    if (!currentPassword) throw new HttpError(400, 'كلمة السر الحالية مطلوبة');

    const newHash = await hashPassword(newPassword);
    const header = req.get('authorization') || '';
    const currentTokenHash = hashToken(header.slice(7).trim());

    await withTransaction(async (client) => {
      const uRes = await client.query(
        'SELECT password_hash FROM users WHERE account_id = $1 AND id = $2 FOR UPDATE',
        [accountId, userId]
      );
      if (uRes.rowCount === 0) throw new HttpError(404, 'المستخدم غير موجود');
      const ok = await verifyPassword(currentPassword, uRes.rows[0].password_hash);
      if (!ok) throw new HttpError(401, 'كلمة السر الحالية غير صحيحة');

      await client.query(
        'UPDATE users SET password_hash = $1, updated_at = NOW() WHERE account_id = $2 AND id = $3',
        [newHash, accountId, userId]
      );
      await client.query(
        'DELETE FROM sessions WHERE account_id = $1 AND user_id = $2 AND token_hash <> $3',
        [accountId, userId, currentTokenHash]
      );
      await client.query(
        `INSERT INTO audit_logs (account_id, user_id, action, details)
         VALUES ($1, $2, 'change_password', 'تغيير كلمة سر الحساب وإبطال الجلسات الأخرى')`,
        [accountId, userId]
      );
    });
    res.json({ status: 'ok', message: 'تم تحديث كلمة السر وإبطال الجلسات الأخرى بنجاح' });
  } catch (err) { next(err); }
});

// ---------------------------------------------------------------------
// CRUD عام آمن ومقيد بالحساب: جداول وأعمدة مسموحة فقط، وقيم مُعامَلة،
// وaccount_id يأتي من الجلسة دائماً (أي account_id في الجسم يُتجاهل).
// جداول users/sessions/accounts ليست ضمن CRUD.
// ---------------------------------------------------------------------
const TABLES = {
  settings:          { pk: 'key', columns: ['key', 'value'] },
  chart_accounts:    { columns: ['code', 'name', 'account_type', 'parent_code', 'currency', 'opening_balance', 'is_active'] },
  warehouses:        { columns: ['code', 'name', 'location', 'is_main', 'is_active'] },
  customers:         { columns: ['name', 'phone', 'address', 'notes', 'is_active', 'loyalty_points', 'customer_tier'] },
  suppliers:         { columns: ['name', 'phone', 'address', 'notes', 'is_active'] },
  products:          { columns: ['sku', 'name', 'category', 'tracking_type', 'currency', 'sale_price', 'price_wholesale', 'price_technician', 'cost_price', 'qty_on_hand', 'warehouse_id', 'notes', 'is_active', 'min_sale_price', 'supplier_warranty_days'] },
  product_imeis:     { columns: ['product_id', 'imei', 'status', 'warehouse_id', 'currency', 'cost', 'notes'] },
  invoices:          { columns: ['kind', 'customer_id', 'customer_name', 'currency', 'subtotal', 'discount', 'total', 'paid_amount', 'status', 'source_ref', 'notes', 'issued_at'] },
  invoice_items:     { columns: ['invoice_id', 'product_id', 'description', 'imei', 'qty', 'unit_price', 'unit_cost'] },
  sale_returns:      { columns: ['invoice_id', 'customer_id', 'customer_name', 'currency', 'total', 'refund_amount', 'status', 'reason', 'notes', 'returned_at'] },
  sale_return_items: { columns: ['return_id', 'invoice_item_id', 'product_id', 'description', 'imei', 'qty', 'unit_price', 'unit_cost', 'restocked'] },
  repair_tickets:    { columns: ['customer_id', 'customer_name', 'customer_phone', 'device_model', 'imei_or_serial', 'problem', 'diagnosis', 'status', 'currency', 'estimated_cost', 'labor_fee', 'discount', 'approved_note', 'technician_name', 'warranty_days', 'warranty_until', 'warranty_notes', 'is_warranty_claim', 'original_ticket_id', 'notes', 'public_track_token', 'signature_data', 'intake_photos_json'],
                       json: ['intake_photos_json'],
                       maxLengths: { public_track_token: 80, signature_data: 262144, intake_photos_json: 2097152 } },
  repair_payments:   { columns: ['ticket_id', 'amount', 'currency', 'method', 'notes', 'paid_at'] },
  repair_parts:      { columns: ['ticket_id', 'product_id', 'name', 'qty', 'unit_cost', 'unit_price', 'currency'] },
  purchases:         { columns: ['supplier_id', 'supplier_name', 'currency', 'total', 'paid_amount', 'status', 'notes', 'purchased_at', 'supplier_warranty_days', 'warranty_until'] },
  purchase_items:    { columns: ['purchase_id', 'product_id', 'description', 'imei', 'qty', 'unit_cost'] },
  transactions:      { columns: ['type', 'amount', 'currency', 'account_code', 'category', 'party_name', 'method', 'ref_type', 'ref_id', 'notes', 'occurred_at'] },
  debts:             { columns: ['party_type', 'customer_id', 'supplier_id', 'party_name', 'currency', 'amount', 'paid_amount', 'status', 'ref_type', 'ref_id', 'due_date', 'notes'] },
  journal_entries:   { columns: ['entry_date', 'description', 'currency', 'source_type', 'source_ref'] },
  journal_lines:     { columns: ['journal_entry_id', 'account_code', 'currency', 'debit', 'credit', 'memo'] },
  contracts:         { columns: ['customer_id', 'company_name', 'company_tax_number', 'contact_name', 'contact_phone', 'contact_email', 'fleet_description', 'devices_count', 'service_description', 'start_date', 'end_date', 'contract_value', 'currency', 'billing_cycle', 'status', 'notes'] },
  contract_devices:  { columns: ['contract_id', 'device_model', 'imei', 'status', 'notes'] },
  branches:          { columns: ['name', 'address', 'phone', 'manager_name', 'warehouse_id', 'is_main'] },
  staff_attendance:  { columns: ['staff_name', 'work_date', 'check_in', 'check_out', 'hours', 'status'] },
  payroll_runs:      { columns: ['payroll_no', 'month_period', 'staff_name', 'currency', 'base_salary', 'auto_commission', 'bonus', 'deductions', 'net_paid', 'journal_entry_id', 'paid_at'] },
  purchase_orders:   { columns: ['po_no', 'supplier_id', 'supplier_name', 'currency', 'status', 'total', 'items_json', 'notes'],
                       json: ['items_json'], maxLengths: { items_json: 262144 } },
  repair_bookings:   { columns: ['customer_name', 'customer_phone', 'device_model', 'issue_desc', 'slot_date', 'slot_time', 'is_express', 'status'] },
  inter_branch_transfers: { columns: ['req_no', 'from_warehouse', 'to_warehouse', 'product_name', 'requested_qty', 'received_qty', 'shipped_imeis', 'missing_imeis', 'status'],
                       json: ['shipped_imeis', 'missing_imeis'] },
  bank_reconciliations: { columns: ['fin_account', 'currency', 'matched_count', 'unmatched_count'] },
  telecom_operators: { columns: ['name', 'currency', 'balance', 'default_margin_pct', 'low_alert'] },
  telecom_transactions: { columns: ['tx_no', 'operator_name', 'service_kind', 'target_phone', 'stock_deducted', 'sale_amount', 'net_profit', 'currency'] },
  device_harvests: { columns: ['harvest_no', 'source_device_name', 'source_imei', 'source_cost', 'currency', 'compatible_model', 'parts_json', 'notes'], json: ['parts_json'] },
  outsourced_repairs: { columns: ['out_no', 'ticket_no', 'device_model', 'lab_name', 'customer_price', 'lab_cost', 'currency', 'qc_passed', 'status', 'sent_date', 'returned_date'] },
  workshop_assets: { columns: ['asset_no', 'asset_kind', 'name', 'serial_or_user', 'custodian', 'cost', 'accumulated_dep', 'currency', 'expiry_date', 'useful_life_months', 'status'] },
  van_sales_trips: { columns: ['trip_no', 'rep_name', 'route_name', 'loaded_json', 'collections_json', 'status', 'closed_at'], json: ['loaded_json', 'collections_json'] },
  // buyback_contracts / supplier_rma / currency_exchanges ليست CRUD عاماً:
  // لها مسارات ذرية مخصصة أسفل حتى لا تُعدَّل مستندات مقيدة محاسبياً.
};
// جداول بلا عمود updated_at
const NO_UPDATED_AT = new Set([
  'invoice_items', 'sale_return_items', 'repair_payments',
  'repair_parts', 'purchase_items', 'journal_lines',
]);

function tableConfig(name) {
  const cfg = TABLES[name];
  if (!cfg) throw new HttpError(404, `جدول غير مسموح: ${name}`);
  return { pk: 'id', ...cfg };
}

function pickColumns(cfg, body) {
  if (!body || typeof body !== 'object' || Array.isArray(body)) {
    throw new HttpError(400, 'جسم الطلب يجب أن يكون كائن JSON');
  }
  const out = {};
  for (const col of cfg.columns) {
    if (Object.prototype.hasOwnProperty.call(body, col)) {
      let value = body[col];
      if (col === 'currency' && value !== null && value !== '') value = validCurrency(value);
      if (col === 'customer_tier' && value !== null && value !== ''
          && !['retail', 'wholesale', 'technician'].includes(value)) {
        throw new HttpError(400, 'customer_tier يجب أن يكون retail أو wholesale أو technician');
      }
      const maxLen = (cfg.maxLengths && cfg.maxLengths[col]) || 5000;
      if (cfg.json && cfg.json.includes(col) && value !== null && value !== '') {
        value = JSON.stringify(value);
      }
      if (typeof value === 'string' && value.length > maxLen) {
        throw new HttpError(400, `الحقل ${col} طويل جداً (الحد ${maxLen} حرفاً)`);
      }
      out[col] = value === '' ? null : value;
    }
  }
  return out;
}

const crud = express.Router();
crud.use(requireAuth);

crud.get('/:table', async (req, res, next) => {
  try {
    const cfg = tableConfig(req.params.table);
    const db = requireDb();
    const limit = Math.min(Math.max(parseInt(req.query.limit, 10) || 200, 1), 500);
    const offset = Math.max(parseInt(req.query.offset, 10) || 0, 0);
    const orderCol = cfg.pk === 'key' ? 'key' : 'created_at';
    const r = await db.query(
      `SELECT * FROM ${req.params.table}
        WHERE account_id = $1 ORDER BY ${orderCol} DESC LIMIT $2 OFFSET $3`,
      [req.auth.accountId, limit, offset]
    );
    res.json({ table: req.params.table, count: r.rowCount, rows: r.rows });
  } catch (err) { next(err); }
});

crud.get('/:table/:id', async (req, res, next) => {
  try {
    const cfg = tableConfig(req.params.table);
    const db = requireDb();
    const id = cfg.pk === 'id' ? validId(req.params.id) : validString(req.params.id, 'key', { required: true, max: 80 });
    const r = await db.query(
      `SELECT * FROM ${req.params.table} WHERE account_id = $1 AND ${cfg.pk} = $2`,
      [req.auth.accountId, id]
    );
    if (r.rowCount === 0) throw new HttpError(404, 'السجل غير موجود');
    res.json(r.rows[0]);
  } catch (err) { next(err); }
});

crud.post('/:table', async (req, res, next) => {
  try {
    const cfg = tableConfig(req.params.table);
    const db = requireDb();
    const data = pickColumns(cfg, req.body);
    const cols = Object.keys(data);
    if (cols.length === 0) throw new HttpError(400, 'لا توجد حقول صالحة للإدخال');
    const placeholders = cols.map((_, i) => `$${i + 2}`).join(', ');
    const r = await db.query(
      `INSERT INTO ${req.params.table} (account_id, ${cols.join(', ')})
       VALUES ($1, ${placeholders}) RETURNING *`,
      [req.auth.accountId, ...cols.map((c) => data[c])]
    );
    res.status(201).json(r.rows[0]);
  } catch (err) { next(err); }
});

async function updateRow(req, res, next) {
  try {
    const cfg = tableConfig(req.params.table);
    const db = requireDb();
    const id = cfg.pk === 'id' ? validId(req.params.id) : validString(req.params.id, 'key', { required: true, max: 80 });
    const data = pickColumns(cfg, req.body);
    delete data[cfg.pk];
    const cols = Object.keys(data);
    if (cols.length === 0) throw new HttpError(400, 'لا توجد حقول صالحة للتحديث');
    const sets = cols.map((c, i) => `${c} = $${i + 3}`);
    if (!NO_UPDATED_AT.has(req.params.table)) sets.push('updated_at = NOW()');
    const r = await db.query(
      `UPDATE ${req.params.table} SET ${sets.join(', ')}
        WHERE account_id = $1 AND ${cfg.pk} = $2 RETURNING *`,
      [req.auth.accountId, id, ...cols.map((c) => data[c])]
    );
    if (r.rowCount === 0) throw new HttpError(404, 'السجل غير موجود');
    res.json(r.rows[0]);
  } catch (err) { next(err); }
}
crud.put('/:table/:id', updateRow);
crud.patch('/:table/:id', updateRow);

crud.delete('/:table/:id', async (req, res, next) => {
  try {
    const cfg = tableConfig(req.params.table);
    const db = requireDb();
    const id = cfg.pk === 'id' ? validId(req.params.id) : validString(req.params.id, 'key', { required: true, max: 80 });
    const r = await db.query(
      `DELETE FROM ${req.params.table}
        WHERE account_id = $1 AND ${cfg.pk} = $2 RETURNING ${cfg.pk}`,
      [req.auth.accountId, id]
    );
    if (r.rowCount === 0) throw new HttpError(404, 'السجل غير موجود');
    res.json({ deleted: true, table: req.params.table, id });
  } catch (err) { next(err); }
});

// ---------------------------------------------------------------------
// الصيانة: موافقة العميل، انتقالات الحالة، التسليم الذري مع الضمان
// ---------------------------------------------------------------------
const REPAIR_TRANSITIONS = {
  received: ['diagnosing', 'cancelled'],
  diagnosing: ['awaiting_approval', 'approved', 'rejected', 'cancelled'],
  awaiting_approval: ['approved', 'rejected', 'cancelled'],
  approved: ['awaiting_parts', 'in_repair', 'cancelled'],
  rejected: ['returned_unrepaired', 'cancelled'],
  awaiting_parts: ['in_repair', 'cancelled'],
  in_repair: ['awaiting_parts', 'quality_check', 'ready', 'cancelled'],
  quality_check: ['in_repair', 'ready'],
  ready: ['delivered'],
  delivered: [],
  returned_unrepaired: [],
  cancelled: [],
};

app.post('/api/repair-tickets/:id/approve', requireAuth, async (req, res, next) => {
  try {
    const db = requireDb();
    const id = validId(req.params.id);
    const note = validString(req.body && req.body.note, 'note', { max: 1000 });
    const r = await db.query(
      `UPDATE repair_tickets
          SET status = 'approved', approved_at = NOW(),
              approved_note = COALESCE($3, approved_note), updated_at = NOW()
        WHERE account_id = $1 AND id = $2 AND status = 'awaiting_approval'
        RETURNING *`,
      [req.auth.accountId, id, note]
    );
    if (r.rowCount === 0) {
      const cur = await db.query(
        'SELECT status FROM repair_tickets WHERE account_id = $1 AND id = $2',
        [req.auth.accountId, id]
      );
      if (cur.rowCount === 0) throw new HttpError(404, 'تذكرة الصيانة غير موجودة');
      throw new HttpError(409, `لا يمكن الموافقة: حالة التذكرة الحالية ${cur.rows[0].status} وليست بانتظار الموافقة`);
    }
    res.json({ message: 'تم تسجيل موافقة العميل', ticket: r.rows[0] });
  } catch (err) { next(err); }
});

app.patch('/api/repair-tickets/:id/status', requireAuth, async (req, res, next) => {
  try {
    const id = validId(req.params.id);
    const status = validString(req.body && req.body.status, 'status', { required: true, max: 25 });
    if (!Object.prototype.hasOwnProperty.call(REPAIR_TRANSITIONS, status)) {
      throw new HttpError(400, `حالة صيانة غير معروفة: ${status}`);
    }
    if (status === 'delivered') {
      throw new HttpError(400, 'التسليم يتم عبر POST /api/repair-tickets/:id/deliver لإصدار الفاتورة والقيود');
    }
    const result = await withTransaction(async (client) => {
      const cur = await client.query(
        'SELECT * FROM repair_tickets WHERE account_id = $1 AND id = $2 FOR UPDATE',
        [req.auth.accountId, id]
      );
      if (cur.rowCount === 0) throw new HttpError(404, 'تذكرة الصيانة غير موجودة');
      const from = cur.rows[0].status;
      if (!(REPAIR_TRANSITIONS[from] || []).includes(status)) {
        throw new HttpError(409, `انتقال غير مسموح من ${from} إلى ${status}`);
      }
      const r = await client.query(
        `UPDATE repair_tickets
            SET status = $3,
                approved_at = CASE WHEN $3 = 'approved' THEN NOW() ELSE approved_at END,
                updated_at = NOW()
          WHERE account_id = $1 AND id = $2 RETURNING *`,
        [req.auth.accountId, id, status]
      );
      return r.rows[0];
    });
    res.json({ message: 'تم تحديث حالة التذكرة', ticket: result });
  } catch (err) { next(err); }
});

// تسليم تذكرة: معاملة ذرية تنشئ فاتورة محل عادية (دون ضريبة) وقيوداً
// متوازنة، وتسجل الدفع والدين المتبقي، وتحسب نهاية الضمان إن وجد.
// الجسم: { paid_amount?: مبلغ يُدفع الآن, method?, warranty_days? }
app.post('/api/repair-tickets/:id/deliver', requireAuth, async (req, res, next) => {
  try {
    const accountId = req.auth.accountId;
    const id = validId(req.params.id);
    const paidNow = validAmount(req.body && req.body.paid_amount, 'paid_amount') ?? 0;
    const method = validMethod(req.body && req.body.method);
    let warrantyDays = null;
    if (req.body && req.body.warranty_days !== undefined && req.body.warranty_days !== null) {
      warrantyDays = Number(req.body.warranty_days);
      if (!Number.isInteger(warrantyDays) || warrantyDays < 0 || warrantyDays > 3650) {
        throw new HttpError(400, 'warranty_days يجب أن يكون عدداً صحيحاً بين 0 و3650');
      }
    }

    const result = await withTransaction(async (client) => {
      const tRes = await client.query(
        'SELECT * FROM repair_tickets WHERE account_id = $1 AND id = $2 FOR UPDATE',
        [accountId, id]
      );
      if (tRes.rowCount === 0) throw new HttpError(404, 'تذكرة الصيانة غير موجودة');
      const ticket = tRes.rows[0];
      if (!['approved', 'in_repair', 'quality_check', 'ready'].includes(ticket.status)) {
        throw new HttpError(409, `لا يمكن تسليم تذكرة بحالة ${ticket.status}`);
      }
      const currency = ticket.currency;
      const finalWarrantyDays = warrantyDays !== null ? warrantyDays : Number(ticket.warranty_days || 0);

      const partsRes = await client.query(
        'SELECT * FROM repair_parts WHERE account_id = $1 AND ticket_id = $2 ORDER BY created_at',
        [accountId, id]
      );
      const parts = partsRes.rows;
      for (const p of parts) {
        if (p.currency !== currency) {
          throw new HttpError(400, 'عملة قطعة غيار تختلف عن عملة التذكرة: العملات لا تُخلط');
        }
      }
      const partsTotal = round2(parts.reduce((s, p) => s + p.qty * Number(p.unit_price), 0));
      const partsCost = round2(parts.reduce((s, p) => s + p.qty * Number(p.unit_cost), 0));
      const labor = round2(ticket.labor_fee);
      const discount = round2(ticket.discount);
      const subtotal = round2(labor + partsTotal);
      if (discount > subtotal) throw new HttpError(400, 'الخصم أكبر من إجمالي التذكرة');
      const total = round2(subtotal - discount);

      const paidRes = await client.query(
        `SELECT COALESCE(SUM(amount),0) AS paid,
                COUNT(*) FILTER (WHERE currency <> $3) AS other_currency
           FROM repair_payments WHERE account_id = $1 AND ticket_id = $2`,
        [accountId, id, currency]
      );
      if (Number(paidRes.rows[0].other_currency) > 0) {
        throw new HttpError(400, 'توجد دفعات سابقة بعملة مختلفة عن عملة التذكرة: العملات لا تُخلط');
      }
      const paidBefore = round2(paidRes.rows[0].paid);
      const paidTotal = round2(paidBefore + paidNow);
      if (paidTotal > total) {
        throw new HttpError(400, `المبلغ المدفوع (${paidTotal}) أكبر من إجمالي الفاتورة (${total})`);
      }
      const remaining = round2(total - paidTotal);

      const invRes = await client.query(
        `INSERT INTO invoices (account_id, kind, customer_id, customer_name, currency, subtotal,
                               discount, total, paid_amount, status, source_ref, notes)
         VALUES ($1, 'repair', $2, $3, $4, $5, $6, $7, $8, $9, $10, $11) RETURNING *`,
        [accountId, ticket.customer_id, ticket.customer_name, currency, subtotal, discount,
         total, paidTotal, remaining === 0 ? 'paid' : 'partial', ticket.ticket_no,
         `تسليم صيانة ${ticket.device_model}`]
      );
      const invoice = invRes.rows[0];

      if (labor > 0) {
        await client.query(
          `INSERT INTO invoice_items (account_id, invoice_id, description, qty, unit_price)
           VALUES ($1, $2, $3, 1, $4)`,
          [accountId, invoice.id, `أجرة صيانة ${ticket.device_model}`, labor]
        );
      }
      for (const p of parts) {
        await client.query(
          `INSERT INTO invoice_items (account_id, invoice_id, product_id, description, qty, unit_price, unit_cost)
           VALUES ($1, $2, $3, $4, $5, $6, $7)`,
          [accountId, invoice.id, p.product_id, p.name, p.qty, p.unit_price, p.unit_cost]
        );
      }

      if (paidNow > 0) {
        await client.query(
          `INSERT INTO repair_payments (account_id, ticket_id, amount, currency, method)
           VALUES ($1, $2, $3, $4, $5)`,
          [accountId, id, paidNow, currency, method]
        );
        await recordTransaction(client, accountId, {
          type: 'income', amount: paidNow, currency, category: 'صيانة',
          partyName: ticket.customer_name, method,
          refType: 'repair_ticket', refId: id,
          notes: `دفعة تسليم تذكرة ${ticket.ticket_no}`,
        });
      }

      const debt = await recordDebt(client, accountId, {
        partyType: 'customer', customerId: ticket.customer_id,
        partyName: ticket.customer_name, currency, amount: remaining,
        refType: 'invoice', refId: invoice.id,
        notes: `متبقي فاتورة صيانة ${invoice.invoice_no}`,
      });

      const journal = await postJournal(client, accountId, {
        description: `تسليم تذكرة صيانة ${ticket.ticket_no} — فاتورة ${invoice.invoice_no}`,
        currency, sourceType: 'repair_ticket', sourceRef: ticket.ticket_no,
        lines: [
          { account_code: ACC.cash, debit: paidTotal, memo: 'المقبوض من العميل' },
          { account_code: ACC.receivables, debit: remaining, memo: 'متبقي على العميل' },
          { account_code: ACC.repairRevenue, credit: total, memo: 'إيراد صيانة وقطع غيار' },
        ],
      });
      if (partsCost > 0) {
        await postJournal(client, accountId, {
          description: `تكلفة قطع غيار تذكرة ${ticket.ticket_no}`,
          currency, sourceType: 'repair_ticket', sourceRef: ticket.ticket_no,
          lines: [
            { account_code: ACC.repairPartsCost, debit: partsCost },
            { account_code: ACC.inventory, credit: partsCost },
          ],
        });
      }

      const upd = await client.query(
        `UPDATE repair_tickets
            SET status = 'delivered', delivered_at = NOW(), invoice_id = $3,
                warranty_days = $4,
                warranty_until = CASE WHEN $4 > 0
                                      THEN CURRENT_DATE + $4::int ELSE NULL END,
                updated_at = NOW()
          WHERE account_id = $1 AND id = $2 RETURNING *`,
        [accountId, id, invoice.id, finalWarrantyDays]
      );

      return { ticket: upd.rows[0], invoice, debt, journal_entry: journal, remaining, currency };
    });

    res.json({ message: 'تم تسليم التذكرة وإصدار الفاتورة', ...result });
  } catch (err) { next(err); }
});

// ---------------------------------------------------------------------
// بيع POS: ينقص المخزون/IMEI ويرفض غير المتوفر، بمعاملة ذرية.
// الجسم: { customer_id?, customer_name?, currency, discount?, paid_amount?,
//          method?, items: [{product_id, qty, unit_price?, imei?}] }
// paid_amount الافتراضي = الإجمالي كاملاً. المتبقي يحتاج عميلاً مسجلاً.
// ---------------------------------------------------------------------
app.post('/api/sales', requireAuth, async (req, res, next) => {
  try {
    const accountId = req.auth.accountId;
    const body = req.body || {};
    const currency = validCurrency(body.currency);
    const discount = validAmount(body.discount, 'discount') ?? 0;
    const method = validMethod(body.method);
    const customerId = body.customer_id ? validId(body.customer_id, 'customer_id') : null;
    const customerName = validString(body.customer_name, 'customer_name', { max: 150 });
    if (!Array.isArray(body.items) || body.items.length === 0) {
      throw new HttpError(400, 'بنود البيع items مطلوبة وغير فارغة');
    }
    const items = body.items.map((it, i) => ({
      product_id: validId(it && it.product_id, `items[${i}].product_id`),
      qty: validQty(it && it.qty, `items[${i}].qty`),
      unit_price: validAmount(it && it.unit_price, `items[${i}].unit_price`),
      imei: validString(it && it.imei, `items[${i}].imei`, { max: 30 }),
    }));

    const result = await withTransaction(async (client) => {
      const lines = [];
      let subtotal = 0;
      let totalCost = 0;
      // شريحة تسعير العميل (مفرد/جملة/فني) عند غياب unit_price الصريح
      let customerTier = 'retail';
      if (customerId) {
        const cRes = await client.query(
          'SELECT customer_tier FROM customers WHERE account_id = $1 AND id = $2',
          [accountId, customerId]
        );
        if (cRes.rowCount === 0) throw new HttpError(404, 'العميل غير موجود في حسابك');
        customerTier = cRes.rows[0].customer_tier || 'retail';
      }

      for (const item of items) {
        const pRes = await client.query(
          'SELECT * FROM products WHERE account_id = $1 AND id = $2 FOR UPDATE',
          [accountId, item.product_id]
        );
        if (pRes.rowCount === 0) throw new HttpError(404, `منتج غير موجود: ${item.product_id}`);
        const product = pRes.rows[0];
        if (!product.is_active) throw new HttpError(409, `المنتج غير مفعّل: ${product.name}`);
        if (product.currency !== currency) {
          throw new HttpError(400, `عملة المنتج ${product.name} هي ${product.currency} ولا تطابق عملة البيع ${currency}: العملات لا تُخلط`);
        }
        const tierPrice = customerTier === 'wholesale' ? product.price_wholesale
          : customerTier === 'technician' ? product.price_technician
          : product.sale_price;
        const fallbackPrice = tierPrice !== null && tierPrice !== undefined
          ? tierPrice : product.sale_price;
        const unitPrice = item.unit_price !== null
          ? item.unit_price
          : (fallbackPrice === null || fallbackPrice === undefined ? null : round2(fallbackPrice));
        if (unitPrice === null) {
          throw new HttpError(400, `لا سعر بيع للمنتج ${product.name}: أدخل unit_price أو عيّن سعر المنتج أولاً`);
        }

        let unitCost = product.cost_price === null ? null : round2(product.cost_price);

        if (product.tracking_type === 'imei') {
          if (item.qty !== 1) throw new HttpError(400, `منتج IMEI يُباع جهازاً واحداً في كل بند: ${product.name}`);
          if (!item.imei) throw new HttpError(400, `رقم IMEI مطلوب لبيع: ${product.name}`);
          const iRes = await client.query(
            `UPDATE product_imeis SET status = 'sold', updated_at = NOW()
              WHERE account_id = $1 AND imei = $2 AND product_id = $3 AND status = 'in_stock'
              RETURNING *`,
            [accountId, item.imei, product.id]
          );
          if (iRes.rowCount === 0) {
            throw new HttpError(409, `الجهاز برقم IMEI ${item.imei} غير متوفر في المخزون`);
          }
          if (iRes.rows[0].currency !== currency) {
            throw new HttpError(400, 'عملة تكلفة الجهاز تختلف عن عملة البيع: العملات لا تُخلط');
          }
          if (iRes.rows[0].cost !== null) unitCost = round2(iRes.rows[0].cost);
        } else if (product.tracking_type === 'qty') {
          const uRes = await client.query(
            `UPDATE products SET qty_on_hand = qty_on_hand - $3, updated_at = NOW()
              WHERE account_id = $1 AND id = $2 AND qty_on_hand >= $3 RETURNING qty_on_hand`,
            [accountId, product.id, item.qty]
          );
          if (uRes.rowCount === 0) {
            throw new HttpError(409, `المخزون غير كافٍ للمنتج ${product.name}: المتوفر ${product.qty_on_hand} والمطلوب ${item.qty}`);
          }
        }
        // tracking_type = 'service': لا مخزون يُنقص

        const lineTotal = round2(item.qty * unitPrice);
        subtotal = round2(subtotal + lineTotal);
        if (unitCost !== null) totalCost = round2(totalCost + item.qty * unitCost);
        lines.push({ product, qty: item.qty, unitPrice, unitCost, imei: item.imei, lineTotal });
      }

      if (discount > subtotal) throw new HttpError(400, 'الخصم أكبر من إجمالي البيع');
      const total = round2(subtotal - discount);
      const paid = body.paid_amount === undefined || body.paid_amount === null
        ? total
        : validAmount(body.paid_amount, 'paid_amount');
      if (paid > total) throw new HttpError(400, 'المبلغ المدفوع أكبر من إجمالي الفاتورة');
      const remaining = round2(total - paid);
      if (remaining > 0 && !customerId) {
        throw new HttpError(400, 'البيع بالآجل يحتاج عميلاً مسجلاً customer_id لتسجيل الدين عليه');
      }

      const invRes = await client.query(
        `INSERT INTO invoices (account_id, kind, customer_id, customer_name, currency, subtotal,
                               discount, total, paid_amount, status, notes)
         VALUES ($1, 'sale', $2, $3, $4, $5, $6, $7, $8, $9, $10) RETURNING *`,
        [accountId, customerId, customerName, currency, subtotal, discount, total, paid,
         remaining === 0 ? 'paid' : 'partial', validString(body.notes, 'notes', { max: 1000 })]
      );
      const invoice = invRes.rows[0];

      for (const line of lines) {
        await client.query(
          `INSERT INTO invoice_items (account_id, invoice_id, product_id, description, imei, qty, unit_price, unit_cost)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
          [accountId, invoice.id, line.product.id, line.product.name, line.imei,
           line.qty, line.unitPrice, line.unitCost]
        );
      }

      await recordTransaction(client, accountId, {
        type: 'income', amount: paid, currency, category: 'مبيعات',
        partyName: customerName, method, refType: 'invoice', refId: invoice.id,
        notes: `فاتورة بيع ${invoice.invoice_no}`,
      });
      const debt = await recordDebt(client, accountId, {
        partyType: 'customer', customerId, partyName: customerName, currency,
        amount: remaining, refType: 'invoice', refId: invoice.id,
        notes: `متبقي فاتورة بيع ${invoice.invoice_no}`,
      });

      const journal = await postJournal(client, accountId, {
        description: `فاتورة بيع ${invoice.invoice_no}`,
        currency, sourceType: 'sale', sourceRef: invoice.invoice_no,
        lines: [
          { account_code: ACC.cash, debit: paid, memo: 'المقبوض' },
          { account_code: ACC.receivables, debit: remaining, memo: 'متبقي على العميل' },
          { account_code: ACC.salesRevenue, credit: total, memo: 'إيراد مبيعات' },
        ],
      });
      if (totalCost > 0) {
        await postJournal(client, accountId, {
          description: `تكلفة بضاعة مباعة — فاتورة ${invoice.invoice_no}`,
          currency, sourceType: 'sale', sourceRef: invoice.invoice_no,
          lines: [
            { account_code: ACC.cogs, debit: totalCost },
            { account_code: ACC.inventory, credit: totalCost },
          ],
        });
      }

      return { invoice, items: lines.map((l) => ({
        product_id: l.product.id, name: l.product.name, qty: l.qty,
        unit_price: l.unitPrice, imei: l.imei, line_total: l.lineTotal,
      })), debt, journal_entry: journal, remaining, currency };
    });

    res.status(201).json({ message: 'تم إتمام البيع', ...result });
  } catch (err) { next(err); }
});

// ---------------------------------------------------------------------
// مرتجع بيع / إشعار دائن: يعيد المخزون وIMEI (اختيارياً)، ويرد نقداً
// و/أو يخفّض دين العميل، ويعكس الإيراد (مرتجعات المبيعات) والتكلفة
// (مخزون مقابل تكلفة بضاعة) بقيود متوازنة بعملة الفاتورة نفسها
// ودون أي ضريبة. كل مرتجع يحمل رقم إشعار دائن (CN-...) وروابط
// قيوده. معاملة ذرية.
// الجسم: { items: [{invoice_item_id, qty, restock?}], refund_amount?,
//          method?, reason?, notes? }
// refund_amount الافتراضي: الأصغر بين إجمالي المرتجع والمدفوع فعلاً.
// ---------------------------------------------------------------------
async function createSaleReturn(req, res, next) {
  try {
    const accountId = req.auth.accountId;
    const invoiceId = validId(req.params.id);
    const body = req.body || {};
    const method = validMethod(body.method);
    if (!Array.isArray(body.items) || body.items.length === 0) {
      throw new HttpError(400, 'بنود المرتجع items مطلوبة وغير فارغة');
    }
    const items = body.items.map((it, i) => ({
      invoice_item_id: validId(it && it.invoice_item_id, `items[${i}].invoice_item_id`),
      qty: validQty(it && it.qty, `items[${i}].qty`),
      restock: !(it && it.restock === false),
    }));
    if (new Set(items.map((i) => i.invoice_item_id)).size !== items.length) {
      throw new HttpError(400, 'بند فاتورة مكرر داخل نفس المرتجع');
    }

    const result = await withTransaction(async (client) => {
      const invRes = await client.query(
        'SELECT * FROM invoices WHERE account_id = $1 AND id = $2 FOR UPDATE',
        [accountId, invoiceId]
      );
      if (invRes.rowCount === 0) throw new HttpError(404, 'الفاتورة غير موجودة');
      const invoice = invRes.rows[0];
      if (invoice.kind !== 'sale') throw new HttpError(400, 'المرتجع لفاتورة بيع فقط');
      if (invoice.status === 'cancelled' || invoice.status === 'returned') {
        throw new HttpError(409, `لا يمكن إرجاع فاتورة بحالة ${invoice.status}`);
      }
      const currency = invoice.currency;

      const lines = [];
      let total = 0;
      let totalCost = 0;
      for (const item of items) {
        const liRes = await client.query(
          `SELECT ii.*,
                  COALESCE((SELECT SUM(sri.qty) FROM sale_return_items sri
                             JOIN sale_returns sr
                               ON sr.account_id = sri.account_id AND sr.id = sri.return_id
                            WHERE sri.account_id = ii.account_id
                              AND sri.invoice_item_id = ii.id
                              AND sr.status = 'completed'), 0) AS returned_qty
             FROM invoice_items ii
            WHERE ii.account_id = $1 AND ii.id = $2 AND ii.invoice_id = $3`,
          [accountId, item.invoice_item_id, invoiceId]
        );
        if (liRes.rowCount === 0) {
          throw new HttpError(404, `بند فاتورة غير موجود في هذه الفاتورة: ${item.invoice_item_id}`);
        }
        const line = liRes.rows[0];
        const returnable = line.qty - Number(line.returned_qty);
        if (item.qty > returnable) {
          throw new HttpError(409, `كمية الإرجاع أكبر من القابل للإرجاع للبند ${line.description}: القابل ${returnable}`);
        }
        const unitPrice = round2(line.unit_price);
        const unitCost = line.unit_cost === null ? null : round2(line.unit_cost);
        total = round2(total + item.qty * unitPrice);
        if (unitCost !== null) totalCost = round2(totalCost + item.qty * unitCost);
        lines.push({ line, qty: item.qty, restock: item.restock, unitPrice, unitCost });
      }

      // سقف المرتجع: إجمالي الفاتورة بعد خصم ما أُرجع سابقاً
      const prevRes = await client.query(
        `SELECT COALESCE(SUM(total),0) AS returned_total,
                COALESCE(SUM(refund_amount),0) AS refunded
           FROM sale_returns
          WHERE account_id = $1 AND invoice_id = $2 AND status = 'completed'`,
        [accountId, invoiceId]
      );
      const prevReturned = round2(prevRes.rows[0].returned_total);
      const prevRefunded = round2(prevRes.rows[0].refunded);
      if (round2(prevReturned + total) > round2(invoice.total)) {
        throw new HttpError(400, 'إجمالي المرتجعات أكبر من إجمالي الفاتورة');
      }

      const maxRefund = round2(Math.min(total, Math.max(0, round2(invoice.paid_amount) - prevRefunded)));
      const refund = body.refund_amount === undefined || body.refund_amount === null
        ? maxRefund
        : validAmount(body.refund_amount, 'refund_amount');
      if (refund > total) throw new HttpError(400, 'المبلغ المردود نقداً أكبر من إجمالي المرتجع');
      if (refund > maxRefund) {
        throw new HttpError(400, `المبلغ المردود نقداً أكبر من المدفوع فعلاً القابل للرد (${maxRefund})`);
      }
      // الجزء غير المردود نقداً يخفّض ما على العميل
      const receivableReduction = round2(total - refund);
      const invoiceRemaining = round2(invoice.total - invoice.paid_amount);
      if (receivableReduction > invoiceRemaining) {
        throw new HttpError(400, 'الجزء غير المردود نقداً أكبر من المتبقي على العميل في الفاتورة');
      }

      const retRes = await client.query(
        `INSERT INTO sale_returns (account_id, invoice_id, customer_id, customer_name,
                                   currency, total, refund_amount, reason, notes)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) RETURNING *`,
        [accountId, invoiceId, invoice.customer_id, invoice.customer_name, currency,
         total, refund, validString(body.reason, 'reason', { max: 1000 }),
         validString(body.notes, 'notes', { max: 1000 })]
      );
      const saleReturn = retRes.rows[0];

      for (const l of lines) {
        await client.query(
          `INSERT INTO sale_return_items (account_id, return_id, invoice_item_id, product_id,
                                          description, imei, qty, unit_price, unit_cost, restocked)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)`,
          [accountId, saleReturn.id, l.line.id, l.line.product_id, l.line.description,
           l.line.imei, l.qty, l.unitPrice, l.unitCost, l.restock]
        );
        if (l.line.imei) {
          // إعادة IMEI للمخزون عند الإرجاع السليم، أو وسمه «مُرجع»
          // إن لم يُعد للمخزون (تالف مثلاً) — داخل الحساب نفسه فقط
          await client.query(
            `UPDATE product_imeis SET status = $4, updated_at = NOW()
              WHERE account_id = $1 AND imei = $2 AND status = 'sold'
                AND ($3::uuid IS NULL OR product_id = $3)`,
            [accountId, l.line.imei, l.line.product_id,
             l.restock ? 'in_stock' : 'returned']
          );
        } else if (l.restock && l.line.product_id) {
          await client.query(
            `UPDATE products SET qty_on_hand = qty_on_hand + $3, updated_at = NOW()
              WHERE account_id = $1 AND id = $2 AND tracking_type = 'qty'`,
            [accountId, l.line.product_id, l.qty]
          );
        }
      }

      // تخفيض دين العميل المرتبط بالفاتورة بقدر الجزء غير المردود نقداً
      if (receivableReduction > 0) {
        await client.query(
          `UPDATE debts
              SET paid_amount = LEAST(amount, paid_amount + $3),
                  status = CASE WHEN paid_amount + $3 >= amount THEN 'settled' ELSE 'partial' END,
                  updated_at = NOW()
            WHERE account_id = $1 AND ref_type = 'invoice' AND ref_id = $2
              AND party_type = 'customer' AND status IN ('open','partial')`,
          [accountId, invoiceId, receivableReduction]
        );
      }

      await recordTransaction(client, accountId, {
        type: 'refund', amount: refund, currency, category: 'مرتجعات مبيعات',
        partyName: invoice.customer_name, method, refType: 'sale_return', refId: saleReturn.id,
        notes: `رد مرتجع ${saleReturn.return_no} لفاتورة ${invoice.invoice_no}`,
      });

      const journal = await postJournal(client, accountId, {
        description: `مرتجع بيع ${saleReturn.return_no} — فاتورة ${invoice.invoice_no}`,
        currency, sourceType: 'sale_return', sourceRef: saleReturn.return_no,
        lines: [
          { account_code: ACC.salesReturns, debit: total, memo: 'مرتجع مبيعات' },
          { account_code: ACC.cash, credit: refund, memo: 'المردود نقداً للعميل' },
          { account_code: ACC.receivables, credit: receivableReduction, memo: 'تخفيض دين العميل' },
        ],
      });
      const restockedCost = round2(lines
        .filter((l) => l.restock && l.unitCost !== null)
        .reduce((s, l) => s + l.qty * l.unitCost, 0));
      let costJournal = null;
      if (restockedCost > 0) {
        costJournal = await postJournal(client, accountId, {
          description: `إعادة مخزون مرتجع ${saleReturn.return_no}`,
          currency, sourceType: 'sale_return', sourceRef: saleReturn.return_no,
          lines: [
            { account_code: ACC.inventory, debit: restockedCost },
            { account_code: ACC.cogs, credit: restockedCost },
          ],
        });
      }

      // ربط إشعار الدائن بقيوده العكسية (إيراد وتكلفة)
      const updRet = await client.query(
        `UPDATE sale_returns
            SET journal_entry_id = $3, cost_journal_entry_id = $4, updated_at = NOW()
          WHERE account_id = $1 AND id = $2 RETURNING *`,
        [accountId, saleReturn.id,
         journal ? journal.id : null, costJournal ? costJournal.id : null]
      );

      const fullyReturned = round2(prevReturned + total) >= round2(invoice.total);
      const updInv = await client.query(
        `UPDATE invoices SET status = $3, updated_at = NOW()
          WHERE account_id = $1 AND id = $2 RETURNING *`,
        [accountId, invoiceId, fullyReturned ? 'returned' : 'partially_returned']
      );

      return {
        sale_return: updRet.rows[0],
        credit_note: {
          number: updRet.rows[0].credit_note_no,
          return_no: updRet.rows[0].return_no,
          invoice_no: invoice.invoice_no,
          total, refund_amount: refund,
          receivable_reduction: receivableReduction, currency,
        },
        invoice: updInv.rows[0],
        journal_entry: journal, cost_journal_entry: costJournal,
        refund_amount: refund,
        receivable_reduction: receivableReduction, currency,
      };
    });

    res.status(201).json({ message: 'تم تسجيل مرتجع البيع وإصدار إشعار الدائن', ...result });
  } catch (err) { next(err); }
}
app.post('/api/sales/:id/returns', requireAuth, createSaleReturn);
// نفس العملية باسم إشعار الدائن
app.post('/api/sales/:id/credit-notes', requireAuth, createSaleReturn);

// ---------------------------------------------------------------------
// شراء: يزيد المخزون (كمية أو أجهزة IMEI) ويسجل الدفع والدين للمورد.
// الجسم: { supplier_id?, supplier_name?, currency, paid_amount?, method?,
//          items: [{product_id, qty, unit_cost, imeis?: [..]}] }
// paid_amount الافتراضي صفر (كامل المبلغ دين) ما لم يُرسل.
// ---------------------------------------------------------------------
app.post('/api/purchases', requireAuth, async (req, res, next) => {
  try {
    const accountId = req.auth.accountId;
    const body = req.body || {};
    const currency = validCurrency(body.currency);
    const method = validMethod(body.method);
    const supplierId = body.supplier_id ? validId(body.supplier_id, 'supplier_id') : null;
    const supplierName = validString(body.supplier_name, 'supplier_name', { max: 150 });
    const paid = validAmount(body.paid_amount, 'paid_amount') ?? 0;
    if (!Array.isArray(body.items) || body.items.length === 0) {
      throw new HttpError(400, 'بنود الشراء items مطلوبة وغير فارغة');
    }
    const items = body.items.map((it, i) => {
      const imeis = Array.isArray(it && it.imeis)
        ? it.imeis.map((x) => validString(x, `items[${i}].imeis`, { required: true, max: 30 }))
        : [];
      return {
        product_id: validId(it && it.product_id, `items[${i}].product_id`),
        qty: validQty(it && it.qty, `items[${i}].qty`),
        unit_cost: validAmount(it && it.unit_cost, `items[${i}].unit_cost`, { required: true }),
        imeis,
      };
    });

    const result = await withTransaction(async (client) => {
      const lines = [];
      let total = 0;

      for (const item of items) {
        const pRes = await client.query(
          'SELECT * FROM products WHERE account_id = $1 AND id = $2 FOR UPDATE',
          [accountId, item.product_id]
        );
        if (pRes.rowCount === 0) throw new HttpError(404, `منتج غير موجود: ${item.product_id}`);
        const product = pRes.rows[0];
        if (product.currency !== currency) {
          throw new HttpError(400, `عملة المنتج ${product.name} هي ${product.currency} ولا تطابق عملة الشراء ${currency}: العملات لا تُخلط`);
        }

        if (product.tracking_type === 'imei') {
          if (item.imeis.length !== item.qty) {
            throw new HttpError(400, `منتج IMEI يحتاج رقم IMEI لكل جهاز: ${product.name} (الكمية ${item.qty} والأرقام ${item.imeis.length})`);
          }
          if (new Set(item.imeis).size !== item.imeis.length) {
            throw new HttpError(400, 'أرقام IMEI مكررة داخل نفس عملية الشراء');
          }
          for (const imei of item.imeis) {
            await client.query(
              `INSERT INTO product_imeis (account_id, product_id, imei, status, warehouse_id, currency, cost)
               VALUES ($1, $2, $3, 'in_stock', $4, $5, $6)`,
              [accountId, product.id, imei, product.warehouse_id, currency, item.unit_cost]
            );
          }
        } else if (product.tracking_type === 'qty') {
          await client.query(
            `UPDATE products SET qty_on_hand = qty_on_hand + $3, cost_price = $4, updated_at = NOW()
              WHERE account_id = $1 AND id = $2`,
            [accountId, product.id, item.qty, item.unit_cost]
          );
        } else {
          throw new HttpError(400, `لا يمكن شراء مخزون لمنتج خدمة: ${product.name}`);
        }

        const lineTotal = round2(item.qty * item.unit_cost);
        total = round2(total + lineTotal);
        lines.push({ product, ...item, lineTotal });
      }

      if (paid > total) throw new HttpError(400, 'المبلغ المدفوع أكبر من إجمالي الشراء');
      const remaining = round2(total - paid);
      if (remaining > 0 && !supplierId) {
        throw new HttpError(400, 'الشراء بالآجل يحتاج مورداً مسجلاً supplier_id لتسجيل الدين له');
      }

      const purRes = await client.query(
        `INSERT INTO purchases (account_id, supplier_id, supplier_name, currency, total,
                                paid_amount, status, notes)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8) RETURNING *`,
        [accountId, supplierId, supplierName, currency, total, paid,
         remaining === 0 ? 'paid' : 'partial', validString(body.notes, 'notes', { max: 1000 })]
      );
      const purchase = purRes.rows[0];

      for (const line of lines) {
        if (line.imeis.length > 0) {
          for (const imei of line.imeis) {
            await client.query(
              `INSERT INTO purchase_items (account_id, purchase_id, product_id, description, imei, qty, unit_cost)
               VALUES ($1, $2, $3, $4, $5, 1, $6)`,
              [accountId, purchase.id, line.product.id, line.product.name, imei, line.unit_cost]
            );
          }
        } else {
          await client.query(
            `INSERT INTO purchase_items (account_id, purchase_id, product_id, description, qty, unit_cost)
             VALUES ($1, $2, $3, $4, $5, $6)`,
            [accountId, purchase.id, line.product.id, line.product.name, line.qty, line.unit_cost]
          );
        }
      }

      await recordTransaction(client, accountId, {
        type: 'payment', amount: paid, currency, category: 'مشتريات',
        partyName: supplierName, method, refType: 'purchase', refId: purchase.id,
        notes: `دفعة شراء ${purchase.purchase_no}`,
      });
      const debt = await recordDebt(client, accountId, {
        partyType: 'supplier', supplierId, partyName: supplierName, currency,
        amount: remaining, refType: 'purchase', refId: purchase.id,
        notes: `متبقي شراء ${purchase.purchase_no}`,
      });

      const journal = await postJournal(client, accountId, {
        description: `شراء مخزون ${purchase.purchase_no}`,
        currency, sourceType: 'purchase', sourceRef: purchase.purchase_no,
        lines: [
          { account_code: ACC.inventory, debit: total, memo: 'مخزون وارد' },
          { account_code: ACC.cash, credit: paid, memo: 'المدفوع للمورد' },
          { account_code: ACC.payables, credit: remaining, memo: 'مستحق للمورد' },
        ],
      });

      return { purchase, debt, journal_entry: journal, remaining, currency };
    });

    res.status(201).json({ message: 'تم تسجيل الشراء وزيادة المخزون', ...result });
  } catch (err) { next(err); }
});

// ---------------------------------------------------------------------
// قيد يومية يدوي متوازن بعملة واحدة
// الجسم: { description, currency, entry_date?, lines: [{account_code, debit, credit, memo?}] }
// ---------------------------------------------------------------------
app.post('/api/journal-entries', requireAuth, async (req, res, next) => {
  try {
    const body = req.body || {};
    const description = validString(body.description, 'description', { required: true, max: 1000 });
    const currency = validCurrency(body.currency);
    if (!Array.isArray(body.lines) || body.lines.length < 2) {
      throw new HttpError(400, 'القيد يحتاج سطرين على الأقل');
    }
    const lines = body.lines.map((l, i) => {
      const debit = validAmount(l && l.debit, `lines[${i}].debit`) ?? 0;
      const credit = validAmount(l && l.credit, `lines[${i}].credit`) ?? 0;
      if ((debit > 0) === (credit > 0)) {
        throw new HttpError(400, `سطر القيد ${i + 1}: يجب أن يكون مديناً أو دائناً فقط`);
      }
      return {
        account_code: validString(l && l.account_code, `lines[${i}].account_code`, { required: true, max: 20 }),
        debit, credit,
        memo: validString(l && l.memo, `lines[${i}].memo`, { max: 500 }),
      };
    });

    const entry = await withTransaction((client) => postJournal(client, req.auth.accountId, {
      description, currency, sourceType: 'manual', lines,
    }));
    if (!entry) throw new HttpError(400, 'قيد فارغ');
    res.status(201).json({ message: 'تم ترحيل القيد', journal_entry: entry, lines });
  } catch (err) { next(err); }
});

// ---------------------------------------------------------------------
// عقود شركات B2B: عقد لشركة وأسطول أجهزتها، بعملة واحدة، ورقم
// ضريبي اختياري يدخله المستخدم بنفسه (لا قيمة جاهزة ولا إلزام).
// فاتورة العقد تُصدر ذرياً وتُقيّد محاسبياً (نقد/ذمم مقابل إيرادات
// عقود الشركات 4200) دون أي ضريبة. كل شيء داخل حساب الجلسة فقط.
// ---------------------------------------------------------------------
const CONTRACT_STATUSES = ['draft', 'active', 'suspended', 'expired', 'completed', 'cancelled'];
const BILLING_CYCLES = ['monthly', 'quarterly', 'semiannual', 'annual', 'one_time'];
const dateStr = (v) => (v instanceof Date ? v.toISOString().slice(0, 10) : String(v).slice(0, 10));

app.post('/api/contracts', requireAuth, async (req, res, next) => {
  try {
    const body = req.body || {};
    const companyName = validString(body.company_name, 'company_name', { required: true, max: 200 });
    const startDate = validDate(body.start_date, 'start_date', { required: true });
    const endDate = validDate(body.end_date, 'end_date', { required: true });
    if (endDate < startDate) throw new HttpError(400, 'تاريخ نهاية العقد قبل تاريخ بدايته');
    const currency = validCurrency(body.currency);
    const contractValue = validAmount(body.contract_value, 'contract_value') ?? 0;
    const billingCycle = body.billing_cycle === undefined || body.billing_cycle === null || body.billing_cycle === ''
      ? 'annual' : String(body.billing_cycle);
    if (!BILLING_CYCLES.includes(billingCycle)) {
      throw new HttpError(400, `دورة فوترة غير معروفة: ${billingCycle} (المسموح: ${BILLING_CYCLES.join(', ')})`);
    }
    const status = body.status === undefined || body.status === null || body.status === ''
      ? 'draft' : String(body.status);
    if (!CONTRACT_STATUSES.includes(status)) {
      throw new HttpError(400, `حالة عقد غير معروفة: ${status} (المسموح: ${CONTRACT_STATUSES.join(', ')})`);
    }
    let devicesCount = 0;
    if (body.devices_count !== undefined && body.devices_count !== null && body.devices_count !== '') {
      devicesCount = Number(body.devices_count);
      if (!Number.isInteger(devicesCount) || devicesCount < 0) {
        throw new HttpError(400, 'devices_count يجب أن يكون عدداً صحيحاً لا يقل عن صفر');
      }
    }
    const customerId = body.customer_id ? validId(body.customer_id, 'customer_id') : null;

    const r = await requireDb().query(
      `INSERT INTO contracts (account_id, customer_id, company_name, company_tax_number,
                              contact_name, contact_phone, contact_email,
                              fleet_description, devices_count, service_description,
                              start_date, end_date, contract_value, currency,
                              billing_cycle, status, notes)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17)
       RETURNING *`,
      [req.auth.accountId, customerId, companyName,
       validString(body.company_tax_number, 'company_tax_number', { max: 40 }),
       validString(body.contact_name, 'contact_name', { max: 150 }),
       validString(body.contact_phone, 'contact_phone', { max: 30 }),
       validString(body.contact_email, 'contact_email', { max: 200 }),
       validString(body.fleet_description, 'fleet_description', { max: 2000 }),
       devicesCount,
       validString(body.service_description, 'service_description', { max: 2000 }),
       startDate, endDate, contractValue, currency, billingCycle, status,
       validString(body.notes, 'notes', { max: 2000 })]
    );
    res.status(201).json({ message: 'تم إنشاء العقد', contract: r.rows[0] });
  } catch (err) { next(err); }
});

app.get('/api/contracts', requireAuth, async (req, res, next) => {
  try {
    const status = req.query.status ? String(req.query.status) : null;
    if (status && !CONTRACT_STATUSES.includes(status)) {
      throw new HttpError(400, `حالة عقد غير معروفة: ${status}`);
    }
    const r = await requireDb().query(
      `SELECT c.*,
              COALESCE((SELECT SUM(ci.amount) FROM contract_invoices ci
                         JOIN invoices i ON i.account_id = ci.account_id AND i.id = ci.invoice_id
                        WHERE ci.account_id = c.account_id AND ci.contract_id = c.id
                          AND i.status <> 'cancelled'), 0) AS invoiced_total,
              (SELECT COUNT(*)::int FROM contract_devices cd
                WHERE cd.account_id = c.account_id AND cd.contract_id = c.id
                  AND cd.status = 'covered') AS devices_registered
         FROM contracts c
        WHERE c.account_id = $1 AND ($2::text IS NULL OR c.status = $2)
        ORDER BY c.created_at DESC LIMIT 500`,
      [req.auth.accountId, status]
    );
    res.json({ count: r.rowCount, contracts: r.rows });
  } catch (err) { next(err); }
});

app.get('/api/contracts/:id', requireAuth, async (req, res, next) => {
  try {
    const accountId = req.auth.accountId;
    const id = validId(req.params.id);
    const db = requireDb();
    const cRes = await db.query(
      'SELECT * FROM contracts WHERE account_id = $1 AND id = $2', [accountId, id]);
    if (cRes.rowCount === 0) throw new HttpError(404, 'العقد غير موجود');
    const [devices, invoices] = await Promise.all([
      db.query(
        `SELECT * FROM contract_devices
          WHERE account_id = $1 AND contract_id = $2 ORDER BY created_at`,
        [accountId, id]),
      db.query(
        `SELECT ci.*, i.invoice_no, i.status AS invoice_status,
                i.paid_amount, i.remaining, i.issued_at
           FROM contract_invoices ci
           JOIN invoices i ON i.account_id = ci.account_id AND i.id = ci.invoice_id
          WHERE ci.account_id = $1 AND ci.contract_id = $2
          ORDER BY ci.created_at DESC`,
        [accountId, id]),
    ]);
    const invoicedTotal = round2(invoices.rows
      .filter((row) => row.invoice_status !== 'cancelled')
      .reduce((sum, row) => sum + Number(row.amount), 0));
    res.json({
      contract: cRes.rows[0],
      devices: devices.rows,
      invoices: invoices.rows,
      invoiced_total: invoicedTotal,
      remaining_value: round2(Number(cRes.rows[0].contract_value) - invoicedTotal),
      currency: cRes.rows[0].currency,
    });
  } catch (err) { next(err); }
});

// إضافة جهاز إلى أسطول العقد (موديل ورقم IMEI اختياري)
app.post('/api/contracts/:id/devices', requireAuth, async (req, res, next) => {
  try {
    const accountId = req.auth.accountId;
    const id = validId(req.params.id);
    const body = req.body || {};
    const deviceModel = validString(body.device_model, 'device_model', { required: true, max: 150 });
    const imei = validString(body.imei, 'imei', { max: 30 });
    const db = requireDb();
    const cRes = await db.query(
      'SELECT id FROM contracts WHERE account_id = $1 AND id = $2', [accountId, id]);
    if (cRes.rowCount === 0) throw new HttpError(404, 'العقد غير موجود');
    const r = await db.query(
      `INSERT INTO contract_devices (account_id, contract_id, device_model, imei, notes)
       VALUES ($1, $2, $3, $4, $5) RETURNING *`,
      [accountId, id, deviceModel, imei,
       validString(body.notes, 'notes', { max: 1000 })]
    );
    res.status(201).json({ message: 'تمت إضافة الجهاز إلى أسطول العقد', device: r.rows[0] });
  } catch (err) { next(err); }
});

// إصدار فاتورة عقد ذرياً مع قيدها المحاسبي ودينها وحركتها النقدية.
// الجسم: { amount (مطلوب، بعملة العقد), paid_amount? (الافتراضي صفر
// والباقي دين على الشركة), method?, period_start?, period_end?,
// description?, notes? } — لا ضريبة في أي خطوة.
app.post('/api/contracts/:id/invoices', requireAuth, async (req, res, next) => {
  try {
    const accountId = req.auth.accountId;
    const id = validId(req.params.id);
    const body = req.body || {};
    const amount = validAmount(body.amount, 'amount', { required: true });
    if (amount <= 0) throw new HttpError(400, 'مبلغ فاتورة العقد يجب أن يكون أكبر من صفر');
    const paid = validAmount(body.paid_amount, 'paid_amount') ?? 0;
    if (paid > amount) throw new HttpError(400, 'المبلغ المدفوع أكبر من مبلغ فاتورة العقد');
    const method = validMethod(body.method);
    const periodStart = validDate(body.period_start, 'period_start');
    const periodEnd = validDate(body.period_end, 'period_end');
    if (periodStart && periodEnd && periodEnd < periodStart) {
      throw new HttpError(400, 'نهاية فترة الفاتورة قبل بدايتها');
    }
    const description = validString(body.description, 'description', { max: 250 });

    const result = await withTransaction(async (client) => {
      const cRes = await client.query(
        'SELECT * FROM contracts WHERE account_id = $1 AND id = $2 FOR UPDATE',
        [accountId, id]);
      if (cRes.rowCount === 0) throw new HttpError(404, 'العقد غير موجود');
      const contract = cRes.rows[0];
      if (contract.status !== 'active') {
        throw new HttpError(409, `لا تُصدر فاتورة لعقد بحالة ${contract.status}: فعّل العقد أولاً`);
      }
      const currency = contract.currency;
      if (periodStart && (periodStart < dateStr(contract.start_date)
          || periodStart > dateStr(contract.end_date))) {
        throw new HttpError(400, 'بداية فترة الفاتورة خارج مدة العقد');
      }
      if (periodEnd && (periodEnd < dateStr(contract.start_date)
          || periodEnd > dateStr(contract.end_date))) {
        throw new HttpError(400, 'نهاية فترة الفاتورة خارج مدة العقد');
      }

      const prevRes = await client.query(
        `SELECT COALESCE(SUM(ci.amount),0) AS invoiced
           FROM contract_invoices ci
           JOIN invoices i ON i.account_id = ci.account_id AND i.id = ci.invoice_id
          WHERE ci.account_id = $1 AND ci.contract_id = $2 AND i.status <> 'cancelled'`,
        [accountId, id]);
      const prevInvoiced = round2(prevRes.rows[0].invoiced);
      const contractValue = round2(contract.contract_value);
      if (contractValue > 0 && round2(prevInvoiced + amount) > contractValue) {
        throw new HttpError(400,
          `مجموع فواتير العقد (${round2(prevInvoiced + amount)}) أكبر من قيمة العقد (${contractValue}): عدّل قيمة العقد أولاً إن اتفقتما على زيادة`);
      }
      const remaining = round2(amount - paid);

      const invRes = await client.query(
        `INSERT INTO invoices (account_id, kind, customer_id, customer_name, currency,
                               subtotal, discount, total, paid_amount, status, source_ref, notes)
         VALUES ($1, 'contract', $2, $3, $4, $5, 0, $5, $6, $7, $8, $9) RETURNING *`,
        [accountId, contract.customer_id, contract.company_name, currency, amount, paid,
         remaining === 0 ? 'paid' : (paid > 0 ? 'partial' : 'issued'),
         contract.contract_no,
         validString(body.notes, 'notes', { max: 1000 })]);
      const invoice = invRes.rows[0];

      await client.query(
        `INSERT INTO invoice_items (account_id, invoice_id, description, qty, unit_price)
         VALUES ($1, $2, $3, 1, $4)`,
        [accountId, invoice.id,
         description || `فاتورة عقد ${contract.contract_no} — ${contract.company_name}`,
         amount]);

      const ciRes = await client.query(
        `INSERT INTO contract_invoices (account_id, contract_id, invoice_id,
                                        period_start, period_end, amount, currency, notes)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8) RETURNING *`,
        [accountId, id, invoice.id, periodStart, periodEnd, amount, currency,
         validString(body.notes, 'notes', { max: 1000 })]);

      await recordTransaction(client, accountId, {
        type: 'income', amount: paid, currency, category: 'عقود شركات',
        partyName: contract.company_name, method,
        refType: 'invoice', refId: invoice.id,
        notes: `دفعة فاتورة عقد ${invoice.invoice_no} (${contract.contract_no})`,
      });
      const debt = await recordDebt(client, accountId, {
        partyType: 'customer', customerId: contract.customer_id,
        partyName: contract.company_name, currency, amount: remaining,
        refType: 'invoice', refId: invoice.id,
        notes: `متبقي فاتورة عقد ${invoice.invoice_no} (${contract.contract_no})`,
      });

      // حساب إيرادات العقود قد لا يوجد في حسابات أُنشئت قبل v5
      await client.query(
        `INSERT INTO chart_accounts (account_id, code, name, account_type, opening_balance)
         VALUES ($1, $2, 'إيرادات عقود الشركات', 'revenue', 0)
         ON CONFLICT (account_id, code) DO NOTHING`,
        [accountId, ACC.contractRevenue]);

      const journal = await postJournal(client, accountId, {
        description: `فاتورة عقد ${contract.contract_no} — ${invoice.invoice_no} (${contract.company_name})`,
        currency, sourceType: 'contract', sourceRef: contract.contract_no,
        lines: [
          { account_code: ACC.cash, debit: paid, memo: 'المقبوض من الشركة' },
          { account_code: ACC.receivables, debit: remaining, memo: 'مستحق على الشركة' },
          { account_code: ACC.contractRevenue, credit: amount, memo: 'إيراد عقد شركة' },
        ],
      });

      return {
        contract, invoice, contract_invoice: ciRes.rows[0], debt,
        journal_entry: journal, remaining, currency,
        invoiced_total: round2(prevInvoiced + amount),
        remaining_value: contractValue > 0
          ? round2(contractValue - prevInvoiced - amount) : null,
      };
    });

    res.status(201).json({ message: 'تم إصدار فاتورة العقد وتقييدها محاسبياً', ...result });
  } catch (err) { next(err); }
});

// ---------------------------------------------------------------------
// فحص ضمان/تغطية IMEI: يبحث في سجلات حساب الجلسة نفسه فقط
// (مخزون IMEI، فواتير بيع، تذاكر صيانة وضمانها، أجهزة عقود الشركات)
// ولا يرى أي حساب آخر. إن لم يوجد الرقم في أي سجل يعيد بصدق
// found=false و«غير موجود» — لا شهادة ولا أصالة مُدّعاة من العدم.
// GET /api/warranty/imei/:imei
// ---------------------------------------------------------------------
app.get('/api/warranty/imei/:imei', requireAuth, async (req, res, next) => {
  try {
    const accountId = req.auth.accountId;
    const imei = validString(req.params.imei, 'imei', { required: true, max: 30 });
    if (!/^[A-Za-z0-9][A-Za-z0-9-]{3,29}$/.test(imei)) {
      throw new HttpError(400, 'صيغة رقم IMEI غير صالحة');
    }
    const db = requireDb();
    const [device, sales, repairs, contracts] = await Promise.all([
      db.query(
        `SELECT pi.imei, pi.status, pi.currency, pi.created_at,
                p.name AS product_name, w.name AS warehouse_name
           FROM product_imeis pi
           JOIN products p ON p.account_id = pi.account_id AND p.id = pi.product_id
           LEFT JOIN warehouses w ON w.account_id = pi.account_id AND w.id = pi.warehouse_id
          WHERE pi.account_id = $1 AND pi.imei = $2`,
        [accountId, imei]),
      db.query(
        `SELECT i.invoice_no, i.kind, i.status, i.currency, i.customer_name,
                i.issued_at, ii.description, ii.unit_price
           FROM invoice_items ii
           JOIN invoices i ON i.account_id = ii.account_id AND i.id = ii.invoice_id
          WHERE ii.account_id = $1 AND ii.imei = $2
          ORDER BY i.issued_at DESC LIMIT 20`,
        [accountId, imei]),
      db.query(
        `SELECT ticket_no, device_model, status, customer_name, currency,
                warranty_days, warranty_until,
                (warranty_until IS NOT NULL AND warranty_until >= CURRENT_DATE)
                  AS warranty_active,
                delivered_at, created_at
           FROM repair_tickets
          WHERE account_id = $1 AND imei_or_serial = $2
          ORDER BY created_at DESC LIMIT 20`,
        [accountId, imei]),
      db.query(
        `SELECT c.contract_no, c.company_name, c.status AS contract_status,
                c.start_date, c.end_date, cd.device_model, cd.status AS device_status,
                (c.status = 'active' AND cd.status = 'covered'
                 AND CURRENT_DATE BETWEEN c.start_date AND c.end_date)
                  AS coverage_active
           FROM contract_devices cd
           JOIN contracts c ON c.account_id = cd.account_id AND c.id = cd.contract_id
          WHERE cd.account_id = $1 AND cd.imei = $2
          ORDER BY c.created_at DESC LIMIT 20`,
        [accountId, imei]),
    ]);

    const found = device.rowCount > 0 || sales.rowCount > 0
      || repairs.rowCount > 0 || contracts.rowCount > 0;
    if (!found) {
      return res.json({
        found: false,
        imei,
        warranty: { status: 'not_found', until: null },
        message: 'غير موجود: لا يوجد أي سجل لهذا الرقم في حسابك (لا مخزون ولا بيع ولا صيانة ولا عقد)',
        device: null, sales: [], repairs: [], contracts: [],
      });
    }

    const warrantyRepair = repairs.rows.find((row) => row.warranty_until);
    const activeContract = contracts.rows.find((row) => row.coverage_active);
    let warranty;
    if (warrantyRepair) {
      warranty = {
        status: warrantyRepair.warranty_active ? 'active' : 'expired',
        until: dateStr(warrantyRepair.warranty_until),
        source: `تذكرة صيانة ${warrantyRepair.ticket_no}`,
      };
    } else if (activeContract) {
      warranty = {
        status: 'covered_by_contract',
        until: dateStr(activeContract.end_date),
        source: `عقد ${activeContract.contract_no} — ${activeContract.company_name}`,
      };
    } else {
      warranty = {
        status: 'unknown',
        until: null,
        source: null,
      };
    }

    return res.json({
      found: true,
      imei,
      warranty,
      message: warranty.status === 'active'
        ? `الضمان سارٍ حتى ${warranty.until} (${warranty.source})`
        : warranty.status === 'expired'
          ? `الضمان منتهٍ منذ ${warranty.until} (${warranty.source})`
          : warranty.status === 'covered_by_contract'
            ? `الجهاز مشمول بعقد سارٍ حتى ${warranty.until} (${warranty.source})`
            : 'الجهاز موجود في سجلات حسابك، لكن لا يوجد سجل ضمان له — لا يمكن تأكيد ضمان غير مسجل',
      device: device.rows[0] || null,
      sales: sales.rows,
      repairs: repairs.rows,
      contracts: contracts.rows,
    });
  } catch (err) { next(err); }
});

// ---------------------------------------------------------------------
// تقارير أساسية — كل عملة على حدة، ولا تُجمع العملات أبداً.
// GET /api/reports/summary?from=YYYY-MM-DD&to=YYYY-MM-DD
// ---------------------------------------------------------------------
app.get('/api/reports/summary', requireAuth, async (req, res, next) => {
  try {
    const db = requireDb();
    const accountId = req.auth.accountId;
    const dateRe = /^\d{4}-\d{2}-\d{2}$/;
    const from = req.query.from ? String(req.query.from) : null;
    const to = req.query.to ? String(req.query.to) : null;
    if ((from && !dateRe.test(from)) || (to && !dateRe.test(to))) {
      throw new HttpError(400, 'صيغة التاريخ يجب أن تكون YYYY-MM-DD');
    }
    const range = (col) => `
      AND ($2::date IS NULL OR ${col} >= $2::date)
      AND ($3::date IS NULL OR ${col} < ($3::date + INTERVAL '1 day'))`;
    const params = [accountId, from, to];

    const [invoices, returns, purchases, cash, debts, tickets, stock, contracts] = await Promise.all([
      db.query(
        `SELECT currency, kind, COUNT(*)::int AS count,
                COALESCE(SUM(total),0) AS total,
                COALESCE(SUM(paid_amount),0) AS paid,
                COALESCE(SUM(remaining),0) AS remaining
           FROM invoices
          WHERE account_id = $1 AND status <> 'cancelled' ${range('issued_at')}
          GROUP BY currency, kind ORDER BY currency, kind`, params),
      db.query(
        `SELECT currency, COUNT(*)::int AS count,
                COALESCE(SUM(total),0) AS total,
                COALESCE(SUM(refund_amount),0) AS refunded
           FROM sale_returns
          WHERE account_id = $1 AND status = 'completed' ${range('returned_at')}
          GROUP BY currency ORDER BY currency`, params),
      db.query(
        `SELECT currency, COUNT(*)::int AS count,
                COALESCE(SUM(total),0) AS total,
                COALESCE(SUM(paid_amount),0) AS paid,
                COALESCE(SUM(remaining),0) AS remaining
           FROM purchases
          WHERE account_id = $1 AND status <> 'cancelled' ${range('purchased_at')}
          GROUP BY currency ORDER BY currency`, params),
      db.query(
        `SELECT currency, type, COUNT(*)::int AS count,
                COALESCE(SUM(amount),0) AS total
           FROM transactions
          WHERE account_id = $1 ${range('occurred_at')}
          GROUP BY currency, type ORDER BY currency, type`, params),
      db.query(
        `SELECT currency, party_type, COUNT(*)::int AS count,
                COALESCE(SUM(remaining),0) AS remaining
           FROM debts
          WHERE account_id = $1 AND status IN ('open','partial')
          GROUP BY currency, party_type ORDER BY currency, party_type`, [accountId]),
      db.query(
        `SELECT status, COUNT(*)::int AS count
           FROM repair_tickets WHERE account_id = $1
          GROUP BY status ORDER BY status`, [accountId]),
      db.query(
        `SELECT COUNT(*) FILTER (WHERE tracking_type = 'qty' AND qty_on_hand = 0)::int AS out_of_stock,
                (SELECT COUNT(*)::int FROM product_imeis
                  WHERE account_id = $1 AND status = 'in_stock') AS imei_in_stock
           FROM products WHERE account_id = $1 AND is_active`, [accountId]),
      db.query(
        `SELECT c.currency, c.status, COUNT(*)::int AS count,
                COALESCE(SUM(c.contract_value),0) AS contract_value,
                COALESCE(SUM(COALESCE(ci.invoiced,0)),0) AS invoiced_total
           FROM contracts c
           LEFT JOIN (
             SELECT ci2.contract_id, SUM(ci2.amount) AS invoiced
               FROM contract_invoices ci2
               JOIN invoices i ON i.account_id = ci2.account_id AND i.id = ci2.invoice_id
              WHERE ci2.account_id = $1 AND i.status <> 'cancelled'
              GROUP BY ci2.contract_id
           ) ci ON ci.contract_id = c.id
          WHERE c.account_id = $1
          GROUP BY c.currency, c.status ORDER BY c.currency, c.status`, [accountId]),
    ]);

    res.json({
      account_id: accountId,
      from, to,
      note: 'كل عملة منفصلة ولا تُجمع مع غيرها',
      invoices_by_currency: invoices.rows,
      sale_returns_by_currency: returns.rows,
      purchases_by_currency: purchases.rows,
      cash_movements_by_currency: cash.rows,
      open_debts_by_currency: debts.rows,
      repair_tickets_by_status: tickets.rows,
      stock: stock.rows[0],
      contracts_by_currency: contracts.rows,
    });
  } catch (err) { next(err); }
});


// ---------------------------------------------------------------------
// مسارات الإصدار v6.0.0: جسر المزامنة المعزول + إقفال الصندوق Z + الأقساط
// ---------------------------------------------------------------------
app.post('/api/sync/push', requireAuth, async (req, res, next) => {
  try {
    const { accountId, userId } = req.auth;
    const snapshot = req.body && req.body.snapshot;
    if (!snapshot || typeof snapshot !== 'object' || Array.isArray(snapshot) ||
        !snapshot.settings || typeof snapshot.settings !== 'object') {
      throw new HttpError(400, 'بيانات اللقطة غير صالحة');
    }
    for (const k of ['products','customers','suppliers','sales','purchases','tickets',
      'transactions','debts','journal','returns','contracts','contractInvoices',
      'installments','stockMovements','cashClosings','staff','auditLog','warrantyClaims',
      'branches','payrolls','payrollRuns','attendance','loyaltyLog','parkedCarts','quotes','purchaseOrders','buybacks','buybackContracts','supplierRma','currencyExchanges','drivers','deliveryOrders','fiscalClosings','whatsappLogs','deliveryZones','bundles','recurringExpenses','vouchers','serviceSubscriptions','paymentMethods','paymentLinks','webOrders','customerRatings','storeDocuments','aiDiagLogs','paymentSessions','repairBookings','branchTransfers','bankReconciliations','liveNotifications','tradeInDeals','telecomOperators','telecomTxs','deviceHarvests','partnerLabs','outsourcedRepairs','workshopAssets','vanTrips']) {
      if (snapshot[k] !== undefined && !Array.isArray(snapshot[k])) {
        throw new HttpError(400, `بيانات اللقطة غير صالحة: الحقل ${k} يجب أن يكون قائمة`);
      }
    }
    stripWhatsappSecrets(snapshot);
    // لا تُخزَّن أي رموز PIN صريحة على الخادم حتى لو أرسلها عميل قديم
    if (Array.isArray(snapshot.staff)) {
      snapshot.staff = snapshot.staff.map((m) => {
        if (m && typeof m === 'object' && 'pin' in m) { const c = { ...m }; delete c.pin; return c; }
        return m;
      });
    }
    const ver = validString(req.body.version || VERSION, 'version', { max: 20 });
    const deviceId = validString(req.body.device_id, 'device_id', { max: 64 }) || null;
    const deviceName = validString(req.body.device_name, 'device_name', { max: 120 }) || null;
    const baseRevision = Number.isFinite(Number(req.body.base_revision)) ? Number(req.body.base_revision) : null;
    const row = await withTransaction(async (client) => {
      // كشف تعارض v11: رفض الكتابة فوق مراجعة أحدث من جهاز آخر ما لم يُطلب الفرض صراحة
      if (!req.body.force && baseRevision !== null && deviceId) {
        await client.query('SAVEPOINT rev_chk');
        try {
          const cur = await client.query(
            'SELECT sync_revision, last_device_id, last_device_name FROM account_snapshots WHERE account_id = $1',
            [accountId]);
          await client.query('RELEASE SAVEPOINT rev_chk');
          const curRev = cur.rowCount ? Number(cur.rows[0].sync_revision) || 0 : 0;
          const curDev = cur.rowCount ? cur.rows[0].last_device_id : null;
          const snapRev = snapshot.settings ? Number(snapshot.settings.syncRevision) || 0 : 0;
          if (curRev > baseRevision && curDev && curDev !== deviceId && snapRev <= curRev) {
            throw new HttpError(409, 'تعارض مزامنة: توجد مراجعة أحدث على الخادم من جهاز آخر — اسحبها أولاً أو اعتمد نسختك صراحة');
          }
        } catch (e) {
          if (e instanceof HttpError) throw e;
          await client.query('ROLLBACK TO SAVEPOINT rev_chk');
          await client.query('RELEASE SAVEPOINT rev_chk');
        }
      }
      const up = await client.query(
        `INSERT INTO account_snapshots (account_id, app_version, snapshot_json, updated_by, updated_at)
         VALUES ($1, $2, $3::jsonb, $4, NOW())
         ON CONFLICT (account_id) DO UPDATE
           SET app_version = EXCLUDED.app_version,
               snapshot_json = EXCLUDED.snapshot_json,
               updated_by = EXCLUDED.updated_by,
               updated_at = NOW()
         RETURNING updated_at, app_version`,
        [accountId, ver, JSON.stringify(snapshot), userId]
      );
      // تسجيل الجهاز ومراجعة المزامنة v11 (اختياري: غياب جداول v11 لا يُفشل المزامنة)
      if (deviceId) {
        await client.query('SAVEPOINT dev_reg');
        try {
          const snapRev2 = snapshot.settings ? Number(snapshot.settings.syncRevision) || 0 : 0;
          await client.query(
            `UPDATE account_snapshots SET sync_revision = GREATEST(sync_revision, $2),
               last_device_id = $3, last_device_name = $4 WHERE account_id = $1`,
            [accountId, snapRev2, deviceId, deviceName]);
          await client.query(
            `INSERT INTO sync_devices (account_id, device_id, device_name, app_version, last_sync_at)
             VALUES ($1, $2, $3, $4, NOW())
             ON CONFLICT (account_id, device_id) DO UPDATE
               SET device_name = EXCLUDED.device_name, app_version = EXCLUDED.app_version, last_sync_at = NOW()`,
            [accountId, deviceId, deviceName || deviceId, ver]);
          await client.query('RELEASE SAVEPOINT dev_reg');
        } catch (e) {
          await client.query('ROLLBACK TO SAVEPOINT dev_reg');
          await client.query('RELEASE SAVEPOINT dev_reg');
          console.error('[sync] تعذّر تسجيل الجهاز (طبّق schema_v11_patch.sql أو فعّل AUTO_MIGRATE):', e.message);
        }
      }
      // فهرسة البوابات اختيارية: غياب جداول v10 في قاعدة قديمة لا يُفشل المزامنة
      await client.query('SAVEPOINT portal_idx');
      try {
        await indexPublicTokensFromSnapshot(client, accountId, snapshot);
        await client.query('RELEASE SAVEPOINT portal_idx');
      } catch (e) {
        await client.query('ROLLBACK TO SAVEPOINT portal_idx');
        await client.query('RELEASE SAVEPOINT portal_idx');
        console.error('[portal] تعذّرت فهرسة روابط البوابة (طبّق schema_v10_patch.sql أو فعّل AUTO_MIGRATE):', e.message);
      }
      await client.query(
        `INSERT INTO audit_logs (account_id, user_id, action, details)
         VALUES ($1, $2, 'sync_push', $3)`,
        [accountId, userId, `رفع لقطة بيانات الإصدار ${ver}`]
      );
      return up.rows[0];
    });
    notifyLiveSyncSubscribers(accountId, { updated_at: row.updated_at, version: row.app_version, device_id: deviceId, device_name: deviceName, sync_revision: snapshot.settings ? Number(snapshot.settings.syncRevision) || 0 : 0 });
    res.json({ status: 'ok', updated_at: row.updated_at, version: row.app_version });
  } catch (err) { next(err); }
});

app.get('/api/sync/pull', requireAuth, async (req, res, next) => {
  try {
    const db = requireDb();
    let r;
    try {
      r = await db.query(
        `SELECT app_version, snapshot_json, updated_at, sync_revision, last_device_id, last_device_name
           FROM account_snapshots WHERE account_id = $1`,
        [req.auth.accountId]
      );
    } catch (_) { // قاعدة قبل v11: أعمدة المراجعة غير موجودة بعد
      r = await db.query(
        `SELECT app_version, snapshot_json, updated_at
           FROM account_snapshots WHERE account_id = $1`,
        [req.auth.accountId]
      );
    }
    if (r.rowCount === 0) return res.json({ snapshot: null });
    res.json({
      version: r.rows[0].app_version,
      updated_at: r.rows[0].updated_at,
      sync_revision: r.rows[0].sync_revision !== undefined ? Number(r.rows[0].sync_revision) : null,
      last_device_id: r.rows[0].last_device_id || null,
      last_device_name: r.rows[0].last_device_name || null,
      snapshot: r.rows[0].snapshot_json,
    });
  } catch (err) { next(err); }
});

app.post('/api/cash-closings', requireAuth, async (req, res, next) => {
  try {
    const { accountId, userId } = req.auth;
    const body = req.body || {};
    const currency = validCurrency(body.currency);
    const expected = validAmount(body.expected_balance, 'expected_balance', { min: -1e12, required: true });
    const counted = validAmount(body.counted_balance, 'counted_balance', { min: 0, required: true });
    const variance = round2(counted - expected);
    const closingNo = validString(body.closing_no || `Z-${Date.now()}`, 'closing_no', { required: true, max: 30 });
    const notes = validString(body.notes, 'notes', { max: 500 });

    const saved = await withTransaction(async (client) => {
      let jeId = null;
      if (variance !== 0 && body.auto_adjust) {
        const amt = Math.abs(variance);
        const je = await postJournal(client, accountId, {
          description: `تسوية إقفال صندوق ${closingNo}`,
          currency,
          sourceType: 'cash_closing',
          sourceRef: closingNo,
          lines: variance < 0
            ? [{ account_code: '5200', debit: amt, credit: 0 }, { account_code: ACC.cash, debit: 0, credit: amt }]
            : [{ account_code: ACC.cash, debit: amt, credit: 0 }, { account_code: '4000', debit: 0, credit: amt }],
        });
        if (je) jeId = je.id;
      }
      const ins = await client.query(
        `INSERT INTO cash_closings
           (account_id, closing_no, currency, expected_balance, counted_balance, variance, journal_entry_id, notes, closed_by)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9) RETURNING *`,
        [accountId, closingNo, currency, expected, counted, variance, jeId, notes, userId]
      );
      return ins.rows[0];
    });
    res.status(201).json(saved);
  } catch (err) { next(err); }
});

app.get('/api/cash-closings', requireAuth, async (req, res, next) => {
  try {
    const db = requireDb();
    const r = await db.query(
      `SELECT * FROM cash_closings WHERE account_id = $1 ORDER BY created_at DESC LIMIT 100`,
      [req.auth.accountId]
    );
    res.json({ count: r.rowCount, rows: r.rows });
  } catch (err) { next(err); }
});

app.get('/api/audit-logs', requireAuth, async (req, res, next) => {
  try {
    const db = requireDb();
    const r = await db.query(
      `SELECT * FROM audit_logs WHERE account_id = $1 ORDER BY created_at DESC LIMIT 200`,
      [req.auth.accountId]
    );
    res.json({ count: r.rowCount, rows: r.rows });
  } catch (err) { next(err); }
});


// ---------------------------------------------------------------------
// مسارات الإصدار v7.0.0: التقسيط المحاسبي الذري + مطالبات الضمان
// ---------------------------------------------------------------------
app.get('/api/installments', requireAuth, async (req, res, next) => {
  try {
    const db = requireDb();
    const plans = await db.query(
      'SELECT * FROM installment_plans WHERE account_id = $1 ORDER BY created_at DESC LIMIT 200',
      [req.auth.accountId]
    );
    const items = await db.query(
      'SELECT * FROM installment_items WHERE account_id = $1 ORDER BY seq_no ASC',
      [req.auth.accountId]
    );
    const byPlan = new Map();
    for (const it of items.rows) {
      if (!byPlan.has(it.plan_id)) byPlan.set(it.plan_id, []);
      byPlan.get(it.plan_id).push(it);
    }
    res.json({
      count: plans.rowCount,
      rows: plans.rows.map((p) => ({ ...p, items: byPlan.get(p.id) || [] })),
    });
  } catch (err) { next(err); }
});

app.post('/api/installments', requireAuth, async (req, res, next) => {
  try {
    const accountId = req.auth.accountId;
    const body = req.body || {};
    const invoiceId = validId(body.invoice_id, 'invoice_id');
    const count = Math.min(60, validQty(body.count, 'count'));
    const frequency = body.frequency === 'weekly' ? 'weekly' : 'monthly';
    const firstDue = validDate(body.first_due_date, 'first_due_date', { required: true });
    const notes = validString(body.notes, 'notes', { max: 500 });

    const created = await withTransaction(async (client) => {
      const invRes = await client.query(
        'SELECT * FROM invoices WHERE account_id = $1 AND id = $2 FOR UPDATE',
        [accountId, invoiceId]
      );
      if (invRes.rowCount === 0) throw new HttpError(404, 'الفاتورة غير موجودة');
      const inv = invRes.rows[0];
      const rem = round2(Number(inv.total) - Number(inv.paid_amount));
      if (rem <= 0) throw new HttpError(400, 'الفاتورة مسددة بالكامل ولا يوجد متبقٍّ لتقسيطه');

      const dup = await client.query(
        `SELECT 1 FROM installment_plans WHERE account_id = $1 AND invoice_id = $2 AND status = 'active'`,
        [accountId, invoiceId]
      );
      if (dup.rowCount > 0) throw new HttpError(409, 'توجد خطة تقسيط نشطة لهذه الفاتورة بالفعل');

      const planNo = `INS-${Date.now()}-${Math.floor(Math.random() * 1e6)}`;
      const pRes = await client.query(
        `INSERT INTO installment_plans
           (account_id, plan_no, invoice_id, customer_id, currency, total_scheduled, frequency, notes)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8) RETURNING *`,
        [accountId, planNo, invoiceId, inv.customer_id, inv.currency, rem, frequency, notes]
      );
      const plan = pRes.rows[0];
      const each = round2(Math.floor((rem / count) * 100) / 100);
      const items = [];
      for (let i = 0; i < count; i++) {
        const amt = i === count - 1 ? round2(rem - each * (count - 1)) : each;
        const intervalSql = frequency === 'weekly' ? `${i * 7} days` : `${i} months`;
        const itRes = await client.query(
          `INSERT INTO installment_items (account_id, plan_id, seq_no, due_date, amount)
           VALUES ($1, $2, $3, ($4::date + $5::interval)::date, $6) RETURNING *`,
          [accountId, plan.id, i + 1, firstDue, intervalSql, amt]
        );
        items.push(itRes.rows[0]);
      }
      return { ...plan, items };
    });
    res.status(201).json(created);
  } catch (err) { next(err); }
});

app.post('/api/installments/:planId/items/:itemId/pay', requireAuth, async (req, res, next) => {
  try {
    const accountId = req.auth.accountId;
    const planId = validId(req.params.planId, 'planId');
    const itemId = validId(req.params.itemId, 'itemId');
    const amount = validAmount(req.body && req.body.amount, 'amount', { min: 0.01, required: true });
    const method = validMethod(req.body && req.body.method);

    const out = await withTransaction(async (client) => {
      const plRes = await client.query(
        'SELECT * FROM installment_plans WHERE account_id = $1 AND id = $2 FOR UPDATE',
        [accountId, planId]
      );
      if (plRes.rowCount === 0) throw new HttpError(404, 'خطة التقسيط غير موجودة');
      const plan = plRes.rows[0];
      if (plan.status !== 'active') throw new HttpError(409, 'خطة التقسيط ليست نشطة');

      const itRes = await client.query(
        'SELECT * FROM installment_items WHERE account_id = $1 AND plan_id = $2 AND id = $3 FOR UPDATE',
        [accountId, planId, itemId]
      );
      if (itRes.rowCount === 0) throw new HttpError(404, 'القسط غير موجود');
      const item = itRes.rows[0];
      const itemRem = round2(Number(item.amount) - Number(item.paid_amount));
      if (amount > itemRem) throw new HttpError(400, `المبلغ يتجاوز متبقي القسط (${itemRem})`);

      await client.query(
        `UPDATE installment_items SET paid_amount = paid_amount + $1, paid_at = NOW()
          WHERE account_id = $2 AND id = $3`,
        [amount, accountId, itemId]
      );
      await client.query(
        `UPDATE invoices
            SET paid_amount = paid_amount + $1,
                status = CASE WHEN paid_amount + $1 >= total THEN 'paid' ELSE 'partial' END,
                updated_at = NOW()
          WHERE account_id = $2 AND id = $3`,
        [amount, accountId, plan.invoice_id]
      );
      await client.query(
        `UPDATE debts
            SET paid_amount = LEAST(amount, paid_amount + $1),
                status = CASE WHEN paid_amount + $1 >= amount THEN 'settled' ELSE 'partial' END,
                updated_at = NOW()
          WHERE account_id = $2 AND ref_type = 'invoice' AND ref_id = $3 AND status <> 'cancelled'`,
        [amount, accountId, plan.invoice_id]
      );

      await recordTransaction(client, accountId, {
        type: 'receipt', amount, currency: plan.currency, category: 'installment',
        method, refType: 'installment_item', refId: itemId,
        notes: `سداد قسط #${item.seq_no} من خطة ${plan.plan_no}`,
      });
      await postJournal(client, accountId, {
        description: `تحصيل قسط #${item.seq_no} — ${plan.plan_no}`,
        currency: plan.currency, sourceType: 'installment', sourceRef: plan.plan_no,
        lines: [
          { account_code: ACC.cash, debit: amount, credit: 0 },
          { account_code: ACC.receivables, debit: 0, credit: amount },
        ],
      });

      const leftRes = await client.query(
        `SELECT COUNT(*)::int AS open_cnt FROM installment_items
          WHERE account_id = $1 AND plan_id = $2 AND paid_amount < amount`,
        [accountId, planId]
      );
      if (leftRes.rows[0].open_cnt === 0) {
        await client.query(
          `UPDATE installment_plans SET status = 'completed' WHERE account_id = $1 AND id = $2`,
          [accountId, planId]
        );
      }
      return { status: 'ok', plan_no: plan.plan_no, seq_no: item.seq_no, paid_now: amount };
    });
    res.json(out);
  } catch (err) { next(err); }
});

app.get('/api/warranty-claims', requireAuth, async (req, res, next) => {
  try {
    const db = requireDb();
    const r = await db.query(
      'SELECT * FROM warranty_claims WHERE account_id = $1 ORDER BY created_at DESC LIMIT 200',
      [req.auth.accountId]
    );
    res.json({ count: r.rowCount, rows: r.rows });
  } catch (err) { next(err); }
});

app.post('/api/warranty-claims', requireAuth, async (req, res, next) => {
  try {
    const accountId = req.auth.accountId;
    const body = req.body || {};
    const ticketId = validId(body.ticket_id, 'ticket_id');
    const issue = validString(body.issue, 'issue', { required: true, max: 1000 });
    const db = requireDb();
    const tRes = await db.query(
      'SELECT customer_name, device_model, imei_or_serial FROM repair_tickets WHERE account_id = $1 AND id = $2',
      [accountId, ticketId]
    );
    if (tRes.rowCount === 0) throw new HttpError(404, 'تذكرة الصيانة الأصلية غير موجودة');
    const tk = tRes.rows[0];
    const r = await db.query(
      `INSERT INTO warranty_claims (account_id, ticket_id, customer_name, device_model, imei, issue)
       VALUES ($1,$2,$3,$4,$5,$6) RETURNING *`,
      [accountId, ticketId, tk.customer_name, tk.device_model, tk.imei_or_serial, issue]
    );
    res.status(201).json(r.rows[0]);
  } catch (err) { next(err); }
});

app.patch('/api/warranty-claims/:id', requireAuth, async (req, res, next) => {
  try {
    const accountId = req.auth.accountId;
    const claimId = validId(req.params.id, 'id');
    const status = validString(req.body && req.body.status, 'status', { required: true, max: 25 });
    if (!['open', 'in_progress', 'awaiting_parts', 'closed'].includes(status)) {
      throw new HttpError(400, 'حالة مطالبة غير صالحة');
    }
    const resolution = validString(req.body && req.body.resolution, 'resolution', { max: 1000 });
    const db = requireDb();
    const r = await db.query(
      `UPDATE warranty_claims
          SET status = $1,
              resolution = COALESCE($2, resolution),
              closed_at = CASE WHEN $1 = 'closed' THEN NOW() ELSE closed_at END
        WHERE account_id = $3 AND id = $4 RETURNING *`,
      [status, resolution, accountId, claimId]
    );
    if (r.rowCount === 0) throw new HttpError(404, 'مطالبة الضمان غير موجودة');
    res.json(r.rows[0]);
  } catch (err) { next(err); }
});


// اتجاه صافي المبيعات اليومية لآخر N أيام مفصولاً لكل عملة على حدة (v8.0.0)
app.get('/api/reports/daily-trend', requireAuth, async (req, res, next) => {
  try {
    const db = requireDb();
    const days = Math.min(Math.max(parseInt(req.query.days, 10) || 7, 1), 90);
    const r = await db.query(
      `WITH sales AS (
         SELECT currency,
                (issued_at AT TIME ZONE 'UTC')::date AS day,
                COUNT(*)::int AS invoices_count,
                COALESCE(SUM(total), 0) AS gross_sales
           FROM invoices
          WHERE account_id = $1
            AND kind = 'sale'
            AND status <> 'cancelled'
            AND issued_at >= NOW() - ($2::text || ' days')::interval
          GROUP BY currency, (issued_at AT TIME ZONE 'UTC')::date
       ), returns AS (
         SELECT currency,
                (returned_at AT TIME ZONE 'UTC')::date AS day,
                COALESCE(SUM(total), 0) AS returns_total
           FROM sale_returns
          WHERE account_id = $1
            AND status <> 'cancelled'
            AND returned_at >= NOW() - ($2::text || ' days')::interval
          GROUP BY currency, (returned_at AT TIME ZONE 'UTC')::date
       )
       SELECT COALESCE(s.currency, r.currency) AS currency,
              COALESCE(s.day, r.day)::text AS day,
              COALESCE(s.invoices_count, 0) AS invoices_count,
              COALESCE(s.gross_sales, 0) AS gross_sales,
              COALESCE(r.returns_total, 0) AS returns_total,
              COALESCE(s.gross_sales, 0) - COALESCE(r.returns_total, 0) AS net_sales
         FROM sales s
         FULL OUTER JOIN returns r ON r.currency = s.currency AND r.day = s.day
        ORDER BY currency, day ASC`,
      [req.auth.accountId, String(days)]
    );
    res.json({ days, note: 'كل عملة منفصلة ولا تُجمع مع غيرها', rows: r.rows });
  } catch (err) { next(err); }
});


// ---------------------------------------------------------------------
// إضافات الإصدار v9.0.0:
// ١) استرداد كلمة السر عبر البريد (Resend أو Webhook من متغيرات البيئة)
// ٢) رابط التتبع العام لتذكرة الصيانة دون تسجيل دخول
// ٣) شراء مستعمل Buyback/KYC ومرتجعات موردين RMA وصرافة عملات داخلية
// ---------------------------------------------------------------------
const escapeHtml = (v) => String(v == null ? '' : v)
  .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
  .replace(/"/g, '&quot;').replace(/'/g, '&#39;');

// حد محاولات خاص بالاسترداد/التتبع: بالبريد وحده (لا بالـIP فقط حتى
// لا يُتجاوز بتدوير العناوين) وبسقف أقل من حد الدخول العام.
const recoveryAttempts = new Map();
function rateLimitRecovery(req, res, next) {
  const key = `reset:${String((req.body && req.body.email) || '').toLowerCase()}`;
  const now = Date.now();
  const windowMs = 15 * 60 * 1000;
  const list = (recoveryAttempts.get(key) || []).filter((t) => now - t < windowMs);
  if (list.length >= 10) {
    return next(new HttpError(429, 'محاولات استرداد كثيرة: انتظر قليلاً ثم حاول مجدداً'));
  }
  list.push(now);
  recoveryAttempts.set(key, list);
  return next();
}
const trackAttempts = new Map();
function rateLimitTrack(req, res, next) {
  const key = `track:${req.ip || 'unknown'}`;
  const now = Date.now();
  const windowMs = 15 * 60 * 1000;
  const list = (trackAttempts.get(key) || []).filter((t) => now - t < windowMs);
  if (list.length >= 60) {
    return next(new HttpError(429, 'طلبات تتبع كثيرة: انتظر قليلاً ثم حاول مجدداً'));
  }
  list.push(now);
  trackAttempts.set(key, list);
  return next();
}

async function dispatchRecoveryEmail(toEmail, code, businessName) {
  const resendKey = process.env.RESEND_API_KEY;
  const fromEmail = process.env.RESET_FROM_EMAIL || 'onboarding@resend.dev';
  const webhookUrl = process.env.EMAIL_WEBHOOK_URL;
  const safeName = escapeHtml(businessName || 'منصة ERP');
  // الرمز لا يوضع في العنوان (يظهر في المعاينات والسجلات)
  const subject = `رمز استرداد كلمة السر — ${businessName || 'منصة ERP'}`;
  const htmlBody = `<div dir="rtl" style="font-family:Tahoma,Arial,sans-serif;padding:18px;border:1px solid #dbe4f0;border-radius:12px">
    <h2>استرداد كلمة السر — ${safeName}</h2>
    <p>رمز التحقق الخاص بك صالح لمدة 15 دقيقة:</p>
    <div style="font-size:28px;font-weight:bold;letter-spacing:6px;background:#eef2f8;padding:12px 18px;border-radius:10px;display:inline-block">${code}</div>
    <p style="color:#64748f;font-size:13px">إن لم تطلب استرداد كلمة السر، تجاهل هذه الرسالة.</p>
  </div>`;
  const timeout = typeof AbortSignal !== 'undefined' && AbortSignal.timeout
    ? AbortSignal.timeout(10000) : undefined;

  if (resendKey && typeof fetch === 'function') {
    const r = await fetch('https://api.resend.com/emails', {
      method: 'POST',
      headers: { 'Authorization': `Bearer ${resendKey}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ from: fromEmail, to: [toEmail], subject, html: htmlBody }),
      signal: timeout,
    });
    if (!r.ok) {
      const txt = await r.text().catch(() => '');
      console.error('Resend API error:', r.status, txt.slice(0, 300));
      return false;
    }
    return true;
  }
  if (webhookUrl && typeof fetch === 'function') {
    const r = await fetch(webhookUrl, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ to: toEmail, subject, code, html: htmlBody }),
      signal: timeout,
    });
    if (!r.ok) {
      console.error('Email webhook error:', r.status);
      return false;
    }
    return true;
  }
  if (process.env.NODE_ENV !== 'production') {
    console.log(`[DEV PASSWORD RESET] Email: ${toEmail} | Code: ${code}`);
  } else {
    console.warn('استرداد كلمة السر: لا RESEND_API_KEY ولا EMAIL_WEBHOOK_URL — لن يصل الرمز بالبريد');
  }
  return false;
}

app.post('/api/auth/forgot-password', rateLimitAuth, rateLimitRecovery, async (req, res, next) => {
  try {
    const db = requireDb();
    const email = validEmail(req.body && req.body.email);
    const uRes = await db.query(
      `SELECT u.id, u.account_id, a.business_name
         FROM users u JOIN accounts a ON a.id = u.account_id
        WHERE LOWER(u.email) = LOWER($1) AND u.is_active = TRUE
        LIMIT 1`,
      [email]
    );
    if (uRes.rowCount > 0) {
      const u = uRes.rows[0];
      const code = String(crypto.randomInt(100000, 1000000));
      const tokenHash = hashToken(`${email}:${code}`);
      // رمز واحد صالح فقط: إبطال كل الرموز السابقة غير المستخدمة
      await db.query(
        `UPDATE password_reset_tokens SET used_at = NOW()
          WHERE account_id = $1 AND user_id = $2 AND used_at IS NULL`,
        [u.account_id, u.id]
      );
      await db.query(
        `INSERT INTO password_reset_tokens (account_id, user_id, token_hash, expires_at)
         VALUES ($1, $2, $3, NOW() + INTERVAL '15 minutes')`,
        [u.account_id, u.id, tokenHash]
      );
      // إرسال غير حاجب: لا يكشف فشل البريد أو بطؤه وجود الحساب،
      // والرد واحد سواء وُجد البريد أم لا.
      dispatchRecoveryEmail(email, code, u.business_name)
        .catch((e) => console.error('dispatchRecoveryEmail:', e && e.message));
    }
    res.json({
      status: 'ok',
      message: 'إن كان البريد مسجلاً لدينا فقد أُرسل إليه رمز الاسترداد الصالح لمدة 15 دقيقة.',
    });
  } catch (err) { next(err); }
});

app.post('/api/auth/reset-password', rateLimitAuth, rateLimitRecovery, async (req, res, next) => {
  try {
    const body = req.body || {};
    const email = validEmail(body.email);
    const code = validString(body.code, 'code', { required: true, max: 12 });
    if (!/^\d{6}$/.test(code)) throw new HttpError(400, 'رمز الاسترداد غير صحيح أو منتهي الصلاحية');
    const newPassword = validPassword(body.new_password);
    const tokenHash = hashToken(`${email}:${code}`);
    const newHash = await hashPassword(newPassword);

    await withTransaction(async (client) => {
      const tRes = await client.query(
        `SELECT prt.id, prt.account_id, prt.user_id
           FROM password_reset_tokens prt
           JOIN users u ON u.account_id = prt.account_id AND u.id = prt.user_id
          WHERE prt.token_hash = $1
            AND LOWER(u.email) = LOWER($2)
            AND u.is_active = TRUE
            AND prt.used_at IS NULL
            AND prt.expires_at > NOW()
          FOR UPDATE`,
        [tokenHash, email]
      );
      if (tRes.rowCount === 0) throw new HttpError(400, 'رمز الاسترداد غير صحيح أو منتهي الصلاحية');
      const row = tRes.rows[0];

      // إبطال كل رموز الاسترداد للمستخدم (لا الرمز المستخدم فقط)
      await client.query(
        `UPDATE password_reset_tokens SET used_at = NOW()
          WHERE account_id = $1 AND user_id = $2 AND used_at IS NULL`,
        [row.account_id, row.user_id]
      );
      await client.query(
        'UPDATE users SET password_hash = $1, updated_at = NOW() WHERE account_id = $2 AND id = $3',
        [newHash, row.account_id, row.user_id]
      );
      await client.query(
        'DELETE FROM sessions WHERE account_id = $1 AND user_id = $2',
        [row.account_id, row.user_id]
      );
      await client.query(
        `INSERT INTO audit_logs (account_id, user_id, action, details)
         VALUES ($1, $2, 'password_reset_email', 'استرداد وتعيين كلمة سر جديدة عبر البريد الإلكتروني')`,
        [row.account_id, row.user_id]
      );
    });

    res.json({ status: 'ok', message: 'تم تعيين كلمة السر الجديدة بنجاح — يمكنك تسجيل الدخول الآن' });
  } catch (err) { next(err); }
});

// بوابة التتبع العامة للعميل دون تسجيل دخول (الحقول العامة فقط؛
// لا اسم عميل ولا هاتف ولا IMEI ولا توقيع/صور استلام).
// تتطلب تذكرة موجودة فعلاً في جدول repair_tickets على الخادم
// وpublic_track_token مضبوطاً عليها (يُضبط عبر CRUD المقيّد بالحساب)؛
// لقطة المزامنة وحدها لا تُنشئ صفوف تذاكر علاقية.
app.get('/api/public/track/:token', rateLimitTrack, async (req, res, next) => {
  try {
    const db = requireDb();
    const tok = validString(req.params.token, 'token', { required: true, max: 80 });
    if (tok.length < 12) throw new HttpError(404, 'رابط التتبع غير موجود');
    const r = await db.query(
      `SELECT t.ticket_no, t.device_model, t.status, t.currency,
              t.estimated_cost, t.labor_fee, t.discount, t.warranty_until, t.updated_at,
              a.business_name, a.phone AS business_phone
         FROM repair_tickets t
         JOIN accounts a ON a.id = t.account_id
        WHERE t.public_track_token = $1
        LIMIT 1`,
      [tok]
    );
    if (r.rowCount > 0) return res.json(r.rows[0]);
    const snapTok = await db.query(
      `SELECT public_json, updated_at FROM public_portal_tokens
        WHERE token = $1 AND token_kind = 'repair_track' LIMIT 1`,
      [tok]
    );
    if (snapTok.rowCount === 0) throw new HttpError(404, 'رابط التتبع غير موجود');
    res.json({ ...snapTok.rows[0].public_json, updated_at: snapTok.rows[0].updated_at });
  } catch (err) { next(err); }
});

// ---------------------------------------------------------------------
// مساعدات المزايا الست
// ---------------------------------------------------------------------
async function ensureChartAccount(client, accountId, code, name, type) {
  await client.query(
    `INSERT INTO chart_accounts (account_id, code, name, account_type, opening_balance)
     VALUES ($1, $2, $3, $4, 0) ON CONFLICT (account_id, code) DO NOTHING`,
    [accountId, code, name, type]
  );
}
function validBattery(value) {
  if (value === undefined || value === null || value === '') return null;
  const n = Number(value);
  if (!Number.isInteger(n) || n < 0 || n > 100) {
    throw new HttpError(400, 'battery_health يجب أن يكون عدداً صحيحاً بين 0 و100');
  }
  return n;
}

// ---------------------------------------------------------------------
// شراء أجهزة مستعملة Buyback/KYC — ذري: عقد + إدخال IMEI للمخزون
// (إن رُبط بمنتج) + حركة نقد + قيد متوازن (مخزون مقابل نقد/ديون
// أخرى 2100 للمتبقي للبائع) بعملة العقد وحدها.
// الجسم: { seller_name, seller_id_number, seller_phone?, device_model,
//   imei, battery_health?, inspection_json?, inspection_notes?,
//   currency, purchase_price, paid_amount? (الافتراضي كامل السعر),
//   method?, product_id?, warehouse_id?, execute? (false = مسودة KYC
//   بلا قيد/مخزون حتى POST /:id/complete), contract_no?, notes? }
// ---------------------------------------------------------------------
async function executeBuyback(client, accountId, contract) {
  const price = round2(contract.purchase_price);
  const paid = round2(contract.paid_amount);
  const remaining = round2(price - paid);
  let productImeiId = contract.product_imei_id || null;

  if (contract.product_id) {
    const pRes = await client.query(
      'SELECT * FROM products WHERE account_id = $1 AND id = $2 FOR UPDATE',
      [accountId, contract.product_id]
    );
    if (pRes.rowCount === 0) throw new HttpError(404, 'المنتج المرتبط غير موجود في حسابك');
    const product = pRes.rows[0];
    if (product.tracking_type !== 'imei') {
      throw new HttpError(400, 'شراء جهاز مستعمل يُربط بمنتج تتبع IMEI فقط');
    }
    if (product.currency !== contract.currency) {
      throw new HttpError(400, `عملة المنتج ${product.currency} لا تطابق عملة العقد ${contract.currency}: العملات لا تُخلط`);
    }
    const ex = await client.query(
      'SELECT * FROM product_imeis WHERE account_id = $1 AND imei = $2 FOR UPDATE',
      [accountId, contract.imei]
    );
    if (ex.rowCount > 0 && ['in_stock', 'reserved'].includes(ex.rows[0].status)) {
      throw new HttpError(409, `الجهاز برقم IMEI ${contract.imei} موجود أصلاً في المخزون`);
    }
    if (ex.rowCount > 0) {
      // جهاز سبق بيعه/إرجاعه وأُعيد شراؤه: يُعاد للمخزون بتكلفته الجديدة
      const upd = await client.query(
        `UPDATE product_imeis
            SET status = 'in_stock', product_id = $3, warehouse_id = $4,
                currency = $5, cost = $6, notes = $7, updated_at = NOW()
          WHERE account_id = $1 AND id = $2 RETURNING id`,
        [accountId, ex.rows[0].id, product.id,
         contract.warehouse_id || product.warehouse_id, contract.currency, price,
         `شراء مستعمل ${contract.contract_no}`]
      );
      productImeiId = upd.rows[0].id;
    } else {
      const ins = await client.query(
        `INSERT INTO product_imeis (account_id, product_id, imei, status, warehouse_id, currency, cost, notes)
         VALUES ($1, $2, $3, 'in_stock', $4, $5, $6, $7) RETURNING id`,
        [accountId, product.id, contract.imei,
         contract.warehouse_id || product.warehouse_id, contract.currency, price,
         `شراء مستعمل ${contract.contract_no}`]
      );
      productImeiId = ins.rows[0].id;
    }
  } else {
    const ex = await client.query(
      `SELECT 1 FROM product_imeis
        WHERE account_id = $1 AND imei = $2 AND status IN ('in_stock','reserved')`,
      [accountId, contract.imei]
    );
    if (ex.rowCount > 0) {
      throw new HttpError(409, `الجهاز برقم IMEI ${contract.imei} موجود أصلاً في المخزون`);
    }
  }

  await ensureChartAccount(client, accountId, ACC.otherDebts, 'ديون مستحقة أخرى', 'liability');
  const journal = await postJournal(client, accountId, {
    description: `شراء جهاز مستعمل ${contract.contract_no} — ${contract.device_model}`,
    currency: contract.currency, sourceType: 'buyback', sourceRef: contract.contract_no,
    lines: [
      { account_code: ACC.inventory, debit: price, memo: 'جهاز مستعمل وارد للمخزون' },
      { account_code: ACC.cash, credit: paid, memo: 'المدفوع للبائع' },
      { account_code: ACC.otherDebts, credit: remaining, memo: 'متبقي مستحق للبائع' },
    ],
  });
  await recordTransaction(client, accountId, {
    type: 'payment', amount: paid, currency: contract.currency,
    category: 'شراء أجهزة مستعملة', partyName: contract.seller_name,
    method: contract.payment_method, refType: 'buyback', refId: contract.id,
    notes: `دفعة شراء مستعمل ${contract.contract_no}`,
  });
  const upd = await client.query(
    `UPDATE buyback_contracts
        SET status = 'purchased', product_imei_id = $3,
            journal_entry_id = $4, purchased_at = NOW(), updated_at = NOW()
      WHERE account_id = $1 AND id = $2 RETURNING *`,
    [accountId, contract.id, productImeiId, journal ? journal.id : null]
  );
  return { contract: upd.rows[0], journal_entry: journal, remaining };
}

app.post('/api/buyback-contracts', requireAuth, async (req, res, next) => {
  try {
    const accountId = req.auth.accountId;
    const body = req.body || {};
    const currency = validCurrency(body.currency);
    const price = validAmount(body.purchase_price, 'purchase_price', { min: 0.01, required: true });
    const paid = body.paid_amount === undefined || body.paid_amount === null
      ? price : validAmount(body.paid_amount, 'paid_amount');
    if (paid > price) throw new HttpError(400, 'المدفوع أكبر من سعر الشراء');
    const inspection = body.inspection_json === undefined ? {} : body.inspection_json;
    if (!inspection || typeof inspection !== 'object' || Array.isArray(inspection)) {
      throw new HttpError(400, 'inspection_json يجب أن يكون كائناً');
    }
    if (JSON.stringify(inspection).length > 65536) {
      throw new HttpError(400, 'inspection_json أكبر من الحد المسموح');
    }
    const data = {
      contract_no: validString(body.contract_no, 'contract_no', { max: 30 }),
      seller_name: validString(body.seller_name, 'seller_name', { required: true, max: 150 }),
      seller_id_number: validString(body.seller_id_number, 'seller_id_number', { required: true, max: 60 }),
      seller_phone: validString(body.seller_phone, 'seller_phone', { max: 30 }),
      device_model: validString(body.device_model, 'device_model', { required: true, max: 150 }),
      imei: validString(body.imei, 'imei', { required: true, max: 30 }),
      battery_health: validBattery(body.battery_health),
      inspection_json: JSON.stringify(inspection),
      inspection_notes: validString(body.inspection_notes, 'inspection_notes', { max: 2000 }),
      currency, purchase_price: price, paid_amount: paid,
      payment_method: validMethod(body.method || body.payment_method),
      product_id: body.product_id ? validId(body.product_id, 'product_id') : null,
      warehouse_id: body.warehouse_id ? validId(body.warehouse_id, 'warehouse_id') : null,
      notes: validString(body.notes, 'notes', { max: 1000 }),
    };
    const execute = body.execute !== false;
    const result = await withTransaction(async (client) => {
      const cols = Object.keys(data).filter((c) => data[c] !== null || c !== 'contract_no');
      const useCols = data.contract_no ? cols : cols.filter((c) => c !== 'contract_no');
      const placeholders = useCols.map((_, i) => `$${i + 2}`).join(', ');
      const ins = await client.query(
        `INSERT INTO buyback_contracts (account_id, ${useCols.join(', ')})
         VALUES ($1, ${placeholders}) RETURNING *`,
        [accountId, ...useCols.map((c) => data[c])]
      );
      const contract = ins.rows[0];
      if (!execute) return { contract, journal_entry: null, remaining: round2(price - paid) };
      return executeBuyback(client, accountId, contract);
    });
    res.status(201).json({ message: execute ? 'تم شراء الجهاز وإدخاله' : 'حُفظت مسودة عقد الشراء', ...result });
  } catch (err) { next(err); }
});

app.post('/api/buyback-contracts/:id/complete', requireAuth, async (req, res, next) => {
  try {
    const accountId = req.auth.accountId;
    const id = validId(req.params.id);
    const result = await withTransaction(async (client) => {
      const r = await client.query(
        'SELECT * FROM buyback_contracts WHERE account_id = $1 AND id = $2 FOR UPDATE',
        [accountId, id]
      );
      if (r.rowCount === 0) throw new HttpError(404, 'عقد الشراء غير موجود');
      if (r.rows[0].status !== 'draft') {
        throw new HttpError(409, `لا يمكن إتمام عقد بحالة ${r.rows[0].status}`);
      }
      return executeBuyback(client, accountId, r.rows[0]);
    });
    res.json({ message: 'تم إتمام شراء الجهاز', ...result });
  } catch (err) { next(err); }
});

// تكلفة تجديد: تُرسمل على المخزون بقيد متوازن وتزيد refurb_cost
app.post('/api/buyback-contracts/:id/refurb', requireAuth, async (req, res, next) => {
  try {
    const accountId = req.auth.accountId;
    const id = validId(req.params.id);
    const amount = validAmount(req.body && req.body.amount, 'amount', { min: 0.01, required: true });
    const method = validMethod(req.body && req.body.method);
    const result = await withTransaction(async (client) => {
      const r = await client.query(
        'SELECT * FROM buyback_contracts WHERE account_id = $1 AND id = $2 FOR UPDATE',
        [accountId, id]
      );
      if (r.rowCount === 0) throw new HttpError(404, 'عقد الشراء غير موجود');
      const contract = r.rows[0];
      if (!['purchased', 'in_refurb'].includes(contract.status)) {
        throw new HttpError(409, `لا تجديد لعقد بحالة ${contract.status}`);
      }
      const journal = await postJournal(client, accountId, {
        description: `تجديد جهاز مستعمل ${contract.contract_no}`,
        currency: contract.currency, sourceType: 'buyback_refurb', sourceRef: contract.contract_no,
        lines: [
          { account_code: ACC.inventory, debit: amount, memo: 'تكلفة تجديد مرسملة' },
          { account_code: ACC.cash, credit: amount, memo: 'المدفوع للتجديد' },
        ],
      });
      await recordTransaction(client, accountId, {
        type: 'payment', amount, currency: contract.currency,
        category: 'تجديد أجهزة مستعملة', partyName: contract.seller_name,
        method, refType: 'buyback', refId: contract.id,
        notes: `تجديد ${contract.contract_no}`,
      });
      const upd = await client.query(
        `UPDATE buyback_contracts
            SET refurb_cost = refurb_cost + $3, status = 'in_refurb', updated_at = NOW()
          WHERE account_id = $1 AND id = $2 RETURNING *`,
        [accountId, id, amount]
      );
      return { contract: upd.rows[0], journal_entry: journal };
    });
    res.json({ message: 'سُجلت تكلفة التجديد', ...result });
  } catch (err) { next(err); }
});

app.patch('/api/buyback-contracts/:id/status', requireAuth, async (req, res, next) => {
  try {
    const accountId = req.auth.accountId;
    const id = validId(req.params.id);
    const status = validString(req.body && req.body.status, 'status', { required: true, max: 20 });
    const transitions = {
      draft: ['rejected', 'cancelled'],
      purchased: ['in_refurb', 'ready_for_sale'],
      in_refurb: ['ready_for_sale'],
      ready_for_sale: ['sold'],
      sold: [], rejected: [], cancelled: [],
    };
    const result = await withTransaction(async (client) => {
      const r = await client.query(
        'SELECT * FROM buyback_contracts WHERE account_id = $1 AND id = $2 FOR UPDATE',
        [accountId, id]
      );
      if (r.rowCount === 0) throw new HttpError(404, 'عقد الشراء غير موجود');
      const from = r.rows[0].status;
      if (!(transitions[from] || []).includes(status)) {
        throw new HttpError(409, `انتقال غير مسموح من ${from} إلى ${status} (العقود المقيدة لا تُلغى من هنا)`);
      }
      const upd = await client.query(
        `UPDATE buyback_contracts SET status = $3, updated_at = NOW()
          WHERE account_id = $1 AND id = $2 RETURNING *`,
        [accountId, id, status]
      );
      return upd.rows[0];
    });
    res.json(result);
  } catch (err) { next(err); }
});

app.get('/api/buyback-contracts', requireAuth, async (req, res, next) => {
  try {
    const db = requireDb();
    const r = await db.query(
      `SELECT * FROM buyback_contracts WHERE account_id = $1
        ORDER BY created_at DESC LIMIT 200`,
      [req.auth.accountId]
    );
    res.json({ count: r.rowCount, rows: r.rows });
  } catch (err) { next(err); }
});

// ---------------------------------------------------------------------
// مرتجعات موردين RMA — إنشاء ذري: إن رُبط بمنتج وخُصم المخزون
// (deduct_stock الافتراضي true عند وجود product_id) يُنقص المخزون
// أو يحوّل IMEI إلى returned ويُقيّد (ذمم مدينة مقابل مخزون).
// الحل POST /:id/resolve { resolution: credit|replacement|refund,
//   amount?, replacement_product_id?, replacement_imei?, method? }:
//   credit = تخفيض ذمم المورد، refund = رد نقدي، replacement =
//   إعادة مخزون؛ والفرق عن قيمة المرتجع مصروف/إيراد تشغيلي، وكل
//   ذلك بقيد متوازن واحد بعملة المرتجع.
// ---------------------------------------------------------------------
app.post('/api/supplier-rma', requireAuth, async (req, res, next) => {
  try {
    const accountId = req.auth.accountId;
    const body = req.body || {};
    const currency = validCurrency(body.currency);
    const qty = body.qty === undefined ? 1 : validQty(body.qty);
    const unitValue = validAmount(body.unit_value, 'unit_value', { required: true });
    const productId = body.product_id ? validId(body.product_id, 'product_id') : null;
    const imei = validString(body.imei, 'imei', { max: 30 });
    const deduct = body.deduct_stock !== false && !!productId;
    const result = await withTransaction(async (client) => {
      let productImeiId = null;
      if (productId) {
        const pRes = await client.query(
          'SELECT * FROM products WHERE account_id = $1 AND id = $2 FOR UPDATE',
          [accountId, productId]
        );
        if (pRes.rowCount === 0) throw new HttpError(404, 'المنتج غير موجود في حسابك');
        const product = pRes.rows[0];
        if (product.currency !== currency) {
          throw new HttpError(400, `عملة المنتج ${product.currency} لا تطابق عملة المرتجع ${currency}: العملات لا تُخلط`);
        }
        if (deduct && product.tracking_type === 'qty') {
          const u = await client.query(
            `UPDATE products SET qty_on_hand = qty_on_hand - $3, updated_at = NOW()
              WHERE account_id = $1 AND id = $2 AND qty_on_hand >= $3 RETURNING id`,
            [accountId, productId, qty]
          );
          if (u.rowCount === 0) throw new HttpError(409, 'المخزون غير كافٍ لخصم المرتجع');
        } else if (deduct && product.tracking_type === 'imei') {
          if (qty !== 1 || !imei) throw new HttpError(400, 'مرتجع جهاز IMEI يحتاج qty=1 ورقم imei');
          const u = await client.query(
            `UPDATE product_imeis SET status = 'returned', updated_at = NOW()
              WHERE account_id = $1 AND product_id = $2 AND imei = $3 AND status = 'in_stock'
              RETURNING id`,
            [accountId, productId, imei]
          );
          if (u.rowCount === 0) throw new HttpError(409, 'الجهاز غير متوفر في المخزون لإرجاعه');
          productImeiId = u.rows[0].id;
        } else if (deduct && product.tracking_type === 'service') {
          throw new HttpError(400, 'لا مخزون لمنتج خدمة يُخصم منه مرتجع مورد');
        }
      }
      const ins = await client.query(
        `INSERT INTO supplier_rma
           (account_id, rma_no, supplier_id, supplier_name, product_id, product_imei_id,
            imei, part_name, qty, unit_value, currency, reason, status, stock_deducted,
            sent_at, notes)
         VALUES ($1, COALESCE($2::varchar, 'RMA-' || LPAD(nextval('supplier_rma_number_seq')::text, 6, '0')),
                 $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, 'sent', $13, NOW(), $14)
         RETURNING *`,
        [accountId, validString(body.rma_no, 'rma_no', { max: 30 }),
         body.supplier_id ? validId(body.supplier_id, 'supplier_id') : null,
         validString(body.supplier_name, 'supplier_name', { required: true, max: 150 }),
         productId, productImeiId, imei,
         validString(body.part_name, 'part_name', { required: true, max: 200 }),
         qty, unitValue, currency,
         validString(body.reason, 'reason', { max: 1000 }), deduct,
         validString(body.notes, 'notes', { max: 1000 })]
      );
      const rma = ins.rows[0];
      let journal = null;
      const total = round2(rma.total_value);
      if (deduct && total > 0) {
        journal = await postJournal(client, accountId, {
          description: `مرتجع مورد ${rma.rma_no} — ${rma.part_name}`,
          currency, sourceType: 'supplier_rma', sourceRef: rma.rma_no,
          lines: [
            { account_code: ACC.receivables, debit: total, memo: 'مستحق على المورد' },
            { account_code: ACC.inventory, credit: total, memo: 'مخزون مرتجع للمورد' },
          ],
        });
        await client.query(
          'UPDATE supplier_rma SET journal_entry_id = $3 WHERE account_id = $1 AND id = $2',
          [accountId, rma.id, journal.id]
        );
        rma.journal_entry_id = journal.id;
      }
      return { rma, journal_entry: journal };
    });
    res.status(201).json({ message: 'سُجل مرتجع المورد', ...result });
  } catch (err) { next(err); }
});

app.post('/api/supplier-rma/:id/resolve', requireAuth, async (req, res, next) => {
  try {
    const accountId = req.auth.accountId;
    const id = validId(req.params.id);
    const body = req.body || {};
    const resolution = validString(body.resolution, 'resolution', { required: true, max: 15 });
    if (!['credit', 'replacement', 'refund'].includes(resolution)) {
      throw new HttpError(400, 'resolution يجب أن يكون credit أو replacement أو refund');
    }
    const method = validMethod(body.method);
    const result = await withTransaction(async (client) => {
      const r = await client.query(
        'SELECT * FROM supplier_rma WHERE account_id = $1 AND id = $2 FOR UPDATE',
        [accountId, id]
      );
      if (r.rowCount === 0) throw new HttpError(404, 'مرتجع المورد غير موجود');
      const rma = r.rows[0];
      if (rma.status !== 'sent') {
        throw new HttpError(409, `لا يمكن حل مرتجع بحالة ${rma.status}`);
      }
      const total = round2(rma.total_value);
      const amount = body.amount === undefined || body.amount === null
        ? total : validAmount(body.amount, 'amount', { min: 0.01 });
      const diff = round2(amount - total); // موجب: مكسب، سالب: خسارة
      const lines = [];
      if (resolution === 'credit') {
        if (!rma.supplier_id) {
          throw new HttpError(400, 'خصم ذمم المورد يحتاج supplier_id مسجلاً على المرتجع');
        }
        lines.push({ account_code: ACC.payables, debit: amount, memo: 'تخفيض ذمم المورد' });
      } else if (resolution === 'refund') {
        lines.push({ account_code: ACC.cash, debit: amount, memo: 'رد نقدي من المورد' });
        await recordTransaction(client, accountId, {
          type: 'income', amount, currency: rma.currency, category: 'مرتجعات موردين',
          partyName: rma.supplier_name, method, refType: 'supplier_rma', refId: rma.id,
          notes: `رد مرتجع ${rma.rma_no}`,
        });
      } else {
        // replacement: إعادة المخزون بقيمة amount (الافتراضي قيمة المرتجع)
        const replProductId = body.replacement_product_id
          ? validId(body.replacement_product_id, 'replacement_product_id')
          : rma.product_id;
        if (replProductId) {
          const pRes = await client.query(
            'SELECT * FROM products WHERE account_id = $1 AND id = $2 FOR UPDATE',
            [accountId, replProductId]
          );
          if (pRes.rowCount === 0) throw new HttpError(404, 'منتج الاستبدال غير موجود في حسابك');
          const product = pRes.rows[0];
          if (product.currency !== rma.currency) {
            throw new HttpError(400, 'عملة منتج الاستبدال لا تطابق عملة المرتجع: العملات لا تُخلط');
          }
          if (product.tracking_type === 'qty') {
            await client.query(
              `UPDATE products SET qty_on_hand = qty_on_hand + $3, updated_at = NOW()
                WHERE account_id = $1 AND id = $2`,
              [accountId, replProductId, rma.qty]
            );
          } else if (product.tracking_type === 'imei') {
            const replImei = validString(body.replacement_imei, 'replacement_imei', { max: 30 })
              || rma.imei;
            if (!replImei) throw new HttpError(400, 'استبدال جهاز IMEI يحتاج replacement_imei');
            const ex = await client.query(
              'SELECT id, status FROM product_imeis WHERE account_id = $1 AND imei = $2 FOR UPDATE',
              [accountId, replImei]
            );
            if (ex.rowCount > 0 && ['in_stock', 'reserved'].includes(ex.rows[0].status)) {
              throw new HttpError(409, 'رقم IMEI البديل موجود أصلاً في المخزون');
            }
            if (ex.rowCount > 0) {
              await client.query(
                `UPDATE product_imeis SET status = 'in_stock', product_id = $3,
                        currency = $4, cost = $5, updated_at = NOW()
                  WHERE account_id = $1 AND id = $2`,
                [accountId, ex.rows[0].id, replProductId, rma.currency, amount]
              );
            } else {
              await client.query(
                `INSERT INTO product_imeis (account_id, product_id, imei, status, warehouse_id, currency, cost, notes)
                 VALUES ($1, $2, $3, 'in_stock', $4, $5, $6, $7)`,
                [accountId, replProductId, replImei, product.warehouse_id,
                 rma.currency, amount, `استبدال مرتجع ${rma.rma_no}`]
              );
            }
          }
        }
        lines.push({ account_code: ACC.inventory, debit: amount, memo: 'مخزون بديل وارد' });
        rma.replacement_product_id = replProductId;
        rma.replacement_imei = validString(body.replacement_imei, 'replacement_imei', { max: 30 });
      }
      if (rma.stock_deducted && total > 0) {
        lines.push({ account_code: ACC.receivables, credit: total, memo: 'إقفال المستحق على المورد' });
        if (diff < 0) lines.push({ account_code: ACC.opex, debit: -diff, memo: 'فرق قيمة مرتجع مورد' });
        if (diff > 0) lines.push({ account_code: ACC.salesRevenue, credit: diff, memo: 'فرق قيمة مرتجع مورد' });
      } else {
        // لم يُخصم مخزون عند الإرسال: القيمة المستردة تخفيض مصروف
        lines.push({ account_code: ACC.opex, credit: amount, memo: 'استرداد قيمة مرتجع مورد' });
      }
      const journal = await postJournal(client, accountId, {
        description: `حل مرتجع مورد ${rma.rma_no} (${resolution})`,
        currency: rma.currency, sourceType: 'supplier_rma_resolution', sourceRef: rma.rma_no,
        lines,
      });
      const status = resolution === 'credit' ? 'credited'
        : resolution === 'refund' ? 'refunded' : 'replaced';
      const upd = await client.query(
        `UPDATE supplier_rma
            SET status = $3, resolution = $4, resolved_amount = $5,
                replacement_product_id = $6, replacement_imei = $7,
                resolution_journal_id = $8, resolved_at = NOW(), updated_at = NOW()
          WHERE account_id = $1 AND id = $2 RETURNING *`,
        [accountId, id, status, resolution, amount,
         rma.replacement_product_id || null, rma.replacement_imei || null,
         journal ? journal.id : null]
      );
      return { rma: upd.rows[0], journal_entry: journal };
    });
    res.json({ message: 'حُلّ مرتجع المورد', ...result });
  } catch (err) { next(err); }
});

app.get('/api/supplier-rma', requireAuth, async (req, res, next) => {
  try {
    const db = requireDb();
    const r = await db.query(
      `SELECT * FROM supplier_rma WHERE account_id = $1
        ORDER BY created_at DESC LIMIT 200`,
      [req.auth.accountId]
    );
    res.json({ count: r.rowCount, rows: r.rows });
  } catch (err) { next(err); }
});

// ---------------------------------------------------------------------
// صرافة عملات داخلية — قيدان متوازنان منفصلان عبر حساب مقاصة 1150:
// قيد بعملة المصدر (مقاصة/مصروف رسم مقابل حساب المصدر) وقيد بعملة
// الهدف (حساب الهدف مقابل مقاصة). لا يُجمع مبلغا العملتين أبداً.
// الجسم: { from_currency, to_currency, amount_from,
//   exchange_rate? أو amount_to? (أحدهما يكفي؛ إن أُرسلا معاً وجب
//   توافقهما), fee_amount? (بعملة المصدر), from_account_code?,
//   to_account_code? (الافتراضي 1000 الصندوق), exchange_no?, notes? }
// ---------------------------------------------------------------------
app.post('/api/currency-exchanges', requireAuth, async (req, res, next) => {
  try {
    const accountId = req.auth.accountId;
    const body = req.body || {};
    const fromCurrency = validCurrency(body.from_currency);
    const toCurrency = validCurrency(body.to_currency);
    if (fromCurrency === toCurrency) {
      throw new HttpError(400, 'عملتا الصرافة يجب أن تختلفا');
    }
    const amountFrom = validAmount(body.amount_from, 'amount_from', { min: 0.01, required: true });
    const fee = validAmount(body.fee_amount, 'fee_amount') ?? 0;
    let rate = body.exchange_rate === undefined || body.exchange_rate === null
      ? null : Number(body.exchange_rate);
    let amountTo = body.amount_to === undefined || body.amount_to === null
      ? null : validAmount(body.amount_to, 'amount_to', { min: 0.01 });
    if (rate !== null && (!Number.isFinite(rate) || rate <= 0)) {
      throw new HttpError(400, 'exchange_rate يجب أن يكون رقماً موجباً');
    }
    if (rate === null && amountTo === null) {
      throw new HttpError(400, 'أرسل exchange_rate أو amount_to');
    }
    if (rate !== null && amountTo !== null) {
      const expected = round2(amountFrom * rate);
      if (Math.abs(expected - amountTo) > Math.max(0.02, amountTo * 0.005)) {
        throw new HttpError(400, `amount_to (${amountTo}) لا يوافق amount_from × exchange_rate (${expected})`);
      }
    }
    if (amountTo === null) amountTo = round2(amountFrom * rate);
    if (amountTo <= 0) throw new HttpError(400, 'المبلغ المقابل صغير جداً بعد التقريب');
    if (rate === null) rate = amountTo / amountFrom;
    const fromCode = validString(body.from_account_code, 'from_account_code', { max: 20 }) || ACC.cash;
    const toCode = validString(body.to_account_code, 'to_account_code', { max: 20 }) || ACC.cash;
    if (fromCode === ACC.fxClearing || toCode === ACC.fxClearing) {
      throw new HttpError(400, 'حساب مقاصة الصرافة 1150 لا يكون مصدراً أو هدفاً');
    }

    const result = await withTransaction(async (client) => {
      for (const [code, cur, label] of [[fromCode, fromCurrency, 'المصدر'], [toCode, toCurrency, 'الهدف']]) {
        const aRes = await client.query(
          'SELECT code, currency FROM chart_accounts WHERE account_id = $1 AND code = $2',
          [accountId, code]
        );
        if (aRes.rowCount === 0) {
          throw new HttpError(400, `حساب ${label} ${code} غير موجود في شجرة حساباتك`);
        }
        if (aRes.rows[0].currency && aRes.rows[0].currency !== cur) {
          throw new HttpError(400, `حساب ${label} ${code} مقيد بعملة ${aRes.rows[0].currency} لا ${cur}: العملات لا تُخلط`);
        }
      }
      await ensureChartAccount(client, accountId, ACC.fxClearing, 'مقاصة صرافة عملات', 'asset');
      const ins = await client.query(
        `INSERT INTO currency_exchanges
           (account_id, exchange_no, from_currency, to_currency, from_account_code,
            to_account_code, amount_from, exchange_rate, amount_to, fee_amount, notes)
         VALUES ($1, COALESCE($2::varchar, 'FX-' || LPAD(nextval('currency_exchange_number_seq')::text, 6, '0')),
                 $3, $4, $5, $6, $7, $8, $9, $10, $11)
         RETURNING *`,
        [accountId, validString(body.exchange_no, 'exchange_no', { max: 30 }),
         fromCurrency, toCurrency, fromCode, toCode, amountFrom, rate, amountTo, fee,
         validString(body.notes, 'notes', { max: 1000 })]
      );
      const fx = ins.rows[0];
      const journalFrom = await postJournal(client, accountId, {
        description: `صرافة ${fx.exchange_no}: بيع ${amountFrom} ${fromCurrency}`,
        currency: fromCurrency, sourceType: 'currency_exchange', sourceRef: fx.exchange_no,
        lines: [
          { account_code: ACC.fxClearing, debit: amountFrom, memo: 'مقاصة صرافة' },
          { account_code: ACC.opex, debit: fee, memo: 'رسم صرافة' },
          { account_code: fromCode, credit: round2(amountFrom + fee), memo: 'المصروف من حساب المصدر' },
        ],
      });
      const journalTo = await postJournal(client, accountId, {
        description: `صرافة ${fx.exchange_no}: شراء ${amountTo} ${toCurrency}`,
        currency: toCurrency, sourceType: 'currency_exchange', sourceRef: fx.exchange_no,
        lines: [
          { account_code: toCode, debit: amountTo, memo: 'المستلم في حساب الهدف' },
          { account_code: ACC.fxClearing, credit: amountTo, memo: 'مقاصة صرافة' },
        ],
      });
      await recordTransaction(client, accountId, {
        type: 'payment', amount: round2(amountFrom + fee), currency: fromCurrency,
        category: 'صرافة عملات', refType: 'currency_exchange', refId: fx.id, accountCode: fromCode,
        notes: `صرافة ${fx.exchange_no} إلى ${toCurrency}`,
      });
      await recordTransaction(client, accountId, {
        type: 'income', amount: amountTo, currency: toCurrency,
        category: 'صرافة عملات', refType: 'currency_exchange', refId: fx.id, accountCode: toCode,
        notes: `صرافة ${fx.exchange_no} من ${fromCurrency}`,
      });
      const upd = await client.query(
        `UPDATE currency_exchanges
            SET journal_from_id = $3, journal_to_id = $4, updated_at = NOW()
          WHERE account_id = $1 AND id = $2 RETURNING *`,
        [accountId, fx.id, journalFrom.id, journalTo.id]
      );
      return { exchange: upd.rows[0], journal_from: journalFrom, journal_to: journalTo };
    });
    res.status(201).json({ message: 'تمت الصرافة بقيدين متوازنين لكل عملة', ...result });
  } catch (err) { next(err); }
});

app.get('/api/currency-exchanges', requireAuth, async (req, res, next) => {
  try {
    const db = requireDb();
    const r = await db.query(
      `SELECT * FROM currency_exchanges WHERE account_id = $1
        ORDER BY created_at DESC LIMIT 200`,
      [req.auth.accountId]
    );
    res.json({ count: r.rowCount, rows: r.rows });
  } catch (err) { next(err); }
});


// ---------------------------------------------------------------------
// إضافات الخادم v10.0.0:
// ١) تهيئة اختيارية لمخطط PostgreSQL عند الإقلاع إن ضُبط AUTO_MIGRATE=true في بيئة خادم المستخدم
// ٢) فهرسة روابط التتبع وبوابة العميل الخفيفة من لقطة المزامنة
// ٣) إشعارات واتساب عبر Meta WhatsApp Cloud API / Webhook بمفاتيح المستخدم في بيئة خادمه فقط
// ٤) مزامنة محلات المالك المتعددة (/api/owner/stores/sync)
// ---------------------------------------------------------------------
const fs = require('fs');

async function autoMigrateSchemaOnBoot() {
  if (!pool || process.env.AUTO_MIGRATE !== 'true') return; // اختياري صراحة: لا ترحيل إلا بضبط AUTO_MIGRATE=true في بيئة خادم المستخدم
  try {
    const schemaPath = path.join(__dirname, '..', 'database', 'schema.sql');
    const patch10Path = path.join(__dirname, '..', 'database', 'schema_v10_patch.sql');
    const chk = await pool.query("SELECT to_regclass('public.accounts') AS reg");
    if (!chk.rows[0] || !chk.rows[0].reg) {
      if (fs.existsSync(schemaPath)) {
        await pool.query(fs.readFileSync(schemaPath, 'utf8'));
        console.log('[AUTO_MIGRATE] تم تأسيس مخطط قاعدة البيانات الأساسي بنجاح');
      }
    }
    if (fs.existsSync(patch10Path)) {
      await pool.query(fs.readFileSync(patch10Path, 'utf8'));
    }
    const patch11Path = path.join(__dirname, '..', 'database', 'schema_v11_patch.sql');
    if (fs.existsSync(patch11Path)) {
      await pool.query(fs.readFileSync(patch11Path, 'utf8'));
    }
    const patch12Path = path.join(__dirname, '..', 'database', 'schema_v12_patch.sql');
    if (fs.existsSync(patch12Path)) {
      await pool.query(fs.readFileSync(patch12Path, 'utf8'));
    }
    const patch13Path = path.join(__dirname, '..', 'database', 'schema_v13_patch.sql');
    if (fs.existsSync(patch13Path)) {
      await pool.query(fs.readFileSync(patch13Path, 'utf8'));
    }
    const patch14Path = path.join(__dirname, '..', 'database', 'schema_v14_patch.sql');
    if (fs.existsSync(patch14Path)) {
      await pool.query(fs.readFileSync(patch14Path, 'utf8'));
    }
    const patch15Path = path.join(__dirname, '..', 'database', 'schema_v15_patch.sql');
    if (fs.existsSync(patch15Path)) {
      await pool.query(fs.readFileSync(patch15Path, 'utf8'));
    }
    const patch16Path = path.join(__dirname, '..', 'database', 'schema_v16_patch.sql');
    if (fs.existsSync(patch16Path)) {
      await pool.query(fs.readFileSync(patch16Path, 'utf8'));
      console.log('[AUTO_MIGRATE] تم تطبيق ترقيات الإصدار v16.0.0 بنجاح');
    }
  } catch (err) {
    console.error('[AUTO_MIGRATE] تحذير أثناء الترقية التلقائية:', err.message);
  }
}
autoMigratePromise = autoMigrateSchemaOnBoot();

function stripWhatsappSecrets(snapshot) {
  // توكن واتساب ورابط Webhook يبقيان عند المستخدم على جهازه/في بيئة خادمه،
  // ولا يُخزَّنان داخل لقطات المزامنة حتى لو أرسلهما عميل قديم
  try {
    const wa = snapshot && snapshot.settings && snapshot.settings.whatsappApi;
    if (wa && typeof wa === 'object') { delete wa.accessToken; delete wa.webhookUrl; }
    const mg = snapshot && snapshot.settings && snapshot.settings.merchantGateway;
    if (mg && typeof mg === 'object') { delete mg.apiKey; delete mg.webhookSecret; }
  } catch (_) {}
}

async function indexPublicTokensFromSnapshot(client, accountId, snapshot) {
  if (!snapshot || typeof snapshot !== 'object') return;
  const bizName = (snapshot.settings && snapshot.settings.name) || 'المتجر';
  const bizPhone = (snapshot.settings && (snapshot.settings.whatsapp || snapshot.settings.phone)) || '';
  const defCur = (snapshot.settings && snapshot.settings.defaultCurrency) || 'YER';
  const redeemVal = Number((snapshot.settings && snapshot.settings.loyalty && snapshot.settings.loyalty.redeemValue) || 20) || 20;
  const activeTokens = [];

  if (Array.isArray(snapshot.tickets)) {
    for (const tk of snapshot.tickets.slice(0, 300)) {
      if (tk && typeof tk.trackToken === 'string' && tk.trackToken.length >= 12) {
        const tok = tk.trackToken.slice(0, 96);
        activeTokens.push(tok);
        const pub = {
          ticket_no: tk.number, device_model: tk.device, status: tk.status,
          currency: tk.currency, estimated_cost: tk.cost, warranty_until: tk.warrantyUntil || null,
          business_name: bizName, business_phone: bizPhone, updated_at: new Date().toISOString()
        };
        await client.query(
          `INSERT INTO public_portal_tokens (token, account_id, token_kind, public_json, updated_at)
           VALUES ($1, $2, 'repair_track', $3::jsonb, NOW())
           ON CONFLICT (token) DO UPDATE SET public_json = EXCLUDED.public_json, updated_at = NOW() WHERE public_portal_tokens.account_id = EXCLUDED.account_id`,
          [tok, accountId, JSON.stringify(pub)]
        );
      }
    }
  }

  if (Array.isArray(snapshot.customers)) {
    const txs = Array.isArray(snapshot.transactions) ? snapshot.transactions : [];
    const paidRef = (rt, rid) => txs.filter((t) => t && t.refType === rt && t.refId === rid && (t.type === 'income' || t.type === 'expense'))
      .reduce((s, t) => s + (Number(t.amount) || 0), 0);
    for (const cu of snapshot.customers.slice(0, 300)) {
      if (cu && typeof cu.portalToken === 'string' && cu.portalToken.length >= 12) {
        const tok = cu.portalToken.slice(0, 96);
        activeTokens.push(tok);
        const cNameLow = String(cu.name || '').toLowerCase();
        const cPhoneDigits = String(cu.phone || '').replace(/\D/g, '');
        const matchMe = (n, p) => (cNameLow && String(n || '').toLowerCase() === cNameLow) ||
          (cPhoneDigits && String(p || '').replace(/\D/g, '') === cPhoneDigits);
        const tkList = (Array.isArray(snapshot.tickets) ? snapshot.tickets : [])
          .filter((t) => t && matchMe(t.customerName, t.phone)).slice(0, 8)
          .map((t) => ({
            no: t.number, dev: t.device, st: t.status, dt: t.date, due: t.dueDate || '',
            war: t.warrantyUntil || '', cost: Number(t.cost) || 0,
            rem: Math.max(0, round2((Number(t.cost) || 0) - paidRef('ticket', t.id))), cur: t.currency || defCur,
          }));
        const insList = (Array.isArray(snapshot.installments) ? snapshot.installments : [])
          .filter((pl) => pl && pl.status === 'نشط' && matchMe(pl.customerName, pl.phone)).slice(0, 5)
          .map((pl) => ({
            no: pl.number, sale: pl.saleNumber, cur: pl.currency || defCur,
            items: (Array.isArray(pl.items) ? pl.items : [])
              .filter((i) => (Number(i.amount) || 0) - (Number(i.paid) || 0) > 0).slice(0, 6)
              .map((i) => ({ seq: i.seq, due: i.dueDate, rem: round2((Number(i.amount) || 0) - (Number(i.paid) || 0)) })),
          }));
        const slList = (Array.isArray(snapshot.sales) ? snapshot.sales : [])
          .filter((s) => s && matchMe(s.customerName, s.phone)).slice(0, 6)
          .map((s) => ({ no: s.number, dt: s.date, tot: Number(s.total) || 0, paid: paidRef('sale', s.id), rem: Math.max(0, round2((Number(s.total) || 0) - paidRef('sale', s.id))), cur: s.currency || defCur, seal: s.qrSeal || '' }));
        const ordList = (Array.isArray(snapshot.deliveryOrders) ? snapshot.deliveryOrders : [])
          .filter((o) => o && matchMe(o.customerName, o.phone)).slice(0, 6)
          .map((o) => ({ no: o.number, st: o.status, dt: o.date, amt: Number(o.codAmount) || 0, cur: o.currency || defCur, drv: o.driverName || '' }));
        const debtList = [];
        (Array.isArray(snapshot.sales) ? snapshot.sales : []).filter((x) => x && matchMe(x.customerName, x.phone)).forEach((x) => {
          const rem = Math.max(0, round2((Number(x.total) || 0) - paidRef('sale', x.id)));
          if (rem > 0) debtList.push({ label: 'متبقي فاتورة بيع ' + (x.number || ''), rem, cur: x.currency || defCur, due: '' });
        });
        (Array.isArray(snapshot.tickets) ? snapshot.tickets : []).filter((x) => x && matchMe(x.customerName, x.phone)).forEach((x) => {
          const rem = Math.max(0, round2((Number(x.cost) || 0) - paidRef('ticket', x.id)));
          if (rem > 0) debtList.push({ label: 'متبقي صيانة ' + (x.number || ''), rem, cur: x.currency || defCur, due: '' });
        });
        (Array.isArray(snapshot.debts) ? snapshot.debts : []).filter((x) => x && x.direction === 'toUs' && matchMe(x.partyName, x.phone)).forEach((x) => {
          const rem = Math.max(0, round2((Number(x.amount) || 0) - paidRef('debt', x.id)));
          if (rem > 0) debtList.push({ label: 'دين مسجل', rem, cur: x.currency || defCur, due: x.dueDate || '' });
        });
        const pts = Number(cu.loyaltyPoints) || 0;
        const pubPortal = {
          biz: bizName, ph: bizPhone, cu: cu.name, tier: cu.tier || 'retail',
          pts, ptVal: round2(pts * redeemVal), cur: defCur,
          tk: tkList, ins: insList, sl: slList, ord: ordList, debts: debtList.slice(0, 10),
        };
        await client.query(
          `INSERT INTO public_portal_tokens (token, account_id, token_kind, public_json, updated_at)
           VALUES ($1, $2, 'customer_portal', $3::jsonb, NOW())
           ON CONFLICT (token) DO UPDATE SET public_json = EXCLUDED.public_json, updated_at = NOW() WHERE public_portal_tokens.account_id = EXCLUDED.account_id`,
          [tok, accountId, JSON.stringify(pubPortal)]
        );
      }
    }
  }

  // حذف الرموز القديمة المدوّرة أو الملغاة فور كل مزامنة
  if (activeTokens.length > 0) {
    await client.query(
      `DELETE FROM public_portal_tokens WHERE account_id = $1 AND NOT (token = ANY($2::text[]))`,
      [accountId, activeTokens]
    );
  } else {
    await client.query(`DELETE FROM public_portal_tokens WHERE account_id = $1`, [accountId]);
  }
}

app.get('/api/public/customer-portal/:token', rateLimitTrack, async (req, res, next) => {
  try {
    const db = requireDb();
    const tok = validString(req.params.token, 'token', { required: true, max: 96 });
    const r = await db.query(
      `SELECT public_json, updated_at FROM public_portal_tokens
        WHERE token = $1 AND token_kind = 'customer_portal' LIMIT 1`,
      [tok]
    );
    if (r.rowCount === 0) throw new HttpError(404, 'رابط تطبيق العميل غير موجود');
    res.json({ ...r.rows[0].public_json, updated_at: r.rows[0].updated_at });
  } catch (err) { next(err); }
});

app.post('/api/whatsapp/send', requireAuth, async (req, res, next) => {
  try {
    const to = validString(req.body && req.body.to, 'to', { required: true, max: 30 }).replace(/\D/g, '');
    const text = validString(req.body && req.body.text, 'text', { required: true, max: 3500 });
    const phoneId = process.env.WHATSAPP_PHONE_NUMBER_ID;
    const waToken = process.env.WHATSAPP_ACCESS_TOKEN;
    const waWebhook = process.env.WHATSAPP_WEBHOOK_URL;

    if (phoneId && waToken) {
      const r = await fetch(`https://graph.facebook.com/v21.0/${encodeURIComponent(phoneId)}/messages`, {
        method: 'POST',
        headers: { 'Authorization': `Bearer ${waToken}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ messaging_product: 'whatsapp', to, type: 'text', text: { preview_url: true, body: text } })
      });
      if (!r.ok) throw new HttpError(502, `فشل إرسال Meta WhatsApp API (${r.status})`);
      return res.json({ status: 'sent', provider: 'meta_cloud_api' });
    }
    if (waWebhook) {
      const r = await fetch(waWebhook, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ to, message: text })
      });
      if (!r.ok) throw new HttpError(502, `فشل إرسال WhatsApp Webhook (${r.status})`);
      return res.json({ status: 'sent', provider: 'webhook' });
    }
    throw new HttpError(503, 'لم يُضبط WHATSAPP_ACCESS_TOKEN أو WHATSAPP_WEBHOOK_URL في بيئة الخادم');
  } catch (err) { next(err); }
});

app.post('/api/owner/stores/sync', requireAuth, async (req, res, next) => {
  try {
    const { accountId } = req.auth;
    const storeCode = validString(req.body && req.body.store_code, 'store_code', { required: true, max: 40 });
    const name = validString(req.body && req.body.name, 'name', { required: true, max: 180 });
    const storeType = validString(req.body && req.body.store_type, 'store_type', { max: 100 }) || null;
    const cur = validCurrency(req.body && req.body.default_currency);
    const snap = (req.body && req.body.snapshot && typeof req.body.snapshot === 'object') ? req.body.snapshot : {};
    stripWhatsappSecrets(snap);
    const db = requireDb();
    const r = await db.query(
      `INSERT INTO owner_stores (account_id, store_code, name, store_type, default_currency, snapshot_json, updated_at)
       VALUES ($1, $2, $3, $4, $5, $6::jsonb, NOW())
       ON CONFLICT (account_id, store_code) DO UPDATE
         SET name = EXCLUDED.name, store_type = COALESCE(EXCLUDED.store_type, owner_stores.store_type),
             default_currency = EXCLUDED.default_currency, snapshot_json = EXCLUDED.snapshot_json, updated_at = NOW()
       RETURNING id, store_code, name, updated_at`,
      [accountId, storeCode, name, storeType, cur, JSON.stringify(snap)]
    );
    res.json({ status: 'ok', store: r.rows[0] });
  } catch (err) { next(err); }
});

app.get('/api/owner/stores', requireAuth, async (req, res, next) => {
  try {
    const db = requireDb();
    const r = await db.query(
      'SELECT id, store_code, name, default_currency, updated_at FROM owner_stores WHERE account_id = $1 ORDER BY created_at ASC',
      [req.auth.accountId]
    );
    res.json({ count: r.rowCount, rows: r.rows });
  } catch (err) { next(err); }
});


// سحب كافة محلات المالك المزامنة مع لقطاتها الكاملة إلى جهاز جديد (v11.0.0)
app.get('/api/owner/stores/pull', requireAuth, async (req, res, next) => {
  try {
    const db = requireDb();
    const r = await db.query(
      'SELECT id, store_code, name, store_type, default_currency, snapshot_json, updated_at FROM owner_stores WHERE account_id = $1 ORDER BY created_at ASC',
      [req.auth.accountId]
    );
    res.json({ count: r.rowCount, rows: r.rows });
  } catch (err) { next(err); }
});

// عرض الأجهزة المتصلة بحساب المزامنة (v11.0.0)
app.get('/api/sync/devices', requireAuth, async (req, res, next) => {
  try {
    const db = requireDb();
    const r = await db.query(
      'SELECT device_id, device_name, app_version, last_sync_at FROM sync_devices WHERE account_id = $1 ORDER BY last_sync_at DESC',
      [req.auth.accountId]
    );
    res.json({ count: r.rowCount, rows: r.rows });
  } catch (err) { next(err); }
});


// ---------------------------------------------------------------------
// إضافات الخادم v12.0.0:
// ١) بث المزامنة الحية اللحظية بين الأجهزة عبر Server-Sent Events (/api/sync/stream)
// ٢) نشر واستقبال طلبات المتجر الإلكتروني العام المرتبط بالمخزون (/api/storefront/*)
// ---------------------------------------------------------------------
const liveSyncClients = new Map(); // accountId -> Set<res>

function notifyLiveSyncSubscribers(accountId, payload) {
  const subs = liveSyncClients.get(String(accountId));
  if (!subs || subs.size === 0) return;
  const msg = `event: sync_update\ndata: ${JSON.stringify(payload)}\n\n`;
  for (const clientRes of subs) {
    try { clientRes.write(msg); } catch (_) {}
  }
}

const ephemeralStreamTickets = new Map();

app.post('/api/sync/stream-ticket', requireAuth, (req, res) => {
  const now = Date.now();
  for (const [k, v] of ephemeralStreamTickets.entries()) {
    if (v.expiresAt <= now) ephemeralStreamTickets.delete(k);
  }
  const ticket = 'st_' + crypto.randomBytes(24).toString('hex');
  ephemeralStreamTickets.set(ticket, {
    accountId: String(req.auth.accountId),
    expiresAt: now + 60000,
  });
  res.json({ ticket, expires_in_sec: 60 });
});

app.get('/api/sync/stream', async (req, res, next) => {
  try {
    let accountId = '';
    const qTicket = String(req.query.ticket || '').trim();
    if (qTicket && ephemeralStreamTickets.has(qTicket)) {
      const entry = ephemeralStreamTickets.get(qTicket);
      ephemeralStreamTickets.delete(qTicket);
      if (entry && entry.expiresAt > Date.now()) {
        accountId = entry.accountId;
      }
    }
    if (!accountId) {
      const db = requireDb();
      const header = req.headers.authorization || '';
      const rawToken = header.startsWith('Bearer ') ? header.slice(7).trim() : String(req.query.token || '').trim();
      if (!rawToken) throw new HttpError(401, 'تذكرة أو رمز البث الحي مطلوب');
      const tokenHash = sha256Hex(rawToken);
      const sRes = await db.query(
        `SELECT account_id, user_id FROM user_sessions WHERE token_hash = $1 AND expires_at > NOW() LIMIT 1`,
        [tokenHash]
      );
      if (sRes.rowCount === 0) throw new HttpError(401, 'جلسة غير صالحة أو منتهية');
      accountId = String(sRes.rows[0].account_id);
    }

    res.setHeader('Content-Type', 'text/event-stream; charset=utf-8');
    res.setHeader('Cache-Control', 'no-cache, no-transform');
    res.setHeader('Connection', 'keep-alive');
    if (typeof res.flushHeaders === 'function') res.flushHeaders();
    res.write(`event: connected\ndata: {"status":"live","version":"${VERSION}"}\n\n`);

    if (!liveSyncClients.has(accountId)) liveSyncClients.set(accountId, new Set());
    liveSyncClients.get(accountId).add(res);

    const hb = setInterval(() => {
      try { res.write(': ping\n\n'); } catch (_) {}
    }, 25000);

    req.on('close', () => {
      clearInterval(hb);
      const set = liveSyncClients.get(accountId);
      if (set) {
        set.delete(res);
        if (set.size === 0) liveSyncClients.delete(accountId);
      }
    });
  } catch (err) { next(err); }
});

// نشر كتالوج المتجر الإلكتروني العام (أسعار المفرد فقط دون التكلفة أو الجملة)
app.post('/api/storefront/publish', requireAuth, async (req, res, next) => {
  try {
    const db = requireDb();
    const { accountId } = req.auth;
    const rawSlug = validString(req.body && req.body.slug, 'slug', { required: true, max: 80 }).toLowerCase();
    if (!/^[a-z0-9][a-z0-9\-]{2,78}$/.test(rawSlug)) {
      throw new HttpError(400, 'معرّف المتجر يجب أن يتكون من حروف إنجليزية صغيرة أو أرقام أو شرطة (3 أحرف على الأقل)');
    }
    const bizName = validString(req.body && req.body.business_name, 'business_name', { required: true, max: 180 });
    const wa = validString(req.body && req.body.whatsapp, 'whatsapp', { max: 40 }) || '';
    const note = validString(req.body && req.body.welcome_note, 'welcome_note', { max: 500 }) || '';
    const zones = Array.isArray(req.body && req.body.zones) ? req.body.zones.slice(0, 30) : [];
    const items = Array.isArray(req.body && req.body.items) ? req.body.items.slice(0, 300).map((it) => ({
      id: String(it.id || '').slice(0, 80),
      k: it.k === 'b' ? 'b' : 'p',
      n: String(it.n || '').slice(0, 180),
      c: String(it.c || 'عام').slice(0, 80),
      pr: Math.max(0, Number(it.pr) || 0),
      cur: CURRENCIES.includes(it.cur) ? it.cur : 'YER',
      q: Math.max(0, Math.floor(Number(it.q) || 0)),
      ic: String(it.ic || '📱').slice(0, 8),
    })) : [];

    const existing = await db.query('SELECT account_id FROM public_storefronts WHERE slug = $1', [rawSlug]);
    if (existing.rowCount > 0 && existing.rows[0].account_id !== accountId) {
      throw new HttpError(409, 'هذا المعرّف محجوز لمتجر آخر — اختر معرّفاً مختلفاً');
    }

    const r = await db.query(
      `INSERT INTO public_storefronts (slug, account_id, business_name, whatsapp, welcome_note, zones_json, catalog_json, updated_at)
       VALUES ($1, $2, $3, $4, $5, $6::jsonb, $7::jsonb, NOW())
       ON CONFLICT (slug) DO UPDATE
         SET business_name = EXCLUDED.business_name, whatsapp = EXCLUDED.whatsapp,
             welcome_note = EXCLUDED.welcome_note, zones_json = EXCLUDED.zones_json,
             catalog_json = EXCLUDED.catalog_json, updated_at = NOW()
       RETURNING slug, updated_at`,
      [rawSlug, accountId, bizName, wa, note, JSON.stringify(zones), JSON.stringify(items)]
    );
    res.json({ status: 'published', storefront: r.rows[0] });
  } catch (err) { next(err); }
});

app.get('/api/public/storefront/:slug', rateLimitTrack, async (req, res, next) => {
  try {
    const db = requireDb();
    const slug = validString(req.params.slug, 'slug', { required: true, max: 80 }).toLowerCase();
    const r = await db.query(
      'SELECT slug, business_name, whatsapp, welcome_note, zones_json, catalog_json, updated_at FROM public_storefronts WHERE slug = $1 LIMIT 1',
      [slug]
    );
    if (r.rowCount === 0) throw new HttpError(404, 'المتجر غير موجود');
    res.json(r.rows[0]);
  } catch (err) { next(err); }
});

app.post('/api/public/storefront/:slug/order', rateLimitTrack, async (req, res, next) => {
  try {
    const db = requireDb();
    const slug = validString(req.params.slug, 'slug', { required: true, max: 80 }).toLowerCase();
    const sf = await db.query('SELECT account_id FROM public_storefronts WHERE slug = $1 LIMIT 1', [slug]);
    if (sf.rowCount === 0) throw new HttpError(404, 'المتجر غير موجود');
    const accountId = sf.rows[0].account_id;
    const cname = validString(req.body && req.body.customer_name, 'customer_name', { required: true, max: 150 });
    const cphone = validString(req.body && req.body.customer_phone, 'customer_phone', { required: true, max: 40 });
    const addr = validString(req.body && req.body.address, 'address', { max: 400 }) || '';
    const cur = validCurrency(req.body && req.body.currency);
    const total = Math.max(0, round2(Number(req.body && req.body.total) || 0));
    const code = validString(req.body && req.body.order_code, 'order_code', { max: 4000 }) || '';
    const items = Array.isArray(req.body && req.body.items) ? req.body.items.slice(0, 50) : [];

    const clientUid = validString(req.body && req.body.client_order_uid, 'client_order_uid', { max: 80 }) || null;
    if (clientUid) {
      const exOrd = await db.query(
        'SELECT id, created_at FROM storefront_orders WHERE account_id = $1 AND client_order_uid = $2 LIMIT 1',
        [accountId, clientUid]
      );
      if (exOrd.rowCount > 0) {
        return res.status(200).json({ status: 'already_synced', order_id: exOrd.rows[0].id, created_at: exOrd.rows[0].created_at });
      }
    }
    const ins = await db.query(
      `INSERT INTO storefront_orders (account_id, slug, customer_name, customer_phone, address, currency, total, order_code, items_json, client_order_uid)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9::jsonb, $10) RETURNING id, created_at`,
      [accountId, slug, cname, cphone, addr, cur, total, code, JSON.stringify(items), clientUid]
    );
    notifyLiveSyncSubscribers(accountId, { type: 'new_web_order', customer_name: cname, total, currency: cur });
    res.status(201).json({ status: 'received', order_id: ins.rows[0].id, created_at: ins.rows[0].created_at });
  } catch (err) { next(err); }
});


// ---------------------------------------------------------------------
// مسارات الإصدار v13.0.0:
// - سحب طلبات المتجر الإلكتروني لحساب التاجر (/api/storefront/orders)
// - جلسات دفع التاجر الموثّقة وتحقق HMAC-SHA256 Webhook (/api/payments/merchant/*)
// - تقييمات رضا العملاء بعد التسليم المرتبطة بالفنيين (/api/public/ratings/:token)
// ---------------------------------------------------------------------
app.get('/api/storefront/orders', requireAuth, async (req, res, next) => {
  try {
    const db = requireDb();
    const r = await db.query(
      `SELECT id, slug, customer_name, customer_phone, address, currency, total, order_code, items_json, status, created_at
         FROM storefront_orders WHERE account_id = $1 ORDER BY created_at DESC LIMIT 100`,
      [req.auth.accountId]
    );
    res.json({ count: r.rowCount, rows: r.rows });
  } catch (err) { next(err); }
});

app.post('/api/payments/merchant/session', requireAuth, async (req, res, next) => {
  try {
    const db = requireDb();
    const b = req.body || {};
    const token = validString(b.session_token, 'session_token', { required: true, max: 80 });
    const refKind = validString(b.ref_kind, 'ref_kind', { required: true, max: 30 });
    const refId = validString(b.ref_id, 'ref_id', { required: true, max: 80 });
    const subId = validString(b.sub_item_id, 'sub_item_id', { max: 80 }) || null;
    const title = validString(b.title, 'title', { required: true, max: 200 });
    const cname = validString(b.customer_name, 'customer_name', { max: 150 }) || '';
    const amount = validAmount(b.amount, 'amount', { min: 0, required: true });
    const currency = validCurrency(b.currency);

    await db.query(
      `INSERT INTO merchant_payment_sessions
         (session_token, account_id, ref_kind, ref_id, sub_item_id, title, customer_name, amount, currency)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
       ON CONFLICT (session_token) DO NOTHING`,
      [token, req.auth.accountId, refKind, refId, subId, title, cname, amount, currency]
    );
    res.status(201).json({ status: 'created', session_token: token });
  } catch (err) { next(err); }
});

app.get('/api/payments/merchant/sessions', requireAuth, async (req, res, next) => {
  try {
    const db = requireDb();
    const r = await db.query(
      `SELECT session_token, ref_kind, ref_id, sub_item_id, title, customer_name, amount, currency, status, transfer_ref, gateway_tx_id, created_at
         FROM merchant_payment_sessions WHERE account_id = $1 ORDER BY created_at DESC LIMIT 100`,
      [req.auth.accountId]
    );
    res.json({ count: r.rowCount, rows: r.rows });
  } catch (err) { next(err); }
});

app.post('/api/public/payments/:token/report-transfer', rateLimitTrack, async (req, res, next) => {
  try {
    const db = requireDb();
    const tok = validString(req.params.token, 'token', { required: true, max: 80 });
    const ref = validString(req.body && req.body.transfer_ref, 'transfer_ref', { required: true, max: 140 });
    const r = await db.query(
      `UPDATE merchant_payment_sessions
          SET status = CASE WHEN status = 'pending' THEN 'manual_reported' ELSE status END,
              transfer_ref = $2, updated_at = NOW()
        WHERE session_token = $1
        RETURNING account_id, amount, currency, status`,
      [tok, ref]
    );
    if (r.rowCount === 0) throw new HttpError(404, 'جلسة الدفع غير موجودة');
    notifyLiveSyncSubscribers(r.rows[0].account_id, {
      type: 'payment_reported', session_token: tok, amount: r.rows[0].amount, currency: r.rows[0].currency,
    });
    res.json({ status: r.rows[0].status });
  } catch (err) { next(err); }
});

app.post('/api/payments/merchant/webhook', async (req, res, next) => {
  try {
    const secret = process.env.MERCHANT_WEBHOOK_SECRET || '';
    if (!secret) throw new HttpError(503, 'MERCHANT_WEBHOOK_SECRET غير مضبوط في بيئة الخادم');
    const sigHeader = String(req.headers['x-merchant-signature'] || '').trim();
    if (!sigHeader || !req.rawBody) throw new HttpError(401, 'توقيع Webhook مفقود');

    const expectedHex = crypto.createHmac('sha256', secret).update(req.rawBody).digest('hex');
    const a = Buffer.from(sigHeader, 'utf8');
    const b = Buffer.from(expectedHex, 'utf8');
    if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
      throw new HttpError(401, 'توقيع Webhook غير صالح');
    }

    const db = requireDb();
    const tok = validString(req.body && req.body.session_token, 'session_token', { required: true, max: 80 });
    const gwTx = validString(req.body && req.body.transaction_id, 'transaction_id', { required: true, max: 140 });
    const r = await db.query(
      `UPDATE merchant_payment_sessions
          SET status = 'paid_verified', gateway_tx_id = $2, webhook_json = $3::jsonb, updated_at = NOW()
        WHERE session_token = $1
        RETURNING account_id, amount, currency`,
      [tok, gwTx, JSON.stringify(req.body || {})]
    );
    if (r.rowCount === 0) throw new HttpError(404, 'جلسة الدفع غير معروفة');
    notifyLiveSyncSubscribers(r.rows[0].account_id, {
      type: 'payment_verified', session_token: tok, amount: r.rows[0].amount, currency: r.rows[0].currency,
    });
    res.json({ status: 'verified' });
  } catch (err) { next(err); }
});

app.post('/api/public/ratings/:token', rateLimitTrack, async (req, res, next) => {
  try {
    const db = requireDb();
    const tok = validString(req.params.token, 'token', { required: true, max: 96 });
    const pTok = await db.query('SELECT account_id FROM public_portal_tokens WHERE token = $1 LIMIT 1', [tok]);
    if (pTok.rowCount === 0) throw new HttpError(404, 'رمز التقييم غير معروف على الخادم');
    const accountId = pTok.rows[0].account_id;
    const ticketNo = validString(req.body && req.body.ticket_no, 'ticket_no', { required: true, max: 40 });
    const eng = validString(req.body && req.body.engineer_name, 'engineer_name', { max: 150 }) || '';
    const cname = validString(req.body && req.body.customer_name, 'customer_name', { max: 150 }) || '';
    const stars = Math.min(5, Math.max(1, Math.floor(Number(req.body && req.body.stars) || 5)));
    const comment = validString(req.body && req.body.comment, 'comment', { max: 600 }) || '';

    const ins = await db.query(
      `INSERT INTO customer_ratings (account_id, ticket_no, engineer_name, customer_name, stars, comment)
       VALUES ($1, $2, $3, $4, $5, $6) RETURNING id, created_at`,
      [accountId, ticketNo, eng, cname, stars, comment]
    );
    notifyLiveSyncSubscribers(accountId, { type: 'new_customer_rating', ticket_no: ticketNo, stars });
    res.status(201).json({ status: 'recorded', id: ins.rows[0].id });
  } catch (err) { next(err); }
});

app.get('/api/ratings/pull', requireAuth, async (req, res, next) => {
  try {
    const db = requireDb();
    const r = await db.query(
      'SELECT id, ticket_no, engineer_name, customer_name, stars, tags_json, comment, created_at FROM customer_ratings WHERE account_id = $1 ORDER BY created_at DESC LIMIT 100',
      [req.auth.accountId]
    );
    res.json({ count: r.rowCount, rows: r.rows });
  } catch (err) { next(err); }
});


// ---------------------------------------------------------------------
// مسارات الإصدار v14.0.0:
// - تحديث حالة طلب المتجر بعد تحميله في الكاشير (PATCH /api/storefront/orders/:id)
// - استقبال حجوزات مواعيد الصيانة السريعة (٣٠د) وبث إشعار فوري للفنيين
// - مؤشرات لحظية لنسخة ويب المالك (GET /api/owner/live-kpis)
// ---------------------------------------------------------------------
app.patch('/api/storefront/orders/:id', requireAuth, async (req, res, next) => {
  try {
    const db = requireDb();
    const ordId = validString(req.params.id, 'id', { required: true, max: 60 });
    const st = validString(req.body && req.body.status, 'status', { required: true, max: 40 });
    if (!['new', 'loaded_in_pos', 'confirmed', 'delivered', 'cancelled'].includes(st)) {
      throw new HttpError(400, 'حالة طلب غير مسموحة');
    }
    const r = await db.query(
      `UPDATE storefront_orders SET status = $3 WHERE account_id = $1 AND id = $2 RETURNING id, status`,
      [req.auth.accountId, ordId, st]
    );
    if (r.rowCount === 0) throw new HttpError(404, 'الطلب غير موجود');
    res.json({ status: 'updated', order: r.rows[0] });
  } catch (err) { next(err); }
});

app.post('/api/public/bookings/:token', rateLimitTrack, async (req, res, next) => {
  try {
    const db = requireDb();
    const tok = validString(req.params.token, 'token', { required: true, max: 96 });
    const pTok = await db.query('SELECT account_id FROM public_portal_tokens WHERE token = $1 LIMIT 1', [tok]);
    if (pTok.rowCount === 0) throw new HttpError(404, 'رمز الحجز غير معروف على الخادم');
    const accountId = pTok.rows[0].account_id;
    const b = req.body || {};
    const cname = validString(b.customer_name, 'customer_name', { required: true, max: 150 });
    const cphone = validString(b.customer_phone, 'customer_phone', { required: true, max: 40 });
    const dev = validString(b.device_model, 'device_model', { required: true, max: 160 });
    const iss = validString(b.issue_desc, 'issue_desc', { max: 400 }) || '';
    const sDate = validString(b.slot_date, 'slot_date', { required: true, max: 16 }).slice(0, 10);
    const sTime = validString(b.slot_time, 'slot_time', { required: true, max: 16 });
    const isExp = Boolean(b.is_express);
    if (!/^\d{4}-\d{2}-\d{2}$/.test(sDate) || isNaN(Date.parse(sDate))) {
      throw new HttpError(400, 'slot_date يجب أن يكون بصيغة YYYY-MM-DD');
    }
    if (!/^([01]\d|2[0-3]):[0-5]\d$/.test(sTime)) {
      throw new HttpError(400, 'slot_time يجب أن يكون بصيغة HH:MM');
    }

    const ins = await db.query(
      `INSERT INTO repair_bookings (account_id, customer_name, customer_phone, device_model, issue_desc, slot_date, slot_time, is_express)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8) RETURNING id, created_at`,
      [accountId, cname, cphone, dev, iss, sDate, sTime, isExp]
    );
    notifyLiveSyncSubscribers(accountId, {
      type: 'new_repair_booking', customer_name: cname, device_model: dev, slot_date: sDate, slot_time: sTime, is_express: isExp,
    });
    res.status(201).json({ status: 'booked', booking_id: ins.rows[0].id });
  } catch (err) { next(err); }
});

app.get('/api/bookings/pull', requireAuth, async (req, res, next) => {
  try {
    const db = requireDb();
    const r = await db.query(
      `SELECT id, customer_name, customer_phone, device_model, issue_desc, slot_date, slot_time, is_express, status, created_at
         FROM repair_bookings WHERE account_id = $1 ORDER BY created_at DESC LIMIT 100`,
      [req.auth.accountId]
    );
    res.json({ count: r.rowCount, rows: r.rows });
  } catch (err) { next(err); }
});

app.get('/api/owner/live-kpis', requireAuth, async (req, res, next) => {
  try {
    const db = requireDb();
    const snap = await db.query(
      `SELECT app_version, updated_at, sync_revision, last_device_name FROM account_snapshots WHERE account_id = $1`,
      [req.auth.accountId]
    );
    const pendingOrd = await db.query(
      `SELECT COUNT(*)::int AS cnt FROM storefront_orders WHERE account_id = $1 AND COALESCE(status, 'new') <> 'loaded_in_pos'`,
      [req.auth.accountId]
    );
    const todayBk = await db.query(
      `SELECT COUNT(*)::int AS cnt FROM repair_bookings WHERE account_id = $1 AND slot_date = CURRENT_DATE`,
      [req.auth.accountId]
    );
    res.json({
      version: VERSION,
      snapshot_meta: snap.rows[0] || null,
      pending_web_orders: pendingOrd.rows[0].cnt,
      today_bookings: todayBk.rows[0].cnt,
    });
  } catch (err) { next(err); }
});

// ---------------------------------------------------------------------
// مسارات الإصدار v15.0.0:
// ١) المزامنة التفاضلية الذرية للسجلات المتغيرة (POST & GET /api/sync/delta)
// ٢) فحص سلامة وتوازن اللقطة المحاسبية على الخادم (GET /api/integrity/audit)
// ---------------------------------------------------------------------
const ALLOWED_DELTA_COLS = new Set([
  'warehouses','accounts','products','customers','suppliers','sales','purchases','tickets',
  'transactions','debts','journal','returns','quotes','contracts','contractInvoices',
  'installments','stockMovements','cashClosings','staff','auditLog','warrantyClaims',
  'parkedCarts','branches','attendance','payrolls','purchaseOrders','loyaltyLog',
  'buybacks','supplierRma','currencyExchanges','drivers','deliveryOrders','fiscalClosings',
  'whatsappLogs','deliveryZones','bundles','recurringExpenses','vouchers','serviceSubscriptions',
  'paymentMethods','paymentLinks','webOrders','customerRatings','storeDocuments','aiDiagLogs',
  'paymentSessions','repairBookings','branchTransfers','bankReconciliations','liveNotifications',
  'tradeInDeals','telecomOperators','telecomTxs','deviceHarvests','partnerLabs',
  'outsourcedRepairs','workshopAssets','vanTrips'
]);

app.post('/api/sync/delta', requireAuth, async (req, res, next) => {
  try {
    const { accountId, userId } = req.auth;
    const body = req.body || {};
    const ops = Array.isArray(body.ops) ? body.ops.slice(0, 300) : [];
    const baseRev = Number(body.base_revision) || 0;
    const deviceId = validString(body.device_id, 'device_id', { max: 80 }) || null;
    const deviceName = validString(body.device_name, 'device_name', { max: 140 }) || null;
    const ver = validString(body.version || VERSION, 'version', { max: 20 });

    const result = await withTransaction(async (client) => {
      const cur = await client.query(
        'SELECT snapshot_json, sync_revision, updated_at FROM account_snapshots WHERE account_id = $1 FOR UPDATE',
        [accountId]
      );
      if (cur.rowCount === 0 || !cur.rows[0].snapshot_json) {
        throw new HttpError(409, 'لا توجد لقطة تأسيسية بعد على الخادم — ارفع لقطة كاملة أولاً');
      }
      const snap = cur.rows[0].snapshot_json;
      const curRev = Number(cur.rows[0].sync_revision) || 0;

      // جلب أي دفعات تفاضلية فاتت هذا الجهاز منذ baseRev لدمجها دون تعارض
      const missedRes = baseRev > 0 && curRev > baseRev
        ? await client.query(
            'SELECT ops_json FROM sync_deltas WHERE account_id = $1 AND revision > $2 ORDER BY revision ASC LIMIT 50',
            [accountId, baseRev]
          )
        : { rows: [] };

      const incomingSettings = (body.settings && typeof body.settings === 'object' && !Array.isArray(body.settings))
        ? { ...body.settings } : null;
      if (incomingSettings) {
        delete incomingSettings._savedAtMs;
        delete incomingSettings._slimLocalMirror;
        snap.settings = Object.assign(snap.settings || {}, incomingSettings);
        stripWhatsappSecrets(snap);
      }
      if (body.seq && typeof body.seq === 'object' && !Array.isArray(body.seq)) {
        snap.seq = snap.seq || {};
        for (const [k, v] of Object.entries(body.seq)) {
          snap.seq[k] = Math.max(Number(snap.seq[k]) || 0, Number(v) || 0);
        }
      }

      const cleanOps = [];
      for (const item of ops) {
        if (!item || typeof item !== 'object' || !ALLOWED_DELTA_COLS.has(item.col)) continue;
        const col = item.col;
        const recId = String(item.id || '').slice(0, 96);
        if (!recId) continue;
        if (!Array.isArray(snap[col])) snap[col] = [];

        if (item.op === 'delete') {
          snap[col] = snap[col].filter((x) => x && x.id !== recId);
          cleanOps.push({ op: 'delete', col, id: recId });
        } else if (item.op === 'upsert' && item.record && typeof item.record === 'object' && JSON.stringify(item.record).length <= 1000000) {
          const recCopy = { ...item.record, id: recId };
          if (col === 'staff') delete recCopy.pin;
          const idx = snap[col].findIndex((x) => x && x.id === recId);
          if (idx >= 0) snap[col][idx] = recCopy;
          else snap[col].unshift(recCopy);
          cleanOps.push({ op: 'upsert', col, id: recId, record: recCopy });
        }
      }

      if (!cleanOps.length && !incomingSettings) {
        return {
          revision: curRev,
          updated_at: cur.rows[0].updated_at,
          missed_deltas: missedRes.rows.map((r) => r.ops_json),
        };
      }
      const nextRev = curRev + 1;
      snap.settings = snap.settings || {};
      snap.settings.syncRevision = nextRev;
      const deltaPayload = { ops: cleanOps, settings: incomingSettings, seq: snap.seq || {} };

      await client.query(
        `INSERT INTO sync_deltas (account_id, revision, device_id, device_name, ops_json)
         VALUES ($1, $2, $3, $4, $5::jsonb)`,
        [accountId, nextRev, deviceId, deviceName, JSON.stringify(deltaPayload)]
      );
      const up = await client.query(
        `UPDATE account_snapshots
            SET app_version = $2, snapshot_json = $3::jsonb, sync_revision = $4,
                last_device_id = $5, last_device_name = $6, updated_by = $7, updated_at = NOW()
          WHERE account_id = $1
          RETURNING updated_at`,
        [accountId, ver, JSON.stringify(snap), nextRev, deviceId, deviceName, userId]
      );
      // تحديث فهارس تطبيق العملاء وروابط تتبع الصيانة فوراً عند المزامنة التفاضلية
      await indexPublicTokensFromSnapshot(client, accountId, snap);
      // الاحتفاظ بآخر 200 دفعة تفاضلية لكل حساب لمنع تضخم الجدول
      await client.query(
        `DELETE FROM sync_deltas WHERE account_id = $1 AND revision < $2`,
        [accountId, Math.max(0, nextRev - 200)]
      );
      return {
        revision: nextRev,
        updated_at: up.rows[0].updated_at,
        missed_deltas: missedRes.rows.map((r) => r.ops_json),
      };
    });

    notifyLiveSyncSubscribers(accountId, {
      type: 'delta_update',
      sync_revision: result.revision,
      device_id: deviceId,
      device_name: deviceName,
      updated_at: result.updated_at,
    });
    res.json({ status: 'ok', ...result });
  } catch (err) { next(err); }
});

app.get('/api/sync/delta', requireAuth, async (req, res, next) => {
  try {
    const db = requireDb();
    const sinceRev = Math.max(0, parseInt(req.query.since_rev, 10) || 0);
    const snapRes = await db.query(
      'SELECT sync_revision FROM account_snapshots WHERE account_id = $1',
      [req.auth.accountId]
    );
    if (snapRes.rowCount === 0) return res.json({ latest_revision: 0, deltas: [] });
    const latestRev = Number(snapRes.rows[0].sync_revision) || 0;
    if (sinceRev >= latestRev) return res.json({ latest_revision: latestRev, deltas: [] });

    const dRes = await db.query(
      `SELECT revision, device_id, device_name, ops_json, created_at
         FROM sync_deltas WHERE account_id = $1 AND revision > $2
        ORDER BY revision ASC LIMIT 100`,
      [req.auth.accountId, sinceRev]
    );
    const needFull = dRes.rowCount === 0 || Number(dRes.rows[0].revision) > sinceRev + 1;
    res.json({
      latest_revision: latestRev,
      returned_through: needFull || !dRes.rowCount ? sinceRev : Number(dRes.rows[dRes.rowCount - 1].revision),
      need_full_pull: needFull,
      deltas: needFull ? [] : dRes.rows,
    });
  } catch (err) { next(err); }
});

app.get('/api/integrity/audit', requireAuth, async (req, res, next) => {
  try {
    const db = requireDb();
    const r = await db.query(
      'SELECT snapshot_json, sync_revision, updated_at FROM account_snapshots WHERE account_id = $1',
      [req.auth.accountId]
    );
    if (r.rowCount === 0 || !r.rows[0].snapshot_json) {
      return res.json({ status: 'empty', balanced: true, unbalanced_entries: 0 });
    }
    const snap = r.rows[0].snapshot_json;
    let unbalanced = 0;
    let unknownCurrency = 0;
    const byCurrency = { YER: { debit: 0, credit: 0 }, SAR: { debit: 0, credit: 0 }, USD: { debit: 0, credit: 0 } };
    for (const je of (Array.isArray(snap.journal) ? snap.journal : [])) {
      if (!je || !byCurrency[je.currency]) { unknownCurrency++; continue; }
      let dr = 0, cr = 0;
      for (const l of (Array.isArray(je.lines) ? je.lines : [])) {
        dr = round2(dr + (Number(l && l.debit) || 0));
        cr = round2(cr + (Number(l && l.credit) || 0));
      }
      byCurrency[je.currency].debit = round2(byCurrency[je.currency].debit + dr);
      byCurrency[je.currency].credit = round2(byCurrency[je.currency].credit + cr);
      if (Math.abs(dr - cr) >= 0.01) unbalanced++;
    }
    res.json({
      status: 'audited',
      sync_revision: Number(r.rows[0].sync_revision) || 0,
      updated_at: r.rows[0].updated_at,
      balanced: unbalanced === 0 && unknownCurrency === 0,
      unbalanced_entries: unbalanced,
      unknown_currency_entries: unknownCurrency,
      currencies: byCurrency,
    });
  } catch (err) { next(err); }
});

// CRUD العام بعد النقاط الخاصة حتى لا يلتقطها
app.use('/api', crud);

// ---------------------------------------------------------------------
// معالجة الأخطاء
// ---------------------------------------------------------------------
app.use((req, res) => {
  res.status(404).json({ error: 'النقطة غير موجودة' });
});

// eslint-disable-next-line no-unused-vars
app.use((err, req, res, next) => {
  if (err instanceof HttpError) {
    return res.status(err.status).json({ error: err.message });
  }
  if (err && err.code === '23505') {
    return res.status(409).json({ error: 'قيمة مكررة: سجل بنفس المعرّف الفريد موجود مسبقاً (ربما البريد مسجل)' });
  }
  if (err && err.code === '23503') {
    return res.status(400).json({ error: 'مرجع غير موجود أو سجل مرتبط بسجلات أخرى أو يخص حساباً آخر' });
  }
  if (err && err.code === '23514') {
    return res.status(400).json({ error: err.message || 'قيمة تخالف قيداً في قاعدة البيانات' });
  }
  if (err && err.code === '23502') {
    return res.status(400).json({ error: 'حقل مطلوب ناقص' });
  }
  if (err && err.code === '22P02') {
    return res.status(400).json({ error: 'قيمة بصيغة غير صالحة' });
  }
  if (err && err.type === 'entity.parse.failed') {
    return res.status(400).json({ error: 'JSON غير صالح في جسم الطلب' });
  }
  console.error(err);
  return res.status(500).json({ error: 'خطأ داخلي في الخادم' });
});

const PORT = Number(process.env.PORT) || 4000;
if (require.main === module) {
  app.listen(PORT, () => {
    console.log(`ERP API v${VERSION} يعمل على المنفذ ${PORT}`);
    if (!pool) {
      console.warn('تنبيه: DATABASE_URL غير معيّن — نقاط قاعدة البيانات سترد 503 حتى يُعيّن.');
    }
  });
}

module.exports = app;
