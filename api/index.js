'use strict';

// نقطة دخول Vercel Serverless: تصدّر تطبيق Express نفسه من backend
// دون listen — Vercel يستدعيه كدالة لكل طلب /api/* (انظر vercel.json).
// خادم v17.0.0 (لوحة إدارة /api/admin/* وسياسات /api/public/app-config وباتش v17، مع ربط استعلام العملاء).
// متغيرات البيئة المطلوبة في Vercel: DATABASE_URL (رابط Neon المجمّع
// pooler) وAUTO_MIGRATE=true وNODE_ENV=production، وللوحة الإدارة ADMIN_MASTER_KEY و/أو SUPER_ADMIN_EMAIL. لا أسرار في الكود.
module.exports = require('../backend/api_server');
