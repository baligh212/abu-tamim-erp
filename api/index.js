'use strict';

// نقطة دخول Vercel Serverless: تصدّر تطبيق Express نفسه من backend
// دون listen — Vercel يستدعيه كدالة لكل طلب /api/* (انظر vercel.json).
// خادم v15.0.0 (يشمل المزامنة التفاضلية /api/sync/delta ومدقق /api/integrity/audit وباتش v15).
// متغيرات البيئة المطلوبة في Vercel: DATABASE_URL (رابط Neon المجمّع
// pooler) وAUTO_MIGRATE=true وNODE_ENV=production. لا أسرار في الكود.
module.exports = require('../backend/api_server');
