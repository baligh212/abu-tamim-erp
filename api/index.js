'use strict';

// نقطة دخول Vercel Serverless: تصدّر تطبيق Express نفسه من backend
// دون listen — Vercel يستدعيه كدالة لكل طلب /api/* (انظر vercel.json).
// خادم v14.0.0 (يشمل مسارات حجوزات الصيانة ومؤشرات المالك وباتش v14).
// متغيرات البيئة المطلوبة في Vercel: DATABASE_URL (رابط Neon المجمّع
// pooler) وAUTO_MIGRATE=true وNODE_ENV=production. لا أسرار في الكود.
module.exports = require('../backend/api_server');
