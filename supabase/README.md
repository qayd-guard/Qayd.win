# نشر خلفية قَيد (Supabase + FCM)

## 1. إعداد مشروع Supabase
1. أنشئ مشروعاً مجانياً على https://supabase.com.
2. افتح **SQL Editor** ونفّذ محتوى الملف:
   `supabase/migrations/001_qayd_partner_system.sql`
3. من **Authentication → Providers → Email**: فعّل تسجيل الدخول بالبريد وكلمة المرور (يفضّل تفعيل Confirm Email لرفع الأمان).

## 2. إعداد الأسرار (Secrets) في Supabase Edge Functions
```bash
supabase login
supabase link --project-ref <YOUR_PROJECT_REF>

# مفتاح تشفير رمز الطوارئ الأوفلاين (32+ حرف عشوائي قوي)
supabase secrets set RECOVERY_ENC_KEY="<RANDOM_64_HEX_SECRET>"

# محتوى ملف Firebase Service Account JSON (للإشعارات الفورية FCM HTTP v1)
supabase secrets set FCM_SERVICE_ACCOUNT_JSON='<SERVICE_ACCOUNT_JSON_ONE_LINE>'
```

## 3. نشر الـ Edge Functions
```bash
supabase functions deploy device-register
supabase functions deploy partner-link-manage
supabase functions deploy request-create
supabase functions deploy request-decide
supabase functions deploy device-sync
supabase functions deploy alert-send
```
> **تنبيه أمني:** لا تضع `SUPABASE_SERVICE_ROLE_KEY` أو `RECOVERY_ENC_KEY` أو `FCM_SERVICE_ACCOUNT_JSON` داخل كود ويندوز أو أندرويد أبداً — تبقى حصراً داخل أسرار Supabase!

## 4. إعداد Firebase FCM (مجاني — للإشعارات الفورية فقط)
1. أنشئ مشروع Firebase مجاني على https://console.firebase.google.com.
2. أضف تطبيق Android باسم الحزمة `com.qayd.android`.
3. حمّل `google-services.json` وضعه في:
   `C:\Users\aseel\Desktop\تطبيق قيد\qayd-android\app\google-services.json`
4. من **Project Settings → Service accounts → Generate new private key**، خذ ملف JSON وضعه في السر `FCM_SERVICE_ACCOUNT_JSON` أعلاه.

## 5. ربط المفاتيح العامة بالتطبيقين
انسخ `Project URL` و`anon public key` فقط وضعهما في:
- **ويندوز:** `native/common/supabase_config.hpp`
- **أندرويد:** `app/src/main/java/com/qayd/android/core/cloud/SupabaseConfig.kt`
