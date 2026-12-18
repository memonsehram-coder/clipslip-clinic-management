CliqSlip v2 - Developed by SEHRAM KHALID
=========================================

1) SUPABASE (sirf ek dafa)
   Supabase > SQL Editor mein schema.sql ka poora text paste karke Run karein.

2) VERCEL ENVIRONMENT VARIABLES
   SECRET_KEY        koi lamba random text (zaroori)
   SUPABASE_URL      aap ka Supabase URL
   SUPABASE_KEY      aap ki Supabase key
   ADMIN_ID          aap ka admin login ID (jaise: sehram)
   ADMIN_PASSWORD    aap ka admin password (lamba aur mazboot rakhein)
   PUBLIC_URL        (optional) aap ki site, jaise https://cliqslip.vercel.app  <- QR link isi se banta hai
   SUPPORT_CONTACT   (optional) aap ka WhatsApp number, expiry message mein dikhta hai
   (GMAIL wale variables ab zaroori nahi, hata sakte hain)

3) FILES KA KAAM
   - Is zip ki saari files apne project mein replace kar dein.
   - Apni purani static/logo.png aur static/login_bg.png wahin rehne dein (zip mein nahi hain).
   - requirements.txt mein segno naya hai (QR ke liye), Vercel khud install kar lega.

4) PURANI FILES JO DELETE KARNI HAIN
   varcel.json (ab vercel.json hai), signup.html, verify_otp.html, set_password.html,
   forgot_password.html, setup_clinic.html, bluetooth.html (ab printer.html),
   database_month.html (ab database.html), database_patients.html (ab patients.html)

5) PEHLI DAFA CHALANA
   a) /login par ADMIN_ID aur ADMIN_PASSWORD se login karein, admin panel khulega.
   b) "Naya clinic account" se ID banayein, password screen par ek dafa dikhega (copy kar lein).
   c) Clinic us ID se login kare: pehle naya password, phir doctor form (sirf ek dafa), phir dashboard.
   d) Purane accounts: unka login ID wahi purani email hai, purana password chalega.

6) QR CODE
   Slip par QR patient ke liye hai. Scan karke wo apna token live dekhta hai (login nahi chahiye).
