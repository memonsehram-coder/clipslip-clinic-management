-- CliqSlip v2: Supabase > SQL Editor mein ye poora ek baar run karein.
-- (Pehli baar chalane se pehle. Dobara chalane se koi nuksan nahi, "if not exists" laga hai.)

-- 1) users table: admin se banne wale accounts ke liye
alter table users add column if not exists is_active boolean default true;
alter table users add column if not exists expiry_date date;
alter table users add column if not exists must_change_password boolean default false;
alter table users add column if not exists profile_done boolean default false;
alter table users add column if not exists last_login timestamptz;
alter table users add column if not exists clinic_address text;
-- purane accounts ko "profile done" maan lo (unhein doctor form dobara na aaye)
update users set profile_done = true where coalesce(clinic_name, '') <> '' and coalesce(doctor_name, '') <> '';

-- 2) patients table: status, emergency, QR code
alter table patients add column if not exists status text;
update patients set status = 'done' where status is null;      -- purane tokens "done" ho jayenge
alter table patients alter column status set default 'waiting';
alter table patients add column if not exists priority boolean default false;
alter table patients add column if not exists track_code text;
create index if not exists patients_track_code_idx on patients (track_code);
create index if not exists patients_doctor_date_idx on patients (doctor_email, date);

-- 3) edit log: kisne kab kya badla
create table if not exists edit_log (
  id bigserial primary key,
  doctor_email text not null,
  date text,
  token text,
  field text,
  old_value text,
  new_value text,
  created_at timestamptz default now()
);
