"""CliqSlip v2 - Clinic token & slip system.  Developed by SEHRAM KHALID."""
from flask import (Flask, render_template, request, redirect, url_for, session,
                   flash, jsonify, Response, abort)
from datetime import timedelta, datetime, timezone
from functools import wraps
from urllib.parse import urlparse
import calendar
import csv
import hashlib
import hmac
import io
import secrets
import base64
import re
import os
import time
import segno
from supabase import create_client, Client
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)

# ------------------------------------------------------------------
# Config
# ------------------------------------------------------------------
_secret = os.environ.get("SECRET_KEY")
if not _secret:
    print("WARNING: SECRET_KEY is not set! Please set it in Vercel.")
    _base = os.environ.get("SUPABASE_KEY", "")
    _secret = (hashlib.sha256(("cliqslip-session:" + _base).encode()).hexdigest()
               if _base else secrets.token_hex(32))
app.secret_key = _secret

SUPABASE_URL = os.environ.get("SUPABASE_URL", "https://ihcghpiezdvnomfxvetu.supabase.co")
SUPABASE_KEY = os.environ.get("SUPABASE_KEY", "")
supabase: Client = create_client(SUPABASE_URL, SUPABASE_KEY)

app.permanent_session_lifetime = timedelta(days=365)
app.config.update(
    SESSION_COOKIE_SECURE=os.environ.get('FLASK_DEBUG') != '1',
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE='Lax',
    MAX_CONTENT_LENGTH=1 * 1024 * 1024,
)

PKT = timezone(timedelta(hours=5))
DEV_NAME = "SEHRAM KHALID"
DAY_RE = re.compile(r'^\d{4}-\d{2}-\d{2}$')
LOGIN_ID_RE = re.compile(r'^[a-z0-9._-]{3,30}$')
CODE_RE = re.compile(r'^[a-z0-9]{6,12}$')
CODE_ALPHABET = 'abcdefghjkmnpqrstuvwxyz23456789'
PW_ALPHABET = 'abcdefghjkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789'
STATE_MSG = {
    'disabled': "This account has been disabled. Please contact the developer.",
    'expired': "Your subscription has expired. Please contact the developer to renew.",
}


# ------------------------------------------------------------------
# Security hooks + template globals
# ------------------------------------------------------------------
@app.before_request
def security_checks():
    session.permanent = True
    if request.method == 'POST':
        origin = request.headers.get('Origin')
        if origin and urlparse(origin).netloc != request.host:
            return "Request blocked.", 403


@app.after_request
def add_security_headers(resp):
    resp.headers['X-Content-Type-Options'] = 'nosniff'
    resp.headers['X-Frame-Options'] = 'DENY'
    resp.headers['Referrer-Policy'] = 'same-origin'
    resp.headers['Strict-Transport-Security'] = 'max-age=31536000; includeSubDomains'
    if request.endpoint != 'static':
        resp.headers['Cache-Control'] = 'no-store'
    return resp


@app.context_processor
def inject_globals():
    return {'dev_name': DEV_NAME, 'support': os.environ.get('SUPPORT_CONTACT', ''),
            'year': now_pkt().year}


# ------------------------------------------------------------------
# Small helpers
# ------------------------------------------------------------------
def now_pkt():
    return datetime.now(PKT)


def today_pkt():
    return now_pkt().strftime("%Y-%m-%d")


def clip(value, n=200):
    if value is None:
        return None
    return str(value).strip()[:n]


def valid_day(s):
    if not DAY_RE.match(s or ''):
        return False
    try:
        datetime.strptime(s, '%Y-%m-%d')
        return True
    except ValueError:
        return False


def parse_day(v):
    try:
        return datetime.strptime(str(v)[:10], '%Y-%m-%d').date()
    except Exception:
        return None


def safe_next(default):
    n = request.form.get('next') or request.args.get('next') or ''
    return n if n.startswith('/') and not n.startswith('//') else default


def fee_number():
    digits = re.sub(r'\D', '', str(session.get('consultation_fee') or ''))
    return int(digits) if digits else 0


def clean_doctor_name(name):
    return re.sub(r'^\s*dr\.?\s*', '', name or '', flags=re.I).strip() or 'Doctor'


def new_code():
    return ''.join(secrets.choice(CODE_ALPHABET) for _ in range(8))


def gen_password():
    return ''.join(secrets.choice(PW_ALPHABET) for _ in range(10))


def public_base():
    env = (os.environ.get('PUBLIC_URL') or '').strip().rstrip('/')
    if env:
        return env
    host = request.host
    scheme = 'http' if host.startswith(('localhost', '127.')) else 'https'
    return f"{scheme}://{host}"


def client_ip():
    fwd = request.headers.get('X-Forwarded-For', '')
    return fwd.split(',')[0].strip() or request.remote_addr or 'unknown'


# ------------------------------------------------------------------
# Login rate limit (Supabase login_attempts table)
# ------------------------------------------------------------------
LOGIN_LIMIT, LOGIN_WINDOW = 5, 600


def blocked(*idents):
    since = (datetime.now(timezone.utc) - timedelta(seconds=LOGIN_WINDOW)).strftime("%Y-%m-%dT%H:%M:%SZ")
    for ident in idents:
        if not ident:
            continue
        try:
            res = (supabase.table('login_attempts').select("id")
                   .eq('bucket', f"login:{ident}").gte('created_at', since)
                   .limit(LOGIN_LIMIT).execute())
            if len(res.data or []) >= LOGIN_LIMIT:
                return True
        except Exception as e:
            print(f"Rate limit check failed: {e}")
    return False


def record_fail(*idents):
    try:
        rows = [{'bucket': f"login:{i}"} for i in idents if i]
        if rows:
            supabase.table('login_attempts').insert(rows).execute()
        if secrets.randbelow(50) == 0:
            old = (datetime.now(timezone.utc) - timedelta(days=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
            supabase.table('login_attempts').delete().lt('created_at', old).execute()
    except Exception as e:
        print(f"Rate limit record failed: {e}")


# ------------------------------------------------------------------
# Users / accounts
# ------------------------------------------------------------------
def get_user(login_id):
    lid = (login_id or '').strip()
    for cand in dict.fromkeys([lid, lid.lower()]):
        if not cand:
            continue
        res = supabase.table('users').select("*").eq('email', cand).execute()
        if res.data:
            return res.data[0]
    return None


def user_update(login_id, data):
    supabase.table('users').update(data).eq('email', login_id).execute()


def verify_password(user_row, password):
    stored = user_row.get('password') or ''
    password = password or ''
    if stored.startswith(('scrypt:', 'pbkdf2:')):
        return check_password_hash(stored, password)
    if stored and hmac.compare_digest(stored.encode(), password.encode()):
        try:   # purana plain-text password: hash karke save
            user_update(user_row['email'], {'password': generate_password_hash(password)})
        except Exception as e:
            print(f"Password upgrade failed: {e}")
        return True
    return False


def days_left(row):
    exp = parse_day(row.get('expiry_date'))
    return None if exp is None else (exp - now_pkt().date()).days


def account_state(row):
    if row.get('is_active') is False:
        return 'disabled'
    d = days_left(row)
    if d is not None and d < 0:
        return 'expired'
    return 'ok'


def load_profile_into_session(row):
    session['doctor_name'] = row.get('doctor_name') or 'Doctor'
    session['clinic_name'] = row.get('clinic_name') or 'CliqSlip Clinic'
    session['clinic_phone'] = row.get('clinic_phone') or ''
    session['clinic_address'] = row.get('clinic_address') or ''
    session['consultation_fee'] = row.get('consultation_fee') or ''
    session['specialization'] = row.get('specialization') or ''
    session['profile_done'] = bool(row.get('profile_done'))
    session['must_change'] = bool(row.get('must_change_password'))
    session['days_left'] = days_left(row)
    session['expiry'] = str(row.get('expiry_date') or '')[:10]
    session['chk'] = time.time()


def login_required(f):
    @wraps(f)
    def wrapper(*a, **k):
        if not session.get('is_logged_in'):
            return redirect(url_for('login'))
        if time.time() - session.get('chk', 0) > 600:   # har 10 minute account dobara check
            try:
                row = get_user(session.get('doctor_email'))
                state = account_state(row) if row else 'disabled'
                if state != 'ok':
                    msg = STATE_MSG[state]
                    session.clear()
                    flash(msg, 'err')
                    return redirect(url_for('login'))
                load_profile_into_session(row)
            except Exception as e:
                print(f"Account refresh failed: {e}")
        ep = request.endpoint
        if session.get('must_change') and ep not in ('change_password', 'logout'):
            return redirect(url_for('change_password'))
        if not session.get('profile_done') and ep not in ('doctor_form', 'change_password', 'logout'):
            return redirect(url_for('doctor_form'))
        return f(*a, **k)
    return wrapper


def admin_required(f):
    @wraps(f)
    def wrapper(*a, **k):
        if not session.get('is_admin'):
            return redirect(url_for('login'))
        return f(*a, **k)
    return wrapper


# ------------------------------------------------------------------
# Auth routes (ID + password; accounts are created by the admin)
# ------------------------------------------------------------------
@app.route('/')
@app.route('/login', methods=['GET', 'POST'])
def login():
    if session.get('is_admin'):
        return redirect(url_for('admin'))
    if session.get('is_logged_in'):
        return redirect(url_for('dashboard'))
    if request.method == 'POST':
        lid = clip(request.form.get('login_id'), 60) or ''
        pw = request.form.get('password') or ''
        ip = client_ip()
        if blocked(lid.lower(), ip):
            flash("Too many attempts. Please try again in 10 minutes.", 'err')
            return render_template('login.html', login_id=lid), 429

        admin_id = (os.environ.get('ADMIN_ID') or '').strip().lower()
        admin_pw = os.environ.get('ADMIN_PASSWORD') or ''
        if admin_id and admin_pw and lid.lower() == admin_id \
                and hmac.compare_digest(pw.encode(), admin_pw.encode()):
            session.clear()
            session.permanent = True
            session['is_admin'] = True
            return redirect(url_for('admin'))

        try:
            user = get_user(lid)
        except Exception as e:
            print(f"Login lookup failed: {e}")
            flash("Could not reach the server. Check your internet and try again.", 'err')
            return render_template('login.html', login_id=lid)

        if user and verify_password(user, pw):
            state = account_state(user)
            if state != 'ok':
                flash(STATE_MSG[state], 'err')
                return render_template('login.html', login_id=lid)
            session.clear()
            session.permanent = True
            session['is_logged_in'] = True
            session['doctor_email'] = user['email']
            load_profile_into_session(user)
            try:
                user_update(user['email'], {'last_login': datetime.now(timezone.utc).isoformat()})
            except Exception:
                pass
            return redirect(url_for('dashboard'))

        record_fail(lid.lower(), ip)
        flash("Incorrect ID or password. Please try again.", 'err')
        return render_template('login.html', login_id=lid)
    return render_template('login.html')


@app.route('/logout')
def logout():
    session.clear()
    return redirect(url_for('login'))


@app.route('/change-password', methods=['GET', 'POST'])
@login_required
def change_password():
    forced = session.get('must_change')
    if request.method == 'POST':
        old = request.form.get('old_password') or ''
        new = request.form.get('password') or ''
        confirm = request.form.get('confirm_password') or ''
        user = get_user(session.get('doctor_email'))
        if not user or not verify_password(user, old):
            flash("Current password is incorrect.", 'err')
        elif new != confirm:
            flash("The new passwords do not match.", 'err')
        elif len(new) < 8:
            flash("New password must be at least 8 characters.", 'err')
        elif hmac.compare_digest(new.encode(), old.encode()):
            flash("New password must be different from the old one.", 'err')
        else:
            try:
                user_update(user['email'], {'password': generate_password_hash(new),
                                            'must_change_password': False})
                session['must_change'] = False
                flash("Password changed.", 'ok')
                return redirect(url_for('dashboard'))
            except Exception as e:
                print(f"Password change failed: {e}")
                flash("Could not save the password. Please try again.", 'err')
    return render_template('change_password.html', forced=forced)


@app.route('/doctor-form', methods=['GET', 'POST'])
@login_required
def doctor_form():
    email = session.get('doctor_email')
    first = not session.get('profile_done')
    if request.method == 'POST':
        data = {
            'doctor_name': clip(request.form.get('doctor_name'), 100),
            'clinic_name': clip(request.form.get('clinic_name'), 100),
            'clinic_phone': clip(request.form.get('clinic_phone'), 50),
            'clinic_address': clip(request.form.get('clinic_address'), 200) or '',
            'consultation_fee': clip(request.form.get('fee'), 20),
            'specialization': clip(request.form.get('specialization'), 100),
        }
        try:
            user_update(email, {**data, 'profile_done': True})
        except Exception as e:
            print(f"Profile update failed: {e}")
            flash("Could not save details. Check your internet and try again.", 'err')
            return render_template('doctor_form.html', profile=data, first=first)
        session.update(data)
        session['profile_done'] = True
        flash("Clinic details saved.", 'ok')
        return redirect(url_for('dashboard'))

    profile = {}
    try:
        profile = get_user(email) or {}
    except Exception as e:
        print(f"Profile read error: {e}")
    return render_template('doctor_form.html', profile=profile, first=first)


# ------------------------------------------------------------------
# Queue helpers (patients table)
#   status: waiting -> serving -> done   (ya cancelled)
# ------------------------------------------------------------------
def day_rows(email, day):
    res = (supabase.table('patients').select("*")
           .eq('doctor_email', email).eq('date', day).execute())
    rows = res.data or []
    for r in rows:
        r['token_n'] = int(r['token']) if str(r.get('token', '')).isdigit() else 0
        r['st'] = r.get('status') or 'done'
        r['prio'] = bool(r.get('priority'))
    rows.sort(key=lambda r: r['token_n'])
    return rows


def wait_order(rows):
    waiting = [r for r in rows if r['st'] == 'waiting']
    return sorted(waiting, key=lambda r: (not r['prio'], r['token_n']))


def status_counts(rows):
    c = {'waiting': 0, 'serving': 0, 'done': 0, 'cancelled': 0}
    for r in rows:
        c[r['st']] = c.get(r['st'], 0) + 1
    return c


def queue_summary(email):
    try:
        rows = day_rows(email, today_pkt())
    except Exception as e:
        print(f"queue_summary error: {e}")
        return {'ok': False, 'serving': 0, 'waiting': 0, 'done': 0, 'cancelled': 0,
                'total': 0, 'cash': 0, 'issued': 0, 'next': []}
    c = status_counts(rows)
    serving = next((r for r in rows if r['st'] == 'serving'), None)
    total = len(rows) - c['cancelled']
    return {
        'ok': True,
        'serving': serving['token_n'] if serving else 0,
        'waiting': c['waiting'], 'done': c['done'], 'cancelled': c['cancelled'],
        'total': total, 'cash': total * fee_number(),
        'issued': max((r['token_n'] for r in rows), default=0),
        'next': [{'token': r['token_n'], 'name': r.get('patient_name') or '', 'prio': r['prio']}
                 for r in wait_order(rows)[:6]],
    }


def set_status(email, day, token, status):
    (supabase.table('patients').update({'status': status})
     .eq('doctor_email', email).eq('date', day).eq('token', str(token)).execute())


def get_patient(email, day, token):
    res = (supabase.table('patients').select("*")
           .eq('doctor_email', email).eq('date', day).eq('token', str(token)).limit(1).execute())
    return res.data[0] if res.data else None


# ------------------------------------------------------------------
# Dashboard + queue actions
# ------------------------------------------------------------------
@app.route('/dashboard')
@login_required
def dashboard():
    return render_template('dashboard.html', q=queue_summary(session['doctor_email']),
                           doctor=clean_doctor_name(session.get('doctor_name')))


@app.route('/api/queue')
@login_required
def api_queue():
    return jsonify(queue_summary(session['doctor_email']))


@app.route('/api/lookup')
@login_required
def api_lookup():
    phone = clip(request.args.get('phone'), 50)
    if not phone or len(phone) < 6:
        return jsonify({'found': False})
    try:
        res = (supabase.table('patients').select("patient_name,patient_age,gender,date")
               .eq('doctor_email', session['doctor_email']).eq('phone', phone)
               .order('date', desc=True).limit(1).execute())
        if res.data:
            r = res.data[0]
            return jsonify({'found': True, 'name': r.get('patient_name'), 'age': r.get('patient_age'),
                            'gender': r.get('gender'), 'last': r.get('date')})
    except Exception as e:
        print(f"Lookup error: {e}")
    return jsonify({'found': False})


@app.route('/call-next', methods=['POST'])
@login_required
def call_next():
    email, day = session['doctor_email'], today_pkt()
    try:
        rows = day_rows(email, day)
        waiting = wait_order(rows)
        if not waiting:
            flash("No patient is waiting.", 'err')
            return redirect(safe_next(url_for('dashboard')))
        for r in rows:
            if r['st'] == 'serving':
                set_status(email, day, r['token'], 'done')
        set_status(email, day, waiting[0]['token'], 'serving')
    except Exception as e:
        print(f"call_next error: {e}")
        flash("Could not call the next token. Please try again.", 'err')
    return redirect(safe_next(url_for('dashboard')))


@app.route('/patient/<day>/<token>/<action>', methods=['POST'])
@login_required
def patient_action(day, token, action):
    email = session['doctor_email']
    back = safe_next(url_for('patients_day', day=day))
    if day != today_pkt() or action not in ('call', 'done', 'cancel'):
        flash("This action works only on today's tokens.", 'err')
        return redirect(back)
    try:
        row = get_patient(email, day, token)
        if not row:
            abort(404)
        if action == 'call':
            for r in day_rows(email, day):
                if r['st'] == 'serving' and r['token'] != row['token']:
                    set_status(email, day, r['token'], 'done')
            set_status(email, day, token, 'serving')
        elif action == 'done':
            set_status(email, day, token, 'done')
        else:
            set_status(email, day, token, 'cancelled')
            flash(f"Token #{token} cancelled.", 'ok')
    except Exception as e:
        if getattr(e, 'code', None) == 404:
            raise
        print(f"patient_action error: {e}")
        flash("Could not complete the action. Please try again.", 'err')
    return redirect(back)


# ------------------------------------------------------------------
# Slip: generate -> print -> confirm (record sirf confirm par save hota hai)
# ------------------------------------------------------------------
@app.route('/generate-slip', methods=['POST'])
@login_required
def generate_slip():
    email, day = session['doctor_email'], today_pkt()
    name = clip(request.form.get('patient_name'), 100)
    if not name:
        flash("Patient name is required.", 'err')
        return redirect(url_for('dashboard'))
    try:
        rows = day_rows(email, day)
        token_number = max((r['token_n'] for r in rows), default=0) + 1
    except Exception as e:
        print(f"Token read error: {e}")
        flash("Could not create the token. Check your internet and try again.", 'err')
        return redirect(url_for('dashboard'))

    session['latest_slip'] = {
        'token_number': token_number, 'date': day, 'time': now_pkt().strftime("%I:%M %p"),
        'patient_name': name,
        'patient_age': clip(request.form.get('patient_age'), 50),
        'gender': clip(request.form.get('patient_gender'), 50),
        'patient_phone': clip(request.form.get('patient_phone'), 50),
        'blood_pressure': clip(request.form.get('blood_pressure'), 50),
        'heart_rate': clip(request.form.get('heart_rate'), 50),
        'sugar': clip(request.form.get('sugar'), 50),
        'notes': clip(request.form.get('notes'), 600),
        'priority': bool(request.form.get('priority')),
        'track_code': new_code(),
        'confirmed': False,
    }
    return redirect(url_for('print_slip'))


@app.route('/confirm-print', methods=['POST'])
@login_required
def confirm_print():
    slip = session.get('latest_slip')
    if not slip or slip.get('confirmed'):
        return redirect(url_for('dashboard'))
    email = session['doctor_email']
    try:
        exists = (supabase.table('patients').select("token")
                  .eq('doctor_email', email).eq('date', slip['date'])
                  .eq('token', str(slip['token_number'])).execute())
        if exists.data:
            session['print_error'] = "This token number was already given to another patient. Cancel this slip and create it again."
            return redirect(url_for('print_slip'))
        supabase.table('patients').insert({
            'doctor_email': email, 'token': str(slip['token_number']),
            'date': slip['date'], 'time': slip['time'],
            'patient_name': slip.get('patient_name'), 'patient_age': slip.get('patient_age'),
            'gender': slip.get('gender'), 'phone': slip.get('patient_phone'),
            'bp': slip.get('blood_pressure'), 'heart_rate': slip.get('heart_rate'),
            'sugar': slip.get('sugar'), 'notes': slip.get('notes'),
            'status': 'waiting', 'priority': bool(slip.get('priority')),
            'track_code': slip.get('track_code'),
        }).execute()
    except Exception as e:
        print(f"Patient save error: {e}")
        session['print_error'] = "Could not save the record (check your internet). Press Confirm again."
        return redirect(url_for('print_slip'))
    slip['confirmed'] = True
    session['latest_slip'] = slip
    flash(f"Token #{slip['token_number']} saved.", 'ok')
    return redirect(url_for('dashboard'))


@app.route('/cancel-print', methods=['POST'])
@login_required
def cancel_print():
    slip = session.get('latest_slip')
    if slip and not slip.get('confirmed'):
        session.pop('latest_slip', None)
    session.pop('print_error', None)
    return redirect(url_for('dashboard'))


@app.route('/patient/<day>/<token>/reprint')
@login_required
def reprint(day, token):
    if not valid_day(day):
        abort(404)
    email = session['doctor_email']
    row = get_patient(email, day, token)
    if not row:
        abort(404)
    code = row.get('track_code')
    if not code:
        code = new_code()
        try:
            (supabase.table('patients').update({'track_code': code})
             .eq('doctor_email', email).eq('date', day).eq('token', str(token)).execute())
        except Exception as e:
            print(f"track_code update failed: {e}")
    session['latest_slip'] = {
        'token_number': int(row['token']), 'date': row['date'], 'time': row.get('time'),
        'patient_name': row.get('patient_name'), 'patient_age': row.get('patient_age'),
        'gender': row.get('gender'), 'patient_phone': row.get('phone'),
        'blood_pressure': row.get('bp'), 'heart_rate': row.get('heart_rate'),
        'sugar': row.get('sugar'), 'notes': row.get('notes'),
        'priority': bool(row.get('priority')), 'track_code': code, 'confirmed': True,
    }
    return redirect(url_for('print_slip'))


def build_escpos(slip, clinic_name, doctor_name, clinic_phone, specialization, fee, track_url):
    """58mm thermal printer ke liye ESC/POS bytes (RawBT inhein seedha print karta hai)."""
    W = 32

    def line(s=''):
        return str(s).encode('ascii', 'replace') + b'\n'

    def val(v):
        return v if v not in (None, '') else 'N/A'

    sep = line('-' * W)
    BOLD_ON, BOLD_OFF = b'\x1b\x45\x01', b'\x1b\x45\x00'
    BIG_ON, BIG_OFF = b'\x1d\x21\x11', b'\x1d\x21\x00'
    CENTER, LEFT = b'\x1b\x61\x01', b'\x1b\x61\x00'

    out = b'\x1b\x40' + CENTER
    if slip.get('priority'):
        out += BOLD_ON + line('*** EMERGENCY ***') + BOLD_OFF
    out += BOLD_ON + BIG_ON + line(f"TOKEN {slip['token_number']}") + BIG_OFF + BOLD_OFF
    out += sep + BOLD_ON + line(clinic_name) + BOLD_OFF + line(f"Dr. {doctor_name}")
    if specialization:
        out += line(specialization)
    if clinic_phone:
        out += line(f"Ph: {clinic_phone}")
    out += LEFT + sep
    out += line(f"Patient: {val(slip.get('patient_name'))}")
    out += line(f"Age/Sex: {val(slip.get('patient_age'))} / {val(slip.get('gender'))}")
    out += line(f"Phone: {val(slip.get('patient_phone'))}")
    out += line(f"Date: {slip.get('date')} {slip.get('time')}") + sep
    out += line(f"BP: {val(slip.get('blood_pressure'))}")
    out += line(f"Sugar: {val(slip.get('sugar'))}")
    out += line(f"Pulse: {val(slip.get('heart_rate'))}")
    out += line(f"Symptoms: {val(slip.get('notes'))}") + sep
    out += line(f"Fee: {val(fee)} Rs") + CENTER
    if track_url:
        data = track_url.encode()
        n = len(data) + 3
        out += line('Scan to see live token')
        out += b'\x1d\x28\x6b\x04\x00\x31\x41\x32\x00'            # QR model 2
        out += b'\x1d\x28\x6b\x03\x00\x31\x43\x06'                # module size 6
        out += b'\x1d\x28\x6b\x03\x00\x31\x45\x31'                # error correction M
        out += b'\x1d\x28\x6b' + bytes([n & 255, n >> 8]) + b'\x31\x50\x30' + data
        out += b'\x1d\x28\x6b\x03\x00\x31\x51\x30'                # print QR
        out += b'\n'
    out += line('Thank you! Get well soon.') + sep
    out += line('Developed by ' + DEV_NAME)
    out += b'\n\n\n'
    return out


@app.route('/print-slip')
@login_required
def print_slip():
    slip = session.get('latest_slip')
    if not slip:
        return redirect(url_for('dashboard'))
    clinic_name = session.get('clinic_name') or 'CliqSlip Clinic'
    doctor_name = clean_doctor_name(session.get('doctor_name'))
    clinic_phone = session.get('clinic_phone') or ''
    fee = session.get('consultation_fee') or ''
    spec = session.get('specialization') or ''

    track_url = f"{public_base()}/t/{slip['track_code']}" if slip.get('track_code') else ''
    qr_svg = ''
    if track_url:
        qr_svg = segno.make(track_url, error='m').svg_inline(scale=3, border=1, dark='#000', light='#fff')

    raw = build_escpos(slip, clinic_name, doctor_name, clinic_phone, spec, fee, track_url)
    return render_template('print_slip.html', slip=slip, clinic_name=clinic_name,
                           doctor_name=doctor_name, clinic_phone=clinic_phone,
                           consultation_fee=fee, specialization=spec, qr_svg=qr_svg,
                           track_url=track_url, rawbt_data=base64.b64encode(raw).decode('ascii'),
                           error=session.pop('print_error', None))


# ------------------------------------------------------------------
# Patient live-token page (public, QR se khulta hai, koi login nahi)
# ------------------------------------------------------------------
def track_info(code):
    if not CODE_RE.match(code or ''):
        return None
    res = supabase.table('patients').select("*").eq('track_code', code).limit(1).execute()
    if not res.data:
        return None
    row = res.data[0]
    email, day = row['doctor_email'], row['date']
    prof = {}
    try:
        u = supabase.table('users').select("clinic_name,doctor_name").eq('email', email).execute()
        prof = u.data[0] if u.data else {}
    except Exception:
        pass
    rows = day_rows(email, day)
    serving = next((r for r in rows if r['st'] == 'serving'), None)
    me = next((r for r in rows if r['token'] == row['token']), None) or row
    st = me.get('st') or me.get('status') or 'done'
    ahead = 0
    if st == 'waiting':
        order = wait_order(rows)
        ahead = next((i for i, r in enumerate(order) if r['token'] == row['token']), 0)
    return {'ok': True, 'token': row['token'], 'status': st, 'serving': serving['token_n'] if serving else 0,
            'ahead': ahead, 'is_today': day == today_pkt(), 'priority': bool(row.get('priority')),
            'clinic': prof.get('clinic_name') or 'Clinic',
            'doctor': clean_doctor_name(prof.get('doctor_name'))}


@app.route('/t/<code>')
def track(code):
    try:
        info = track_info(code)
    except Exception as e:
        print(f"track error: {e}")
        info = None
    return render_template('track.html', info=info, code=code), (200 if info else 404)


@app.route('/api/t/<code>')
def api_track(code):
    try:
        info = track_info(code)
    except Exception as e:
        print(f"api_track error: {e}")
        info = None
    return jsonify(info or {'ok': False})


# ------------------------------------------------------------------
# Patients list, edit, search
# ------------------------------------------------------------------
@app.route('/queue')
@login_required
def queue_page():
    return redirect(url_for('patients_day', day=today_pkt()))


@app.route('/database/date/<day>')
@login_required
def patients_day(day):
    if not valid_day(day):
        abort(404)
    try:
        rows = day_rows(session['doctor_email'], day)
    except Exception as e:
        print(f"patients_day error: {e}")
        rows, _ = [], flash("Could not load records. Check your internet.", 'err')
    c = status_counts(rows)
    display = datetime.strptime(day, '%Y-%m-%d').strftime('%d %b %Y')
    return render_template('patients.html', day=day, display=display, rows=rows, c=c,
                           total=len(rows) - c['cancelled'], is_today=(day == today_pkt()))


FORM_TO_DB = {'patient_name': 'patient_name', 'patient_age': 'patient_age', 'patient_gender': 'gender',
              'patient_phone': 'phone', 'blood_pressure': 'bp', 'heart_rate': 'heart_rate',
              'sugar': 'sugar', 'notes': 'notes'}


@app.route('/patient/<day>/<token>/edit', methods=['GET', 'POST'])
@login_required
def edit_patient(day, token):
    if not valid_day(day):
        abort(404)
    email = session['doctor_email']
    row = get_patient(email, day, token)
    if not row:
        abort(404)
    back = url_for('patients_day', day=day)
    if day != today_pkt():
        flash("Editing is allowed only for today's tokens.", 'err')
        return redirect(back)
    if request.method == 'POST':
        name = clip(request.form.get('patient_name'), 100)
        if not name:
            flash("Patient name cannot be empty.", 'err')
            return render_template('edit_patient.html', p=row, day=day)
        changes, log = {}, []
        for form_key, col in FORM_TO_DB.items():
            new = clip(request.form.get(form_key), 600 if col == 'notes' else 100) or ''
            old = row.get(col) or ''
            if new != old:
                changes[col] = new
                log.append({'doctor_email': email, 'date': day, 'token': str(token),
                            'field': col, 'old_value': old, 'new_value': new})
        if changes:
            try:
                (supabase.table('patients').update(changes)
                 .eq('doctor_email', email).eq('date', day).eq('token', str(token)).execute())
                try:
                    supabase.table('edit_log').insert(log).execute()
                except Exception as e:
                    print(f"edit_log failed: {e}")
                flash(f"Token #{token} updated. Press Reprint if you need a new slip.", 'ok')
            except Exception as e:
                print(f"edit error: {e}")
                flash("Could not save the update. Please try again.", 'err')
                return render_template('edit_patient.html', p=row, day=day)
        else:
            flash("No changes were made.", 'ok')
        return redirect(back)
    return render_template('edit_patient.html', p=row, day=day)


# ------------------------------------------------------------------
# Database archive: year -> month -> date -> patients
# ------------------------------------------------------------------
def dates_in_range(email, first, last):
    res = (supabase.table('patients').select("date").eq('doctor_email', email)
           .gte('date', first).lte('date', last).execute())
    return [str(r.get('date'))[:10] for r in (res.data or [])]


@app.route('/database')
@login_required
def database():
    email = session['doctor_email']
    cur = now_pkt().year
    try:
        year = int(request.args.get('year', cur))
    except ValueError:
        year = cur
    counts = [0] * 13
    first_year = cur
    try:
        for d in dates_in_range(email, f"{year}-01-01", f"{year}-12-31"):
            counts[int(d[5:7])] += 1
        res = supabase.table('patients').select("date").eq('doctor_email', email).order('date').limit(1).execute()
        if res.data:
            first_year = min(cur, int(str(res.data[0]['date'])[:4]))
    except Exception as e:
        print(f"database error: {e}")
        flash("Could not load records. Check your internet.", 'err')
    months = [{'name': calendar.month_name[m], 'num': m, 'count': counts[m]} for m in range(1, 13)]
    return render_template('database.html', months=months, year=year,
                           years=list(range(first_year, max(cur, year) + 1)))


@app.route('/database/month/<int:year>/<int:month>')
@login_required
def database_month(year, month):
    if not (1 <= month <= 12 and 2000 <= year <= 2100):
        abort(404)
    last_day = calendar.monthrange(year, month)[1]
    per_day = {}
    try:
        for d in dates_in_range(session['doctor_email'], f"{year}-{month:02d}-01",
                                f"{year}-{month:02d}-{last_day:02d}"):
            per_day[d] = per_day.get(d, 0) + 1
    except Exception as e:
        print(f"database_month error: {e}")
        flash("Could not load records. Check your internet.", 'err')
    dates = []
    for day in range(1, last_day + 1):
        dt = datetime(year, month, day)
        key = dt.strftime('%Y-%m-%d')
        dates.append({'key': key, 'label': dt.strftime('%d %b'), 'weekday': dt.strftime('%a'),
                      'count': per_day.get(key, 0)})
    return render_template('database_dates.html', dates=dates, month_name=calendar.month_name[month],
                           year=year, month_key=f"{year}-{month:02d}", total=sum(per_day.values()))


def safe_cell(v):
    s = '' if v is None else str(v)
    return "'" + s if s[:1] in ('=', '+', '-', '@') else s


@app.route('/export')
@login_required
def export():
    email = session['doctor_email']
    q = supabase.table('patients').select("*").eq('doctor_email', email)
    day, month = request.args.get('date', ''), request.args.get('month', '')
    if valid_day(day):
        q, name = q.eq('date', day), day
    elif re.match(r'^\d{4}-(0[1-9]|1[0-2])$', month):
        y, m = int(month[:4]), int(month[5:])
        q = q.gte('date', f"{month}-01").lte('date', f"{month}-{calendar.monthrange(y, m)[1]:02d}")
        name = month
    else:
        abort(404)
    rows = q.execute().data or []
    rows.sort(key=lambda r: (str(r.get('date')), int(r['token']) if str(r.get('token', '')).isdigit() else 0))
    buf = io.StringIO()
    buf.write('\ufeff')   # Excel mein sahi khule
    w = csv.writer(buf)
    w.writerow(['Date', 'Time', 'Token', 'Patient', 'Age', 'Gender', 'Phone', 'BP', 'Pulse',
                'Sugar', 'Status', 'Emergency', 'Notes'])
    for r in rows:
        w.writerow([safe_cell(x) for x in (
            r.get('date'), r.get('time'), r.get('token'), r.get('patient_name'), r.get('patient_age'),
            r.get('gender'), r.get('phone'), r.get('bp'), r.get('heart_rate'), r.get('sugar'),
            r.get('status') or 'done', 'Yes' if r.get('priority') else '', r.get('notes'))])
    return Response(buf.getvalue(), mimetype='text/csv; charset=utf-8',
                    headers={'Content-Disposition': f'attachment; filename=cliqslip_{name}.csv'})


# ------------------------------------------------------------------
# Reports
# ------------------------------------------------------------------
@app.route('/reports')
@login_required
def reports():
    email, today = session['doctor_email'], now_pkt().date()
    start = (today - timedelta(days=29)).strftime('%Y-%m-%d')
    rows = []
    try:
        rows = (supabase.table('patients').select("date,time,status").eq('doctor_email', email)
                .gte('date', start).execute().data) or []
    except Exception as e:
        print(f"reports error: {e}")
        flash("Could not load the report. Check your internet.", 'err')
    active = [r for r in rows if (r.get('status') or 'done') != 'cancelled']
    cancelled = len(rows) - len(active)

    per_day = {}
    hours = {}
    for r in active:
        d = str(r.get('date'))[:10]
        per_day[d] = per_day.get(d, 0) + 1
        try:
            h = datetime.strptime(r.get('time') or '', '%I:%M %p').hour
            hours[h] = hours.get(h, 0) + 1
        except ValueError:
            pass

    week = []
    for i in range(6, -1, -1):
        dt = today - timedelta(days=i)
        week.append({'label': dt.strftime('%a'), 'sub': dt.strftime('%d'), 'n': per_day.get(dt.strftime('%Y-%m-%d'), 0)})
    wmax = max([w['n'] for w in week] + [1])
    for w in week:
        w['pct'] = round(w['n'] * 100 / wmax)

    lo, hi = (min(hours), max(hours)) if hours else (9, 17)
    hmax = max(list(hours.values()) + [1])
    hour_bars = []
    for h in range(lo, hi + 1):
        n = hours.get(h, 0)
        label = f"{(h % 12) or 12}{'am' if h < 12 else 'pm'}"
        hour_bars.append({'label': label, 'n': n, 'pct': round(n * 100 / hmax)})
    busiest = max(hours, key=hours.get) if hours else None

    total30 = len(active)
    return render_template('reports.html', week=week, hours=hour_bars, total30=total30,
                           total7=sum(w['n'] for w in week), cancelled=cancelled,
                           avg=round(total30 / max(len(per_day), 1), 1),
                           cash=total30 * fee_number(),
                           busiest=(f"{(busiest % 12) or 12}{'am' if busiest < 12 else 'pm'}" if busiest is not None else '-'))


# ------------------------------------------------------------------
# Settings / printer / about
# ------------------------------------------------------------------
@app.route('/settings')
@login_required
def settings():
    return render_template('settings.html')


@app.route('/printer')
@login_required
def printer():
    test = b'\x1b\x40\x1b\x61\x01' + b'CliqSlip test print\n' + (b'-' * 32) + b'\nPrinter is working fine\n'
    test += b'Developed by ' + DEV_NAME.encode() + b'\n\n\n'
    return render_template('printer.html', test_data=base64.b64encode(test).decode('ascii'))


@app.route('/about')
@login_required
def about():
    return render_template('about.html')


# ------------------------------------------------------------------
# Admin panel (sirf aap ke liye: ADMIN_ID / ADMIN_PASSWORD Vercel env se)
# ------------------------------------------------------------------
@app.route('/admin')
@admin_required
def admin():
    clinics, error = [], None
    try:
        res = (supabase.table('users')
               .select("email,clinic_name,doctor_name,expiry_date,is_active,last_login,profile_done")
               .order('email').execute())
        for u in res.data or []:
            u['state'] = account_state(u)
            u['left'] = days_left(u)
            u['last'] = str(u.get('last_login') or '')[:10]
            clinics.append(u)
    except Exception as e:
        print(f"admin list error: {e}")
        error = "Could not load the clinics list."
    stats = {'total': len(clinics),
             'active': sum(1 for c in clinics if c['state'] == 'ok'),
             'soon': sum(1 for c in clinics if c['state'] == 'ok' and c['left'] is not None and c['left'] <= 7)}
    return render_template('admin.html', clinics=clinics, stats=stats, error=error,
                           cred=session.pop('new_cred', None), base=public_base())


@app.route('/admin/create', methods=['POST'])
@admin_required
def admin_create():
    lid = (clip(request.form.get('login_id'), 30) or '').lower()
    label = clip(request.form.get('clinic_label'), 100) or ''
    try:
        days = int(request.form.get('days') or 30)
    except ValueError:
        days = 30
    if not LOGIN_ID_RE.match(lid):
        flash("ID must be 3 to 30 characters: only a-z, 0-9, dot, dash or underscore.", 'err')
        return redirect(url_for('admin'))
    try:
        if get_user(lid):
            flash("This ID already exists. Please choose another.", 'err')
            return redirect(url_for('admin'))
        pw = gen_password()
        supabase.table('users').insert({
            'email': lid, 'password': generate_password_hash(pw), 'clinic_name': label,
            'is_active': True, 'must_change_password': True, 'profile_done': False,
            'expiry_date': (now_pkt().date() + timedelta(days=days)).strftime('%Y-%m-%d'),
        }).execute()
        session['new_cred'] = {'id': lid, 'pw': pw, 'what': 'New account created'}
    except Exception as e:
        print(f"admin_create error: {e}")
        flash("Could not create the account. Please try again.", 'err')
    return redirect(url_for('admin'))


@app.route('/admin/action', methods=['POST'])
@admin_required
def admin_action():
    lid = clip(request.form.get('login_id'), 60) or ''
    act = request.form.get('action')
    try:
        user = get_user(lid)
        if not user:
            flash("Account not found.", 'err')
        elif act == 'toggle':
            now_active = user.get('is_active') is False
            user_update(user['email'], {'is_active': now_active})
            flash(f"{user['email']} {'enabled' if now_active else 'disabled'}.", 'ok')
        elif act == 'reset':
            pw = gen_password()
            user_update(user['email'], {'password': generate_password_hash(pw), 'must_change_password': True})
            session['new_cred'] = {'id': user['email'], 'pw': pw, 'what': 'New password created'}
        elif act == 'extend':
            days = int(request.form.get('days') or 30)
            base = max(parse_day(user.get('expiry_date')) or now_pkt().date(), now_pkt().date())
            new_exp = (base + timedelta(days=days)).strftime('%Y-%m-%d')
            user_update(user['email'], {'expiry_date': new_exp, 'is_active': True})
            flash(f"{user['email']} subscription extended until {new_exp}.", 'ok')
    except Exception as e:
        print(f"admin_action error: {e}")
        flash("Could not complete the action. Please try again.", 'err')
    return redirect(url_for('admin'))


if __name__ == '__main__':
    app.run(debug=os.environ.get('FLASK_DEBUG') == '1', host='0.0.0.0', port=5000)
