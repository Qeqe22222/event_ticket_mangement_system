import os
import time
import secrets
import hashlib
from datetime import datetime, timedelta
from io import StringIO
from pathlib import Path
from typing import Optional, List

from flask import Flask, render_template, request, redirect, url_for, session, flash, Response, abort
from flask_sqlalchemy import SQLAlchemy
from sqlalchemy import func, or_, text
from werkzeug.security import generate_password_hash, check_password_hash
import qrcode
import csv
from flask_mail import Mail, Message
from flask_wtf.csrf import CSRFProtect
from email_validator import validate_email, EmailNotValidError
import re



# --------------------
# App & Config
# --------------------
BASE_DIR = Path(__file__).resolve().parent
DB_PATH = BASE_DIR / 'etms.db'
app = Flask(__name__)

# --- Security & Core ---
app.config['SECRET_KEY'] = 'dev-secret-key'
app.config['SQLALCHEMY_DATABASE_URI'] = "sqlite:////Users/qiaoer/Downloads/etms_pycharm_demo_fixed/instance/etms.db"
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
app.config['SESSION_COOKIE_HTTPONLY'] = True
# app.config['SESSION_COOKIE_SECURE'] = True
app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'

print('>>> USING DB FILE (SQLALCHEMY URI):', app.config['SQLALCHEMY_DATABASE_URI'])

# --- Mail (Gmail SMTP) ---
app.config['MAIL_SERVER'] = os.getenv('MAIL_SERVER', 'smtp.gmail.com')
app.config['MAIL_PORT'] = int(os.getenv('MAIL_PORT', 587))
app.config['MAIL_USE_TLS'] = True
app.config['MAIL_USERNAME'] = os.getenv('MAIL_USERNAME', 'qiaoer0215@gmail.com')
app.config['MAIL_PASSWORD'] = os.getenv('MAIL_PASSWORD', 'aoqntlhdpvghzlil')
app.config['MAIL_DEFAULT_SENDER'] = os.getenv('MAIL_DEFAULT_SENDER', app.config['MAIL_USERNAME'])

mail = Mail(app)
db = SQLAlchemy(app)
csrf = CSRFProtect(app)


QR_DIR = BASE_DIR / 'static' / 'qr'
QR_DIR.mkdir(parents=True, exist_ok=True)


PER_USER_TICKET_LIMIT = 5
MAX_QTY_PER_ORDER = 5

# --------------------
# Models
# --------------------
class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    email = db.Column(db.String(120), unique=True, nullable=False)
    password_hash = db.Column(db.String(255), nullable=False)
    role = db.Column(db.String(20), default='attendee')  # attendee | organizer | admin
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    is_active = db.Column(db.Boolean, default=True)

    def set_password(self, pwd: str) -> None:
        self.password_hash = generate_password_hash(pwd)

    def check_password(self, pwd: str) -> bool:
        return check_password_hash(self.password_hash, pwd)


class Event(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    title = db.Column(db.String(200), nullable=False)
    description = db.Column(db.Text, default='')
    datetime = db.Column(db.DateTime, nullable=False)
    venue = db.Column(db.String(200), default='')
    price = db.Column(db.Float, default=0.0)
    capacity = db.Column(db.Integer, default=0)
    remaining = db.Column(db.Integer, default=0)
    owner_id = db.Column(db.Integer, db.ForeignKey('user.id'))
    performer = db.Column(db.String(200), default='')
    is_canceled = db.Column(db.Boolean, default=False)


class Order(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'))
    event_id = db.Column(db.Integer, db.ForeignKey('event.id'))
    status = db.Column(db.String(20), default='PAID')
    created_at = db.Column(db.DateTime, default=datetime.utcnow)


class Ticket(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    order_id = db.Column(db.Integer, db.ForeignKey('order.id'))
    event_id = db.Column(db.Integer, db.ForeignKey('event.id'))
    used = db.Column(db.Boolean, default=False)
    used_at = db.Column(db.DateTime, nullable=True)


class PasswordReset(db.Model):

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), index=True, nullable=False)
    token_hash = db.Column(db.String(64), unique=True, index=True, nullable=False)  # sha256 hex
    expires_at = db.Column(db.DateTime, nullable=False)
    used = db.Column(db.Boolean, default=False)


class Feedback(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), index=True, nullable=True)
    email = db.Column(db.String(120), nullable=False)
    subject = db.Column(db.String(200), nullable=False)
    message = db.Column(db.Text, nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    is_resolved = db.Column(db.Boolean, default=False)

# --------------------
# Helpers & Guards
# --------------------
def current_user() -> Optional[User]:
    uid = session.get('uid')
    return User.query.get(uid) if uid else None

def login_required(fn):
    from functools import wraps
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not current_user():
            flash('Please log in first.', 'warning')
            return redirect(url_for('login'))
        return fn(*args, **kwargs)
    return wrapper

def _validate_password_strength(pwd: str) -> Optional[str]:
    """

    """
    if not pwd or len(pwd) < 8:
        return "Password must be at least 8 characters."
    if not re.search(r"[A-Za-z]", pwd):
        return "Password must include at least one letter."
    if not re.search(r"\d", pwd):
        return "Password must include at least one number."
    return None


def admin_required(fn):
    from functools import wraps
    @wraps(fn)
    def wrapper(*args, **kwargs):
        u = current_user()
        if not u or u.role != 'admin':
            flash('Admin access only.', 'danger')
            return redirect(url_for('index'))
        return fn(*args, **kwargs)
    return wrapper

def organizer_required(fn):
    from functools import wraps
    @wraps(fn)
    def wrapper(*args, **kwargs):
        u = current_user()
        if not u or u.role not in ('organizer', 'admin'):
            flash('Organizer access only.', 'danger')
            return redirect(url_for('index'))
        return fn(*args, **kwargs)
    return wrapper

def ensure_event_owner_or_admin(e: Event) -> bool:
    u = current_user()
    if u and u.role == 'admin':
        return True
    if (not u) or (e.owner_id != u.id):
        abort(403)
    return True

def _hash_token(raw: str) -> str:
    return hashlib.sha256(raw.encode('utf-8')).hexdigest()

def _generate_reset_token() -> str:
    return secrets.token_urlsafe(32)

def _send_reset_email(to_email: str, reset_link: str) -> None:
    msg = Message("Password Reset Request", recipients=[to_email])
    msg.body = (
        "We received a request to reset your password.\n\n"
        f"Click the link below to proceed (valid for 60 minutes):\n{reset_link}\n\n"
        "If you did not request this, you can ignore this email."
    )
    mail.send(msg)


def _send_order_confirmation_email(to_email: str, event: Event, order: Order, qty: int) -> None:
    """

    """
    try:
        subject = f"[ETMS] Order #{order.id} confirmed – {event.title}"
        body_lines = [
            f"Hi {to_email},",
            "",
            "Thank you for your purchase! Your order has been confirmed.",
            "",
            f"Event: {event.title}",
            f"Date:  {event.datetime} (UTC)",
            f"Venue: {event.venue or '-'}",
            f"Price: ${event.price:.2f}",
            "",
            f"Order ID: {order.id}",
            f"Quantity: {qty}",
            f"Purchased at: {order.created_at} (UTC)",
            "",
            "You can view your QR codes on the purchase success page or in My Tickets.",
            "If you didn't make this purchase, please contact the administrator.",
            "",
            "— ETMS"
        ]
        msg = Message(subject=subject, recipients=[to_email])
        msg.body = "\n".join(body_lines)
        mail.send(msg)
        print(f"[MAIL] Confirmation sent to {to_email} for order #{order.id}")
    except Exception as e:
        print("[MAIL ERROR] order confirmation:", e)

def _send_event_canceled_email(to_email: str, event: Event):
    """
    """
    try:
        subject = f"[ETMS] Event Canceled – {event.title}"
        body = [
            f"Hi {to_email},",
            "",
            f"We're sorry to inform you that the event \"{event.title}\" has been canceled.",
            f"When: {event.datetime} (UTC)",
            f"Venue: {event.venue or '-'}",
            "",
            "Your order(s) for this event have been marked as REFUNDED in our system.",
            "If you paid via an external processor, please allow time for the refund to be processed.",
            "",
            "Apologies for the inconvenience.",
            "— ETMS",
        ]
        msg = Message(subject=subject, recipients=[to_email])
        msg.body = "\n".join(body)
        mail.send(msg)
    except Exception as e:
        print("[MAIL ERROR] cancel notify:", e)


def _owned_tickets_count(event_id: int, user_id: int) -> int:
    return (
        db.session.query(func.count(Ticket.id))
        .join(Order, Ticket.order_id == Order.id)
        .filter(Order.user_id == user_id, Ticket.event_id == event_id)
        .scalar() or 0
    )

# --------------------
# Routes: Public
# --------------------
@app.route('/')
def index():
    now = datetime.utcnow()
    q = (request.args.get('q', '') or '').strip()
    status = request.args.get('status', 'upcoming')  # upcoming | past | all
    min_price_raw = (request.args.get('min', '') or '').strip()
    max_price_raw = (request.args.get('max', '') or '').strip()

    query = Event.query
    query = query.filter(Event.is_canceled.is_(False))
    if status == 'upcoming':
        query = query.filter(Event.datetime >= now)
    elif status == 'past':
        query = query.filter(Event.datetime < now)

    if q:
        like = f"%{q}%"
        query = query.filter(
            or_(Event.title.ilike(like), Event.venue.ilike(like), Event.performer.ilike(like))
        )

    try:
        if min_price_raw:
            query = query.filter(Event.price >= float(min_price_raw))
        if max_price_raw:
            query = query.filter(Event.price <= float(max_price_raw))
    except ValueError:
        pass

    events = query.order_by(Event.datetime.asc()).all()
    return render_template(
        'index.html',
        events=events,
        user=current_user(),
        q=q,
        status=status,
        min_price=min_price_raw,
        max_price=max_price_raw,
        now=now
    )

@app.route('/register', methods=['GET', 'POST'])
@csrf.exempt
def register():
    if request.method == 'POST':
        raw_email = (request.form.get('email', '') or '').strip()
        password = request.form.get('password', '') or ''
        confirm = request.form.get('confirm_password', '') or ''


        if not raw_email or not password or not confirm:
            flash('Email and both password fields are required.', 'danger')
            return redirect(url_for('register'))


        try:
            v = validate_email(raw_email, check_deliverability=True)
            email = v.normalized
        except EmailNotValidError as e:
            flash(f'Invalid email address: {str(e)}', 'danger')
            return redirect(url_for('register'))


        disposable_domains = {'mailinator.com', 'tempmail.com', '10minutemail.com', 'guerrillamail.com'}
        domain = email.split('@')[-1].lower()
        if domain in disposable_domains:
            flash('Disposable email addresses are not allowed.', 'danger')
            return redirect(url_for('register'))


        pwd_err = _validate_password_strength(password)
        if pwd_err:
            flash(pwd_err, 'danger')
            return redirect(url_for('register'))


        if password != confirm:
            flash('Passwords do not match.', 'danger')
            return redirect(url_for('register'))


        if User.query.filter_by(email=email.lower()).first():
            flash('Email already registered.', 'warning')
            return redirect(url_for('register'))


        u = User(email=email.lower(), role='attendee')
        u.set_password(password)
        db.session.add(u)
        db.session.commit()

        flash('Registration successful. Please log in.', 'success')
        return redirect(url_for('login'))

    return render_template('register.html', user=current_user())

@app.route('/login', methods=['GET', 'POST'])
@csrf.exempt
def login():
    def seconds_left():
        lock_until = session.get('lock_until', 0)
        return max(0, int(lock_until - time.time()))

    if request.method == 'POST':
        if seconds_left() > 0:
            flash(f'Too many failed attempts. Please wait {seconds_left()}s.', 'danger')
            return redirect(url_for('login'))

        email = request.form.get('email', '').strip().lower()
        password = request.form.get('password', '')

        if 'login_attempts' not in session:
            session['login_attempts'] = 0

        u = User.query.filter_by(email=email).first()
        if not u or not u.check_password(password):
            session['login_attempts'] += 1
            if session['login_attempts'] >= 3:
                session['lock_until'] = time.time() + 60
                flash('Too many failed attempts. Locked for 60s.', 'danger')
            else:
                flash(f'Invalid credentials. Attempt {session["login_attempts"]}/3', 'danger')
            return redirect(url_for('login'))

        if not u.is_active:
            flash('Account disabled. Contact admin.', 'danger')
            return redirect(url_for('login'))

        session['uid'] = u.id
        session['login_attempts'] = 0
        session.pop('lock_until', None)

        flash('Logged in successfully.', 'success')
        return redirect(url_for('index'))

    remain = None
    if 'lock_until' in session:
        remain = max(0, int(session['lock_until'] - time.time()))
        if remain <= 0:
            session.pop('lock_until', None)
            session['login_attempts'] = 0

    return render_template('login.html', user=current_user(), remain=remain)

@app.route('/logout')
def logout():

    session.pop('uid', None)
    session['login_attempts'] = 0
    session.pop('lock_until', None)


    flash('Logged out successfully.', 'success')
    print("✅ Flash message triggered!")


    return redirect(url_for('login'))


@app.route('/feedback', methods=['GET', 'POST'])
@csrf.exempt
def feedback():
    u = current_user()
    if request.method == 'POST':
        email = (request.form.get('email') or '').strip().lower()
        subject = (request.form.get('subject') or '').strip()
        message = (request.form.get('message') or '').strip()

        if not email or not subject or not message:
            flash('Please fill in all fields.', 'warning')
            return redirect(url_for('feedback'))

        fb = Feedback(user_id=u.id if u else None, email=email, subject=subject, message=message)
        db.session.add(fb)
        db.session.commit()

        try:
            admin_email = app.config.get('MAIL_DEFAULT_SENDER') or app.config.get('MAIL_USERNAME')
            if admin_email:
                msg = Message(
                    subject=f"[ETMS] New Feedback: {subject}",
                    recipients=[admin_email],
                    body=f"From: {email}\nUserID: {u.id if u else '-'}\n\n{message}\n\nSubmitted at: {fb.created_at} UTC"
                )
                mail.send(msg)
        except Exception as e:
            print("[MAIL ERROR] feedback notify:", e)

        flash('Thanks! Your message has been sent to the admin.', 'success')
        return redirect(url_for('index'))

    preset_email = u.email if u else ''
    return render_template('feedback.html', user=u, preset_email=preset_email)

@app.route('/forgot-password', methods=['GET', 'POST'])
@csrf.exempt
def forgot_password_form():
    if request.method == 'POST':
        email = (request.form.get('email') or '').strip().lower()
        if not email:
            flash('Please enter your email.', 'warning')
            return redirect(url_for('forgot_password_form'))

        u = User.query.filter_by(email=email).first()
        if u:
            raw_token = secrets.token_urlsafe(32)
            token_hash = hashlib.sha256(raw_token.encode('utf-8')).hexdigest()
            expires = datetime.utcnow() + timedelta(minutes=60)
            pr = PasswordReset(user_id=u.id, token_hash=token_hash, expires_at=expires)
            db.session.add(pr)
            db.session.commit()
            reset_link = url_for('reset_password', token=raw_token, _external=True)
            try:
                msg = Message("Password Reset Request", recipients=[u.email])
                msg.body = (f"Click to reset your password (valid 60 min):\n{reset_link}")
                mail.send(msg)
            except Exception as e:
                print("[MAIL ERROR]", e)
            print("[DEV]", reset_link)
        flash('If the email exists, a reset link has been sent.', 'info')
        return redirect(url_for('login'))
    return render_template('forgot_password.html', user=current_user())

@app.route('/reset-password/<token>', methods=['GET', 'POST'])
@csrf.exempt
def reset_password(token):
    token_hash = hashlib.sha256(token.encode('utf-8')).hexdigest()
    pr = PasswordReset.query.filter_by(token_hash=token_hash, used=False).first()
    if (not pr) or (pr.expires_at < datetime.utcnow()):
        flash('Invalid or expired reset link.', 'danger')
        return redirect(url_for('login'))
    u = User.query.get(pr.user_id)
    if not u:
        flash('Account not found.', 'danger')
        return redirect(url_for('login'))
    if request.method == 'POST':
        pwd = request.form.get('password') or ''
        confirm = request.form.get('confirm_password') or ''
        if len(pwd) < 8:
            flash('Password must be at least 8 characters.', 'warning')
            return redirect(url_for('reset_password', token=token))
        if pwd != confirm:
            flash('Passwords do not match.', 'warning')
            return redirect(url_for('reset_password', token=token))
        u.set_password(pwd)
        pr.used = True
        db.session.commit()
        flash('Password updated. Please log in.', 'success')
        return redirect(url_for('login'))
    return render_template('reset_password.html', token=token, user=current_user())

@app.route('/events/<int:event_id>')
def event_detail(event_id):
    e = Event.query.get_or_404(event_id)
    user = current_user()
    owned_count = _owned_tickets_count(event_id=e.id, user_id=user.id) if user else 0
    return render_template('event_detail.html', event=e, user=user,
                           owned_count=owned_count, per_limit=PER_USER_TICKET_LIMIT)

@app.route('/purchase/<int:event_id>', methods=['POST'])
@login_required
@csrf.exempt
def purchase(event_id):
    e = Event.query.get_or_404(event_id)
    user = current_user()


    if e.datetime <= datetime.utcnow():
        flash('This event is not available for purchase (past).', 'warning')
        return redirect(url_for('event_detail', event_id=event_id))

    owned_count = _owned_tickets_count(event_id=e.id, user_id=user.id)

    if e.remaining <= 0:
        flash('Sold out.', 'warning')
        return redirect(url_for('event_detail', event_id=event_id))

    qty = int(request.form.get('qty', '1') or 1)
    if qty <= 0:
        flash('Quantity must be positive.', 'danger')
        return redirect(url_for('event_detail', event_id=event_id))

    if qty > MAX_QTY_PER_ORDER:
        flash(f'Max {MAX_QTY_PER_ORDER} per order.', 'warning')
        return redirect(url_for('event_detail', event_id=event_id))

    if owned_count + qty > PER_USER_TICKET_LIMIT:
        flash(f'Per-user limit is {PER_USER_TICKET_LIMIT}.', 'warning')
        return redirect(url_for('event_detail', event_id=event_id))


    o = Order(user_id=user.id, event_id=e.id, status='PAID')
    db.session.add(o)
    db.session.flush()

    qr_paths = []
    for _ in range(qty):
        t = Ticket(order_id=o.id, event_id=e.id)
        db.session.add(t)
        db.session.flush()
        payload = f"TICKET:{t.id}|ORDER:{o.id}|EVENT:{e.id}"
        img = qrcode.make(payload)
        fname = f"qr_ticket_{t.id}.png"
        path = QR_DIR / fname
        img.save(path)
        qr_paths.append('/static/qr/' + fname)

    e.remaining -= qty
    db.session.commit()


    try:
        _send_order_confirmation_email(
            to_email=user.email,
            event=e,
            order=o,
            qty=qty
        )
    except Exception as mail_err:
        print("[MAIL ERROR] confirmation:", mail_err)

    flash(f'Success! Purchased {qty} ticket(s). A confirmation email has been sent to {user.email}.', 'success')
    return render_template('purchase_success.html', event=e, order=o,
                           qr_paths=qr_paths, user=user)


@app.route('/my_tickets')
@login_required
def my_tickets():
    user_id = current_user().id
    orders = Order.query.filter_by(user_id=user_id).all()
    order_ids = [o.id for o in orders]

    tickets_data = []
    if order_ids:
        tickets = Ticket.query.filter(Ticket.order_id.in_(order_ids)).all()
        for t in tickets:
            event = Event.query.get(t.event_id)
            tickets_data.append({
                "ticket_id": t.id,
                "order_id": t.order_id,
                "event_title": event.title if event else "Deleted Event",
                "event_dt": event.datetime if event else None,
                "used": t.used,
                "qr_path": f"/static/qr/qr_ticket_{t.id}.png"
            })

    return render_template("my_tickets.html", tickets=tickets_data, user=current_user())

# --------------------
# Organizer
# --------------------
@app.route('/events/new', methods=['GET', 'POST'])
@organizer_required
@csrf.exempt
def event_new():
    if request.method == 'POST':
        title = request.form.get('title', 'New Event').strip()
        desc = request.form.get('description', '').strip()
        dt_str = request.form.get('datetime', '').strip()
        venue = request.form.get('venue', '').strip()
        price = float(request.form.get('price', '0') or 0)
        capacity = int(request.form.get('capacity', '0') or 0)
        try:
            dt = datetime.fromisoformat(dt_str)
        except Exception:
            flash('Invalid datetime. Use YYYY-MM-DD HH:MM', 'danger')
            return redirect(url_for('event_new'))
        e = Event(title=title, description=desc, datetime=dt, venue=venue, price=price,
                  capacity=capacity, remaining=capacity, owner_id=current_user().id)
        db.session.add(e)
        db.session.commit()
        flash('Event created.', 'success')
        return redirect(url_for('index'))
    return render_template('event_new.html', user=current_user())

@app.route('/org/events')
@organizer_required
def org_events():
    now = datetime.utcnow()
    evts = Event.query.filter_by(owner_id=current_user().id).order_by(Event.datetime.desc()).all()
    data = []
    for e in evts:
        sold = db.session.query(func.count(Ticket.id)).filter(Ticket.event_id == e.id).scalar() or 0
        revenue = sold * (e.price or 0.0)
        is_past = e.datetime < now
        if is_past:
            status = 'Past'; badge = 'secondary'
        elif e.remaining <= 0 and (e.capacity or 0) > 0:
            status = 'Sold Out'; badge = 'dark'
        else:
            status = 'Active'; badge = 'success'
        data.append({
            "id": e.id, "title": e.title, "dt": e.datetime, "venue": e.venue,
            "capacity": e.capacity, "sold": sold, "remaining": e.remaining,
            "price": e.price, "revenue": revenue, "status": status, "badge": badge, "is_past": is_past,
        })
    return render_template('org_events.html', events=data, user=current_user())

@app.route('/org/events/<int:event_id>/orders')
@organizer_required
def org_event_orders(event_id):
    e = Event.query.get_or_404(event_id)
    if e.owner_id != current_user().id:
        flash('You do not own this event.', 'danger')
        return redirect(url_for('org_events'))


    orders = Order.query.filter_by(event_id=event_id).order_by(Order.created_at.desc()).all()

    rows = []
    for o in orders:
        buyer = User.query.get(o.user_id)
        ticket_count = db.session.query(func.count(Ticket.id)).filter(Ticket.order_id == o.id).scalar() or 0
        rows.append({
            "order_id": o.id,
            "buyer_email": buyer.email if buyer else "(deleted user)",
            "ticket_count": ticket_count,
            "status": o.status,
            "created_at": o.created_at
        })

    # ✅ Level 2
    total_tickets = db.session.query(func.count(Ticket.id)).filter(Ticket.event_id == event_id).scalar() or 0
    total_revenue = (e.price or 0.0) * total_tickets

    # ✅ Level 3

    daily = (
        db.session.query(func.date(Order.created_at).label('d'), func.count(Ticket.id))
        .join(Ticket, Ticket.order_id == Order.id)
        .filter(Order.event_id == event_id)
        .group_by('d')
        .order_by('d')
        .all()
    )
    dates = [str(d) for d, _ in daily]
    daily_tickets = [cnt for _, cnt in daily]
    daily_revenue = [cnt * (e.price or 0.0) for _, cnt in daily]

    return render_template(
        'org_event_orders.html',
        event=e,
        orders=rows,
        user=current_user(),

        total_tickets=total_tickets,
        total_revenue=total_revenue,
        dates=dates,
        daily_tickets=daily_tickets,
        daily_revenue=daily_revenue,
    )

@app.route('/org/events/<int:event_id>/export.csv')
@organizer_required
def org_event_export_csv(event_id):
    e = Event.query.get_or_404(event_id)
    if e.owner_id != current_user().id:
        flash('You do not own this event.', 'danger')
        return redirect(url_for('org_events'))
    tickets = Ticket.query.filter_by(event_id=event_id).order_by(Ticket.id.asc()).all()
    sio = StringIO()
    writer = csv.writer(sio)
    writer.writerow(['ticket_id', 'order_id', 'buyer_email', 'used', 'used_at', 'event_id', 'event_title', 'price'])
    for t in tickets:
        order = Order.query.get(t.order_id)
        buyer = User.query.get(order.user_id) if order else None
        writer.writerow([t.id, t.order_id, buyer.email if buyer else '', 'YES' if t.used else 'NO',
                         t.used_at or '', e.id, e.title, e.price or 0.0])
    output = sio.getvalue()
    return Response(output, mimetype='text/csv',
                    headers={'Content-Disposition': f'attachment; filename=event_{event_id}_tickets.csv'})

@app.route('/org/events/<int:event_id>/edit', methods=['GET', 'POST'])
@organizer_required
def org_event_edit(event_id):
    e = Event.query.get_or_404(event_id)
    u = current_user()
    if u.role != 'admin' and e.owner_id != u.id:
        flash('You do not own this event.', 'danger')
        return redirect(url_for('org_events'))
    if request.method == 'POST':
        e.title = (request.form.get('title') or '').strip()
        e.description = (request.form.get('description') or '').strip()
        e.venue = (request.form.get('venue') or '').strip()
        e.performer = (request.form.get('performer') or '').strip()
        try:
            e.price = float(request.form.get('price') or 0)
        except ValueError:
            flash('Price must be a number.', 'danger')
            return redirect(url_for('org_event_edit', event_id=event_id))
        try:
            new_capacity = int(request.form.get('capacity') or 0)
        except ValueError:
            flash('Capacity must be an integer.', 'danger')
            return redirect(url_for('org_event_edit', event_id=event_id))
        sold = db.session.query(func.count(Ticket.id)).filter(Ticket.event_id == e.id).scalar() or 0
        e.capacity = max(0, new_capacity)
        e.remaining = max(0, e.capacity - sold)
        dt_str = (request.form.get('datetime') or '').strip()
        try:
            e.datetime = datetime.fromisoformat(dt_str)
        except Exception:
            flash('Invalid datetime. Use YYYY-MM-DD HH:MM', 'danger')
            return redirect(url_for('org_event_edit', event_id=event_id))
        db.session.commit()
        flash('Event updated.', 'success')
        return redirect(url_for('org_events'))
    return render_template('org_event_edit.html', event=e, user=current_user())

@app.route('/org/events/<int:event_id>/cancel', methods=['POST'])
@organizer_required
@csrf.exempt
def org_event_cancel(event_id):
    e = Event.query.get_or_404(event_id)
    u = current_user()
    if u.role != 'admin' and e.owner_id != u.id:
        flash('You do not own this event.', 'danger')
        return redirect(url_for('org_events'))

    if e.is_canceled:
        flash('Event already canceled.', 'info')
        return redirect(url_for('org_events'))


    e.is_canceled = True
    e.remaining = 0


    orders = Order.query.filter_by(event_id=e.id).all()
    for o in orders:
        o.status = 'REFUNDED'

    db.session.commit()


    emails = (
        db.session.query(User.email)
        .join(Order, Order.user_id == User.id)
        .filter(Order.event_id == e.id)
        .distinct()
        .all()
    )
    for row in emails:
        _send_event_canceled_email(row[0], e)

    flash('Event canceled. All related orders set to REFUNDED and emails sent.', 'success')
    return redirect(url_for('org_events'))

# --------------------
# Admin
# --------------------
@app.route('/admin/users')
@admin_required
def admin_users():
    q = (request.args.get('q', '') or '').strip()
    query = User.query
    if q:
        query = query.filter(User.email.ilike(f"%{q}%"))
    users = query.order_by(User.created_at.desc()).all()
    return render_template('admin_users.html', users=users, q=q, user=current_user())

@app.route('/admin/users/<int:user_id>/role', methods=['POST'])
@admin_required
@csrf.exempt
def admin_update_role(user_id):
    u = User.query.get_or_404(user_id)
    new_role = request.form.get('role', '')
    valid_roles = ['attendee', 'organizer', 'admin']
    if new_role not in valid_roles:
        flash('Invalid role.', 'danger')
        return redirect(url_for('admin_users'))
    u.role = new_role
    db.session.commit()
    flash(f'Updated role for {u.email} to {new_role}.', 'success')
    return redirect(url_for('admin_users'))

@app.route('/admin/events')
@admin_required
def admin_events():
    q = (request.args.get('q', '') or '').strip()
    query = Event.query
    if q:
        like = f"%{q}%"
        query = query.filter(or_(
            Event.title.ilike(like),
            Event.venue.ilike(like),
            Event.performer.ilike(like)
        ))

    events = query.order_by(Event.datetime.desc()).all()

    rows = []
    for e in events:
        sold = db.session.query(func.count(Ticket.id)).filter(Ticket.event_id == e.id).scalar() or 0
        revenue = sold * (e.price or 0.0)


        if e.is_canceled:
            status = 'Canceled'
            badge = 'danger'
        elif e.datetime < datetime.utcnow():
            status = 'Past'
            badge = 'secondary'
        elif e.remaining <= 0:
            status = 'Sold Out'
            badge = 'dark'
        else:
            status = 'Active'
            badge = 'success'

        rows.append({
            "id": e.id,
            "title": e.title,
            "dt": e.datetime,
            "venue": e.venue,
            "price": e.price,
            "capacity": e.capacity,
            "remaining": e.remaining,
            "sold": sold,
            "revenue": revenue,
            "owner_id": e.owner_id,
            "status": status,
            "badge": badge
        })

    return render_template('admin_events.html', events=rows, q=q, user=current_user())

@app.route('/admin/stats')
@admin_required
def admin_stats():
    total_users = db.session.query(func.count(User.id)).scalar() or 0
    attendees = db.session.query(func.count(User.id)).filter(User.role == 'attendee').scalar() or 0
    organizers = db.session.query(func.count(User.id)).filter(User.role == 'organizer').scalar() or 0
    admins = db.session.query(func.count(User.id)).filter(User.role == 'admin').scalar() or 0
    total_events = db.session.query(func.count(Event.id)).scalar() or 0
    total_tickets = db.session.query(func.count(Ticket.id)).scalar() or 0
    revenue = 0.0
    for e in Event.query.all():
        sold = db.session.query(func.count(Ticket.id)).filter(Ticket.event_id == e.id).scalar() or 0
        revenue += sold * (e.price or 0.0)
    since = datetime.utcnow() - timedelta(days=7)
    new_users_7d = db.session.query(func.count(User.id)).filter(User.created_at >= since).scalar() or 0
    new_orders_7d = db.session.query(func.count(Order.id)).filter(Order.created_at >= since).scalar() or 0
    return render_template('admin_stats.html', total_users=total_users, attendees=attendees,
                           organizers=organizers, admins=admins, total_events=total_events,
                           total_tickets=total_tickets, revenue=revenue,
                           new_users_7d=new_users_7d, new_orders_7d=new_orders_7d,
                           user=current_user())

@app.route('/admin/feedback')
@admin_required
def admin_feedback():
    q = (request.args.get('q') or '').strip()
    status = (request.args.get('status') or 'all').lower()
    query = Feedback.query
    if q:
        like = f"%{q}%"
        query = query.filter(or_(Feedback.email.ilike(like), Feedback.subject.ilike(like), Feedback.message.ilike(like)))
    if status == 'open':
        query = query.filter(Feedback.is_resolved.is_(False))
    elif status == 'resolved':
        query = query.filter(Feedback.is_resolved.is_(True))
    rows = query.order_by(Feedback.created_at.desc()).all()
    return render_template('admin_feedback.html', rows=rows, q=q, status=status, user=current_user())

@app.route('/admin/feedback/<int:fid>/toggle', methods=['POST'])
@admin_required
@csrf.exempt
def admin_feedback_toggle(fid):
    fb = Feedback.query.get_or_404(fid)
    fb.is_resolved = not fb.is_resolved
    db.session.commit()
    flash('Status updated.', 'success')
    return redirect(url_for('admin_feedback'))
@app.route('/admin/users/<int:user_id>/delete', methods=['POST'])
@admin_required
@csrf.exempt
def admin_delete_user(user_id):

    me = current_user()
    if me and me.id == user_id:
        flash("You cannot delete yourself.", "warning")
        return redirect(url_for('admin_users'))

    u = User.query.get_or_404(user_id)


    tickets_by_event = (
        db.session.query(Ticket.event_id, func.count(Ticket.id))
        .join(Order, Ticket.order_id == Order.id)
        .filter(Order.user_id == u.id)
        .group_by(Ticket.event_id)
        .all()
    )

    tickets = (
        Ticket.query.join(Order, Ticket.order_id == Order.id)
        .filter(Order.user_id == u.id)
        .all()
    )
    for t in tickets:
        db.session.delete(t)


    orders = Order.query.filter_by(user_id=u.id).all()
    for o in orders:
        db.session.delete(o)


    PasswordReset.query.filter_by(user_id=u.id).delete(synchronize_session=False)
    Feedback.query.filter_by(user_id=u.id).delete(synchronize_session=False)


    for event_id, cnt in tickets_by_event:
        e = Event.query.get(event_id)
        if e:

            e.remaining = min((e.remaining or 0) + int(cnt), e.capacity or 0)


    db.session.delete(u)
    db.session.commit()

    flash(f"User deleted and related data cleaned up.", "success")
    return redirect(url_for('admin_users'))


# --------------------
# Security Headers
# --------------------
@app.after_request
def add_security_headers(response):
    csp = (
        "default-src 'self'; "
        "img-src 'self' data:; "
        "style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net https://cdnjs.cloudflare.com https://fonts.googleapis.com; "
        "script-src 'self' https://cdn.jsdelivr.net https://cdnjs.cloudflare.com; "
        "font-src 'self' https://fonts.gstatic.com; "
        "object-src 'none'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'"
    )
    response.headers['Content-Security-Policy'] = csp
    response.headers['X-Frame-Options'] = 'DENY'
    response.headers['X-Content-Type-Options'] = 'nosniff'
    response.headers['Referrer-Policy'] = 'no-referrer'
    response.headers['Permissions-Policy'] = 'camera=(), microphone=(), geolocation=()'
    return response

# --------------------
# Dev Migrations
# --------------------
@app.route('/dev/migrate_add_is_active')
def migrate_add_is_active():
    try:
        res = db.session.execute(text("PRAGMA table_info('user')"))
        cols = [row[1] for row in res]
        if 'is_active' not in cols:
            db.session.execute(text("ALTER TABLE user ADD COLUMN is_active BOOLEAN DEFAULT 1"))
            db.session.commit()
            return "OK: added column user.is_active"
        return "Skip: column already exists"
    except Exception as e:
        db.session.rollback()
        return f"Error: {e}"

@app.route('/dev/migrate_add_performer')
def migrate_add_performer():
    try:
        res = db.session.execute(text("PRAGMA table_info('event')"))
        cols = [row[1] for row in res]
        if 'performer' not in cols:
            db.session.execute(text("ALTER TABLE event ADD COLUMN performer VARCHAR(200) DEFAULT ''"))
            db.session.commit()
            return "OK: added column event.performer"
        return "Skip: column already exists"
    except Exception as e:
        db.session.rollback()
        return f"Error: {e}"

@app.route('/dev/migrate_add_event_is_canceled')
def migrate_add_event_is_canceled():
    try:
        res = db.session.execute(text("PRAGMA table_info('event')"))
        cols = [row[1] for row in res]
        if 'is_canceled' not in cols:
            db.session.execute(text("ALTER TABLE event ADD COLUMN is_canceled BOOLEAN DEFAULT 0"))
            db.session.commit()
            return "OK: added column event.is_canceled"
        return "Skip: column already exists"
    except Exception as e:
        db.session.rollback()
        return f"Error: {e}"

@app.route('/dev/migrate_add_order_refunded')
def migrate_add_order_refunded():
    try:

        return "OK: Order.status will use 'REFUNDED' when canceled"
    except Exception as e:
        return f"Error: {e}"

# --------------------
# Test Email
# --------------------
@app.route('/test_email')
def test_email():
    try:
        msg = Message(subject='Flask Mail Test',
                      recipients=[app.config['MAIL_USERNAME']],
                      body='Hello! This is a test email from your Event Ticket Management System.')
        mail.send(msg)
        return "✅ Email sent successfully!"
    except Exception as e:
        return f"❌ Failed to send email: {e}"

# --------------------
# Main
# --------------------
if __name__ == '__main__':
    with app.app_context():
        db.create_all()
    app.run(debug=True)
