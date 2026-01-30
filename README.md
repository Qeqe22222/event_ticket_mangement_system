# 🎟️ Event Ticket Management System

A secure and modular web-based platform built with **Flask** that enables event organizers to create, manage, and track events, while allowing attendees to purchase tickets safely and efficiently.

---

## 🚀 Features

### 👤 User Roles
- **Admin:** Manage all users and events, change roles, or delete accounts.  
- **Organizer:** Create and edit events, track orders and revenue, export attendee data.  
- **Attendee:** Register, browse events, and purchase tickets securely.

### 💡 System Highlights
- Secure authentication with password hashing and CSRF protection.  
- Email notifications (password reset, purchase confirmation).  
- Organizer dashboard with revenue analytics.  
- Role-based access control (Admin / Organizer / Attendee).  
- Exportable CSV reports for event orders.  
- Flash messages and responsive Bootstrap 5 interface.  

---

## 🧩 Tech Stack

| Component | Technology |
|------------|-------------|
| Framework | Flask (Python) |
| Database | SQLite (Flask SQLAlchemy) |
| Frontend | HTML, CSS, Bootstrap 5 |
| Security | CSRF, XSS-safe templates, hashed passwords |
| Email | Flask-Mail (SMTP with Gmail) |
| Charts | Chart.js (for sales insights) |

---

## ⚙️ Installation Guide

### 1️⃣ Clone or Extract the Project
Download or unzip the folder `etms_pycharm_demo_fixed` to your preferred location.

### 2️⃣ Create a Virtual Environment
```bash
python3 -m venv .venv
source .venv/bin/activate   # (Mac/Linux)
# OR
.venv\Scripts\activate      # (Windows)
```

### 3️⃣ Install Required Libraries
```bash
pip install -r requirements.txt
```

### 4️⃣ Run the Application
```bash
flask run
```
By default, the system runs at:  
👉 `http://127.0.0.1:5000/`

---

## 🔐 Default Test Accounts

| Role | Email | Password |
|------|--------|----------|
| Admin | admin@test.com | 12345678 |
| Organizer | organizer@test.com | 12345678 |
| Attendee | attendee@test.com | 12345678 |

---

## 📦 Project Structure

```
etms_pycharm_demo_fixed/
│
├── app.py                     # Main Flask app
├── requirements.txt            # Python dependencies
├── README.md                   # Project documentation
│
├── instance/
│   └── etms.db                 # SQLite database
│
├── templates/                  # HTML templates (Jinja2)
│   ├── base.html
│   ├── login.html
│   ├── register.html
│   ├── dashboard.html
│   ├── org_events.html
│   ├── org_event_orders.html
│   ├── admin_users.html
│   ├── purchase_success.html
│   └── ...
│
└── static/                     # CSS / QR code / assets
    ├── css/
    └── qr/
```

---

## 📧 Email Configuration (Optional)

The system uses Flask-Mail for password reset and purchase confirmation.

You can set it up inside `app.py`:
```python
app.config['MAIL_SERVER'] = 'smtp.gmail.com'
app.config['MAIL_PORT'] = 587
app.config['MAIL_USE_TLS'] = True
app.config['MAIL_USERNAME'] = 'your_email@gmail.com'
app.config['MAIL_PASSWORD'] = 'your_app_password'
```

> ⚠️ Use **App Passwords** (not your real Gmail password).  
> Learn more: [Google App Passwords](https://myaccount.google.com/apppasswords)

---

## 🧮 Security Features Summary
- Hashed passwords (Werkzeug)
- CSRF protection (Flask-WTF)
- Session cookie flags (`HttpOnly`, `SameSite`)
- Secure email token for password reset
- Input validation and error handling

---

## 📊 Example Screenshots

| Page | Description |
|------|-------------|
| **Login Page** | Simple login for all roles |
| **Organizer Dashboard** | Shows revenue and sales overview |
| **Event List** | Users can view and purchase tickets |
| **Admin Panel** | Manage users, roles, and events |

---

## 🏁 Author
**Kang Qiao Er (Student ID: 15562267)**  
Coventry University – PSB Academy  
Module: 600IT Secure Programming  
Submission: Coursework 2 – Secure Web Application Development

---

© 2025 Event Ticket Management System. All rights reserved.
