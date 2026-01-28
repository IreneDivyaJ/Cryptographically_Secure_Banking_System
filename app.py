from flask import Flask, request, session, render_template, redirect, url_for
import sqlite3
import hashlib
import os
import random
from cryptography.fernet import Fernet
import base64
app = Flask(__name__)
app.secret_key = "secure_banking_secret_key"

# -------------------------------------------------
# ENCRYPTION - CONFIDENTIALITY
# -------------------------------------------------
encryption_key = Fernet.generate_key() # Ensures Confidentiality
cipher = Fernet(encryption_key)

# -------------------------------------------------
# DIGITAL SIGNATURE - INTEGRITY
# -------------------------------------------------
ORIGINAL_MESSAGE = "Transfer ₹5000 to Account X"
ORIGINAL_HASH = hashlib.sha256(ORIGINAL_MESSAGE.encode()).hexdigest()  # Ensures Data Integrity

# -------------------------------------------------
# OTP STORE
# -------------------------------------------------
otp_store = {}

# -------------------------------------------------
# DATABASE SETUP
# -------------------------------------------------
def init_db():
    conn = sqlite3.connect('database.db')
    cur = conn.cursor()
    cur.execute('''
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE,
            password_hash TEXT,
            salt TEXT,
            role TEXT
        )
    ''')
    conn.commit()
    conn.close()

init_db()

# -------------------------------------------------
# PASSWORD HASHING
# -------------------------------------------------
def hash_password(password, salt):
    return hashlib.sha256((password + salt).encode()).hexdigest()

# -------------------------------------------------
# HOME
# -------------------------------------------------
@app.route('/')
def home():
    return redirect(url_for('login_page'))

# -------------------------------------------------
# LOGIN PAGE
# -------------------------------------------------
@app.route('/login_page')
def login_page():
    return render_template('login.html')

# -------------------------------------------------
# USER LOGIN (FACTOR 1)
# -------------------------------------------------
@app.route('/login_form', methods=['POST'])
def login_form():
    username = request.form['username']
    password = request.form['password']

    conn = sqlite3.connect('database.db')
    cur = conn.cursor()
    cur.execute(
        "SELECT password_hash, salt, role FROM users WHERE username=?",
        (username,)
    )
    user = cur.fetchone()
    conn.close()

    if user:
        stored_hash, salt, role = user
        if stored_hash == hash_password(password, salt):  # Ensures Authenticity
            session['username'] = username
            session['role'] = role
            return redirect(url_for('otp_page'))

    return render_template('login.html', error="Invalid username or password")

# -------------------------------------------------
# OTP GENERATION (FACTOR 2)
# -------------------------------------------------
@app.route('/generate_otp', methods=['POST'])
def generate_otp():
    if 'username' not in session:
        return redirect(url_for('login_page'))

    otp = random.randint(100000, 999999)
    otp_store[session['username']] = otp
    print(f"[OTP GENERATED] {session['username']} → {otp}")

    return redirect(url_for('otp_page'))

# -------------------------------------------------
# OTP PAGE
# -------------------------------------------------
@app.route('/otp')
def otp_page():
    if 'username' not in session:
        return redirect(url_for('login_page'))
    return render_template('otp.html')

# -------------------------------------------------
# VERIFY OTP
# -------------------------------------------------
@app.route('/verify_otp', methods=['POST'])
def verify_otp():
    if 'username' not in session:
        return redirect(url_for('login_page'))

    otp = request.form.get('otp')
    username = session['username']

    if otp_store.get(username) == int(otp):
        otp_store.pop(username)
        session['mfa'] = True
        return redirect(url_for('banking'))
    else:
        return render_template('otp.html', error="Invalid OTP")

# -------------------------------------------------
# BANKING DASHBOARD
# -------------------------------------------------
@app.route('/banking')
def banking():
    if 'username' not in session or 'mfa' not in session:  
        return redirect(url_for('login_page'))

    return render_template(
        'banking.html',
        username=session['username'],
        role=session['role']
    )

# -------------------------------------------------
# VIEW BALANCE
# -------------------------------------------------
@app.route('/balance')
def view_balance():
    if 'username' not in session or 'mfa' not in session:
        return redirect(url_for('login_page'))

    return {"balance": 25000}

# -------------------------------------------------
# DIGITAL SIGNATURE VERIFICATION (STAFF / ADMIN)
# -------------------------------------------------
@app.route('/verify_signature', methods=['POST'])
def verify_signature():
    if 'username' not in session or 'mfa' not in session:
        return redirect(url_for('login_page'))

    if session['role'] not in ['staff', 'admin']:  # Ensures Authorization
        return "Access Denied", 403

    received_message = request.form.get('message')

    calculated_hash = hashlib.sha256(
        received_message.encode()
    ).hexdigest()

    if calculated_hash == ORIGINAL_HASH:
        result = "VALID SIGNATURE ✅ (Data not altered)"
    else:
        result = "INVALID SIGNATURE ❌ (Data tampered)"

    return {
        "original_message": ORIGINAL_MESSAGE,
        "received_message": received_message,
        "result": result
    }

# -------------------------------------------------
# LOGOUT
# -------------------------------------------------
@app.route('/logout')
def logout():
    session.clear()
    return redirect(url_for('login_page'))

@app.route('/encrypt_only', methods=['POST'])
def encrypt_only():
    if 'username' not in session or 'mfa' not in session:
        return redirect(url_for('login_page'))

    if session['role'] != 'admin':
        return "Access Denied", 403

    message = request.form.get('message')
    encrypted = cipher.encrypt(message.encode()).decode()

    return {"encrypted": encrypted}

@app.route('/decrypt_only', methods=['POST'])
def decrypt_only():
    if 'username' not in session or 'mfa' not in session:
        return redirect(url_for('login_page'))

    if session['role'] != 'admin':
        return "Access Denied", 403

    encrypted = request.form.get('encrypted')

    try:
        decrypted = cipher.decrypt(encrypted.encode()).decode()
        return {"decrypted": decrypted}
    except:
        return {"error": "Invalid encrypted data"}


@app.route('/transfer', methods=['POST'])
def transfer():
    if 'username' not in session or 'mfa' not in session:
        return redirect(url_for('login_page'))

    if session['role'] != 'customer':
        return "Access Denied", 403

    amount = request.form.get('amount')

    message = f"₹{amount} transferred successfully."

    return {"message": message}

@app.route('/encode', methods=['POST'])
def encode_data():
    if 'username' not in session or 'mfa' not in session:
        return redirect(url_for('login_page'))

    if session['role'] != 'admin':
        return "Access Denied", 403

    message = request.form.get('message')

    encoded = base64.b64encode(message.encode()).decode()

    return {
        "original": message,
        "encoded": encoded
    }


@app.route('/decode', methods=['POST'])
def decode_data():
    if 'username' not in session or 'mfa' not in session:
        return redirect(url_for('login_page'))

    if session['role'] != 'admin':
        return "Access Denied", 403

    encoded = request.form.get('encoded')

    decoded = base64.b64decode(encoded.encode()).decode()

    return {
        "encoded": encoded,
        "decoded": decoded
    }

@app.route('/generate_hash', methods=['POST'])
def generate_hash():
    if 'username' not in session or 'mfa' not in session:
        return redirect(url_for('login_page'))

    if session['role'] not in ['staff', 'admin']:
        return "Access Denied", 403

    message = request.form.get('message')
    txn_hash = hashlib.sha256(message.encode()).hexdigest()

    return {"hash": txn_hash}


# -------------------------------------------------

# RUN SERVER
# -------------------------------------------------
if __name__ == '__main__':
    app.run(debug=True)
