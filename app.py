from flask import Flask, render_template, request, jsonify
import sqlite3
import hashlib
import re
import string
import secrets
import os
from datetime import datetime

app = Flask(__name__)
DB_PATH = "password_history.db"

# ─── Database Setup ──────────────────────────────────────────────────────────

def init_db():
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute("""
        CREATE TABLE IF NOT EXISTS password_history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id TEXT NOT NULL,
            password_hash TEXT NOT NULL,
            created_at TEXT NOT NULL
        )
    """)
    conn.commit()
    conn.close()

def hash_password(password: str) -> str:
    return hashlib.sha256(password.encode()).hexdigest()

def is_password_reused(user_id: str, password: str) -> bool:
    ph = hash_password(password)
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute("SELECT 1 FROM password_history WHERE user_id=? AND password_hash=?", (user_id, ph))
    result = c.fetchone()
    conn.close()
    return result is not None

def save_password(user_id: str, password: str):
    ph = hash_password(password)
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute("INSERT INTO password_history (user_id, password_hash, created_at) VALUES (?,?,?)",
              (user_id, ph, datetime.now().isoformat()))
    conn.commit()
    conn.close()

def get_history_count(user_id: str) -> int:
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute("SELECT COUNT(*) FROM password_history WHERE user_id=?", (user_id,))
    count = c.fetchone()[0]
    conn.close()
    return count

# ─── Password Analysis ────────────────────────────────────────────────────────

COMMON_PASSWORDS = {
    "password", "123456", "password123", "admin", "letmein",
    "qwerty", "abc123", "monkey", "1234567890", "111111",
    "iloveyou", "sunshine", "princess", "welcome", "shadow",
    "superman", "dragon", "master", "football", "baseball",
    "trustno1", "hello", "charlie", "donald", "password1",
}

def analyze_password(password: str, user_id: str = "default"):
    checks = {}
    score = 0
    feedback = []

    # Length check
    length = len(password)
    checks["length"] = length
    if length >= 16:
        score += 30
        checks["length_score"] = "excellent"
    elif length >= 12:
        score += 20
        checks["length_score"] = "good"
    elif length >= 8:
        score += 10
        checks["length_score"] = "fair"
        feedback.append("Use at least 12 characters for better security.")
    else:
        checks["length_score"] = "weak"
        feedback.append("Password is too short. Use at least 8 characters.")

    # Character variety
    has_upper = bool(re.search(r"[A-Z]", password))
    has_lower = bool(re.search(r"[a-z]", password))
    has_digit = bool(re.search(r"\d", password))
    has_special = bool(re.search(r"[!@#$%^&*()_+\-=\[\]{};':\"\\|,.<>\/?`~]", password))

    checks["uppercase"] = has_upper
    checks["lowercase"] = has_lower
    checks["digits"] = has_digit
    checks["special"] = has_special

    variety = sum([has_upper, has_lower, has_digit, has_special])
    score += variety * 10

    if not has_upper:  feedback.append("Add uppercase letters (A-Z).")
    if not has_lower:  feedback.append("Add lowercase letters (a-z).")
    if not has_digit:  feedback.append("Add numbers (0-9).")
    if not has_special: feedback.append("Add special characters (!@#$%^&*).")

    # Common password check
    is_common = password.lower() in COMMON_PASSWORDS
    checks["is_common"] = is_common
    if is_common:
        score = max(0, score - 40)
        feedback.append("This is a commonly used password. Choose something unique.")

    # Sequential/repeated patterns
    has_sequential = bool(re.search(r"(012|123|234|345|456|567|678|789|890|abc|bcd|cde|def)", password.lower()))
    has_repeated = bool(re.search(r"(.)\1{2,}", password))
    checks["sequential"] = has_sequential
    checks["repeated"] = has_repeated
    if has_sequential:
        score = max(0, score - 10)
        feedback.append("Avoid sequential patterns like '123' or 'abc'.")
    if has_repeated:
        score = max(0, score - 10)
        feedback.append("Avoid repeated characters like 'aaa' or '111'.")

    # Entropy estimate
    charset = 0
    if has_lower:   charset += 26
    if has_upper:   charset += 26
    if has_digit:   charset += 10
    if has_special: charset += 32
    import math
    entropy = round(length * math.log2(charset), 1) if charset > 0 else 0
    checks["entropy"] = entropy

    # Reuse check
    reused = is_password_reused(user_id, password)
    checks["reused"] = reused
    if reused:
        score = max(0, score - 20)
        feedback.append("This password has been used before. Choose a new one.")

    # Clamp score
    score = min(100, max(0, score))

    # Strength label
    if score >= 80:
        strength = "Strong"
        color = "strong"
    elif score >= 55:
        strength = "Moderate"
        color = "moderate"
    elif score >= 30:
        strength = "Weak"
        color = "weak"
    else:
        strength = "Very Weak"
        color = "very-weak"

    return {
        "score": score,
        "strength": strength,
        "color": color,
        "checks": checks,
        "feedback": feedback,
        "entropy": entropy,
    }

# ─── Password Generator ───────────────────────────────────────────────────────

def generate_strong_password(length=16):
    alphabet = string.ascii_letters + string.digits + "!@#$%^&*"
    while True:
        pwd = "".join(secrets.choice(alphabet) for _ in range(length))
        if (any(c.isupper() for c in pwd) and
            any(c.islower() for c in pwd) and
            any(c.isdigit() for c in pwd) and
            any(c in "!@#$%^&*" for c in pwd)):
            return pwd

def generate_passphrase():
    words = [
        "solar","tiger","maple","river","frost","amber","noble","swift",
        "crystal","forge","prism","blaze","quantum","echo","zenith","flux",
        "vortex","nexus","cipher","spark","lunar","cobalt","delta","vector",
        "anchor","beacon","cloud","drift","ember","falcon","grotto","harbor",
    ]
    chosen = [secrets.choice(words) for _ in range(4)]
    num = secrets.randbelow(9000) + 1000
    sep = secrets.choice(["-", "_", "."])
    return f"{sep.join(chosen)}{sep}{num}"

# ─── Routes ───────────────────────────────────────────────────────────────────

@app.route("/")
def index():
    return render_template("index.html")

@app.route("/api/analyze", methods=["POST"])
def api_analyze():
    data = request.json
    password = data.get("password", "")
    user_id = data.get("user_id", "default").strip() or "default"
    if not password:
        return jsonify({"error": "No password provided"}), 400
    result = analyze_password(password, user_id)
    result["history_count"] = get_history_count(user_id)
    return jsonify(result)

@app.route("/api/save", methods=["POST"])
def api_save():
    data = request.json
    password = data.get("password", "")
    user_id = data.get("user_id", "default").strip() or "default"
    if not password:
        return jsonify({"error": "No password"}), 400
    if is_password_reused(user_id, password):
        return jsonify({"success": False, "message": "Password already in history."})
    save_password(user_id, password)
    return jsonify({"success": True, "message": "Password saved to history.", "history_count": get_history_count(user_id)})

@app.route("/api/generate", methods=["GET"])
def api_generate():
    mode = request.args.get("mode", "random")
    if mode == "passphrase":
        pwd = generate_passphrase()
    else:
        length = int(request.args.get("length", 16))
        pwd = generate_strong_password(length)
    result = analyze_password(pwd)
    result["generated"] = pwd
    return jsonify(result)

if __name__ == "__main__":
    init_db()
    print("\n" + "="*55)
    print("  🔐  Password Strength Analyzer — Running!")
    print("="*55)
    print("  Open your browser and go to:")
    print("  ➜  http://127.0.0.1:5000")
    print("="*55 + "\n")
    app.run(debug=True, port=5000)
