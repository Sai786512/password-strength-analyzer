# 🔐 PassGuard — Password Strength Analyzer

A local web tool built with Python + Flask that evaluates password strength,
suggests improvements, generates strong alternatives, and tracks reuse via a SQLite database.

---

## 📁 Project Structure

```
password_analyzer/
├── app.py               ← Flask backend (all logic lives here)
├── requirements.txt     ← Python dependencies
├── templates/
│   └── index.html       ← Full frontend UI
└── password_history.db  ← Auto-created on first run (SQLite)
```

---

## ⚙️ Requirements

- Python 3.8 or higher
- pip (comes with Python)
- Visual Studio Code (or any terminal)

---

## 🚀 Setup & Run Steps

### Step 1 — Open the project in VS Code
Open VS Code → File → Open Folder → select `password_analyzer/`

### Step 2 — Open the Terminal in VS Code
Menu: Terminal → New Terminal  (or press Ctrl + ` )

### Step 3 — (Recommended) Create a virtual environment
```bash
python -m venv venv
```
Then activate it:
- Windows:   venv\Scripts\activate
- Mac/Linux: source venv/bin/activate

### Step 4 — Install dependencies
```bash
pip install -r requirements.txt
```

### Step 5 — Run the app
```bash
python app.py
```

### Step 6 — Open in your browser
Visit:  http://127.0.0.1:5000

---

## ✨ Features

| Feature                  | Details                                              |
|--------------------------|------------------------------------------------------|
| Strength scoring (0–100) | Length, variety, patterns, entropy                   |
| Visual score ring        | Animated ring + color-coded bar                      |
| 8-point checklist        | Uppercase, lowercase, digits, special, length, etc.  |
| Entropy calculation      | Bits of entropy based on charset + length            |
| Common password check    | Flags against a list of known weak passwords         |
| Sequential/repeat check  | Detects "123", "abc", "aaa" patterns                 |
| Password reuse detection | Compares SHA-256 hash against saved history          |
| Password generator       | Random (10–32 chars) or Passphrase (4 words + num)  |
| History tracking         | Per-user SQLite DB, hashes only — never plaintext    |

---

## 🛡️ Security Notes

- Passwords are **never stored in plaintext**
- Only SHA-256 hashes are saved in `password_history.db`
- All processing is **100% local** — no internet required
- The SQLite database is created automatically on first run

---

## 🧪 Quick Test Passwords

| Password          | Expected Result   |
|-------------------|-------------------|
| `password`        | Very Weak (common)|
| `Hello123`        | Weak              |
| `Tr0ub4dor&3`     | Strong            |
| `correct-horse-battery-staple-9421` | Strong |

---

## 🛠️ Troubleshooting

**`flask` not found?**
→ Make sure your venv is activated and run `pip install flask` again.

**Port already in use?**
→ Change `port=5000` to `port=5001` in `app.py` and visit `http://127.0.0.1:5001`

**Browser shows "This site can't be reached"?**
→ Make sure `python app.py` is still running in the terminal.
