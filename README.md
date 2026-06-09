# CryptShield — File Encryption System

A Flask web application for secure file encryption and decryption. Built as part of an Information Security lab project.

## Features

- **Google OAuth2 + TOTP 2FA** — login with Google, then verify via an authenticator app (Google Authenticator, Authy, etc.)
- **AES-256-GCM encryption** — symmetric encryption with a key derived via PBKDF2-HMAC-SHA512 (100,000 iterations)
- **RSA-PSS digital signatures** — every encrypted file is signed; signature is verified before decryption
- **SHA-512 password hashing** — sidecar `.hash` file enables fast password pre-check on decrypt
- **Rate limiting & IP blocking** — 3 operations per 30s window; 3 failed decrypt attempts triggers a 60s IP block
- **Twilio SMS alerts** — notifications on encrypt, decrypt, and brute-force events
- **Admin brute-force demo** — gated endpoint to simulate a dictionary attack against the hash file

## Tech Stack

- Python 3.13, Flask
- `cryptography` — AES-GCM, RSA, PBKDF2
- `pyotp` + `qrcode` — TOTP 2FA
- `authlib` — Google OpenID Connect
- `twilio` — SMS notifications
- Bootstrap 5

## Setup

**1. Clone and create a virtual environment**
```bash
git clone https://github.com/anuranbaruah/Unified-Brute-Force-Attack-Simulation-and-Defense-System.git
cd Unified-Brute-Force-Attack-Simulation-and-Defense-System
python -m venv venv
source venv/bin/activate        # Windows: venv\Scripts\activate
pip install -r requirements.txt
```

**2. Configure environment variables**
```bash
cp .env.example .env
```
Fill in `.env` with your credentials (see `.env.example` for all required keys).

**3. Google OAuth setup**
- Go to [Google Cloud Console](https://console.cloud.google.com/) → APIs & Services → Credentials
- Create an OAuth 2.0 Client ID (Web application)
- Add `http://localhost:5000/login/callback` as an authorized redirect URI
- Copy the client ID and secret into `.env`

**4. Run**
```bash
flask run
```
Visit `http://localhost:5000`.

## Environment Variables

| Variable | Description |
|---|---|
| `GOOGLE_CLIENT_ID` | Google OAuth client ID |
| `GOOGLE_CLIENT_SECRET` | Google OAuth client secret |
| `FLASK_SECRET_KEY` | Flask session secret (any long random string) |
| `SECRET_KEY` | Fallback secret key |
| `TWILIO_ACCOUNT_SID` | Twilio account SID |
| `TWILIO_AUTH_TOKEN` | Twilio auth token |
| `TWILIO_PHONE_NUMBER` | Twilio sender number |
| `TARGET_PHONE_NUMBER` | Number to receive SMS alerts |
| `ADMIN_TOKEN` | Token required to access the brute-force endpoint |
| `OAUTHLIB_INSECURE_TRANSPORT` | Set to `1` for local HTTP development only |

## File Structure

```
app.py                  # Main application
templates/              # Jinja2 HTML templates
static/                 # Static assets
test/test_file.py       # Helper to generate a test encrypted file
uploads/                # Created at runtime (gitignored)
  encrypted_files/
  decrypted_files/
  locked_files/
```

## How It Works

1. User logs in with Google and completes TOTP 2FA
2. Upload a file with an AES key and password → file is AES-256-GCM encrypted, RSA-signed, and stored in `locked_files/`
3. To decrypt, select the file and provide the matching key and password → signature is verified, then AES decryption runs
4. All events (encrypt, failed decrypt, IP block) trigger Twilio SMS alerts if configured
