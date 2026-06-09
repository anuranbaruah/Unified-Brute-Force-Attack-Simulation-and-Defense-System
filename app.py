import os
import hashlib
import shutil
from datetime import datetime, timedelta
from pathlib import Path
from functools import wraps
import pyotp
import qrcode
import io
import base64
import json

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives import hashes as asym_hashes

from flask import (
    Flask,
    request,
    render_template,
    redirect,
    url_for,
    flash,
    send_from_directory,
    session,
)
from authlib.integrations.flask_client import OAuth
from werkzeug.utils import secure_filename

from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from dotenv import load_dotenv

load_dotenv(override=True)

if os.getenv("OAUTHLIB_INSECURE_TRANSPORT"):
    os.environ["OAUTHLIB_INSECURE_TRANSPORT"] = os.getenv("OAUTHLIB_INSECURE_TRANSPORT")

from twilio.rest import Client as TwilioClient

app = Flask(__name__)
app.secret_key = os.getenv("FLASK_SECRET_KEY") or os.getenv("SECRET_KEY") or "change-me-for-dev-only"

oauth = OAuth(app)
google = oauth.register(
    name="google",
    client_id=os.getenv("GOOGLE_CLIENT_ID"),
    client_secret=os.getenv("GOOGLE_CLIENT_SECRET"),
    server_metadata_url="https://accounts.google.com/.well-known/openid-configuration",
    client_kwargs={"scope": "openid email profile", "prompt": "select_account"},
)

@app.context_processor
def inject_user():
    return dict(current_user=session.get("user"))

BASE_DIR = Path.cwd() / "uploads"
ENCRYPTED_DIR = BASE_DIR / "encrypted_files"
DECRYPTED_DIR = BASE_DIR / "decrypted_files"
LOCKED_DIR = BASE_DIR / "locked_files"

for d in (ENCRYPTED_DIR, DECRYPTED_DIR, LOCKED_DIR):
    d.mkdir(parents=True, exist_ok=True)

PRIVATE_KEY_PATH = Path("private_key.pem")
PUBLIC_KEY_PATH = Path("public_key.pem")

def generate_rsa_keys():
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_key = private_key.public_key()
    with open(PRIVATE_KEY_PATH, "wb") as f:
        f.write(
            private_key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.TraditionalOpenSSL,
                encryption_algorithm=serialization.NoEncryption(),
            )
        )
    with open(PUBLIC_KEY_PATH, "wb") as f:
        f.write(
            public_key.public_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PublicFormat.SubjectPublicKeyInfo,
            )
        )

if not PRIVATE_KEY_PATH.exists() or not PUBLIC_KEY_PATH.exists():
    generate_rsa_keys()

def load_private_key():
    with open(PRIVATE_KEY_PATH, "rb") as f:
        return serialization.load_pem_private_key(f.read(), password=None)

def load_public_key():
    with open(PUBLIC_KEY_PATH, "rb") as f:
        return serialization.load_pem_public_key(f.read())

RATE_WINDOW_SECONDS = 30
MAX_ENCRYPTIONS_PER_WINDOW = 3
BLOCK_DURATION_SECONDS = 60

ip_records = {}

ADMIN_TOKEN = os.environ.get("ADMIN_TOKEN")

TWOFA_STORE = Path("twofa_secrets.json")

def load_twofa_store():
    if not TWOFA_STORE.exists():
        return {}
    try:
        return json.loads(TWOFA_STORE.read_text())
    except Exception:
        return {}

def save_twofa_store(store: dict):
    TWOFA_STORE.write_text(json.dumps(store))

def derive_key(password: str, salt: bytes = None):
    if salt is None:
        salt = os.urandom(16)
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA512(),
        length=32,
        salt=salt,
        iterations=100_000,
    )
    key = kdf.derive(password.encode())
    return key, salt

def login_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if "user" not in session or not session.get("2fa_verified"):
            flash("Please login with Google and complete 2FA before continuing.", "warning")
            return redirect(url_for("login"))
        return f(*args, **kwargs)
    return decorated_function

def pad_key(key: str) -> bytes:
    k = key.encode("utf-8")
    return k[:16].ljust(16, b'\0')

def current_ip():
    forwarded = request.headers.get("X-Forwarded-For", None)
    if forwarded:
        return forwarded.split(",")[0].strip()
    return request.remote_addr or "unknown"

def is_ip_blocked(ip: str):
    rec = ip_records.get(ip)
    if not rec:
        return False, 0
    now = datetime.now()
    blocked_until = rec.get("blocked_until")
    if blocked_until and now < blocked_until:
        return True, int((blocked_until - now).total_seconds())
    return False, 0

def check_and_record_rate(ip):
    rec = ip_records.setdefault(ip, {"attempts": [], "blocked_until": None, "failed_decrypts": 0})
    now = datetime.now()
    if rec["blocked_until"] and now < rec["blocked_until"]:
        return False, int((rec["blocked_until"] - now).total_seconds())
    rec["attempts"] = [t for t in rec["attempts"] if (now - t).total_seconds() <= RATE_WINDOW_SECONDS]
    rec["attempts"].append(now)
    if len(rec["attempts"]) > MAX_ENCRYPTIONS_PER_WINDOW:
        rec["blocked_until"] = now + timedelta(seconds=BLOCK_DURATION_SECONDS)
        return False, BLOCK_DURATION_SECONDS
    return True, 0

def write_hash_file(target_path: Path, password: str):
    pw_hash = hashlib.sha512(password.encode()).hexdigest()
    with open(str(target_path) + ".hash", "w") as f:
        f.write(pw_hash)

def verify_hash_file(target_path: Path, password: str):
    hash_path = str(target_path) + ".hash"
    if not os.path.exists(hash_path):
        return False
    with open(hash_path, "r") as f:
        stored = f.read().strip()
    return stored == hashlib.sha512(password.encode()).hexdigest()

def send_alert_notification(message_text: str):
    sid = os.environ.get("TWILIO_ACCOUNT_SID")
    token = os.environ.get("TWILIO_AUTH_TOKEN")
    from_num = os.environ.get("TWILIO_PHONE_NUMBER")
    msg_service_sid = os.environ.get("TWILIO_MESSAGING_SERVICE_SID")
    to_num = os.environ.get("TARGET_PHONE_NUMBER")

    if not (sid and token and to_num and (from_num or msg_service_sid)):
        reason = "missing_env_vars"
        details = {
            "TWILIO_ACCOUNT_SID": bool(sid),
            "TWILIO_AUTH_TOKEN": bool(token),
            "TARGET_PHONE_NUMBER": bool(to_num),
            "TWILIO_PHONE_NUMBER": bool(from_num),
            "TWILIO_MESSAGING_SERVICE_SID": bool(msg_service_sid),
        }
        with open("alerts.log", "a") as f:
            f.write(f"{datetime.now()}: Twilio skipped ({reason}) {details} | message={message_text}\n")
        return False, reason

    try:
        client = TwilioClient(sid, token)

        create_kwargs = {
            "body": message_text,
            "to": to_num,
        }
        if msg_service_sid:
            create_kwargs["messaging_service_sid"] = msg_service_sid
        else:
            create_kwargs["from_"] = from_num

        msg = client.messages.create(**create_kwargs)

        with open("alerts.log", "a") as f:
            f.write(f"{datetime.now()}: Twilio sent OK | sid={msg.sid} | to={to_num}\n")

        return True, "sent"

    except Exception as e:
        with open("alerts.log", "a") as f:
            f.write(f"{datetime.now()}: Twilio send FAILED: {repr(e)} | to={to_num}\n")
        return False, str(e)

def aes_encrypt_bytes(data: bytes, password: str, user_key: str):
    combined_secret = password + ":" + user_key
    key, salt = derive_key(combined_secret)
    nonce = os.urandom(12)
    aesgcm = AESGCM(key)
    ct = aesgcm.encrypt(nonce, data, None)
    return salt + nonce + ct

def sign_data(data: bytes) -> bytes:
    private_key = load_private_key()
    signature = private_key.sign(
        data,
        padding.PSS(
            mgf=padding.MGF1(asym_hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH,
        ),
        asym_hashes.SHA256(),
    )
    return signature

def verify_signature(data: bytes, signature: bytes) -> bool:
    public_key = load_public_key()
    try:
        public_key.verify(
            signature,
            data,
            padding.PSS(
                mgf=padding.MGF1(asym_hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH,
            ),
            asym_hashes.SHA256(),
        )
        return True
    except Exception:
        return False

def aes_decrypt_bytes(enc: bytes, password: str, user_key: str):
    combined_secret = password + ":" + user_key
    salt, nonce, ct = enc[:16], enc[16:28], enc[28:]
    key, _ = derive_key(combined_secret, salt)
    aesgcm = AESGCM(key)
    return aesgcm.decrypt(nonce, ct, None)


@app.route("/", methods=["GET", "POST"])
def index():
    locked_files = sorted([f.name for f in LOCKED_DIR.iterdir() if f.is_file() and not f.name.endswith(".hash")])
    return render_template("index.html", locked_files=locked_files)

@app.route("/encrypt", methods=["POST"])
@login_required
def encrypt_file():
    ip = current_ip()

    blocked, secs_left = is_ip_blocked(ip)
    if blocked:
        flash(f"Your IP is temporarily blocked. Try again in {secs_left} seconds.", "danger")
        return redirect(url_for("index"))

    ok_rate, info = check_and_record_rate(ip)
    if not ok_rate:
        flash(f"Too many operations from your IP. Please wait {info} seconds.", "danger")
        return redirect(url_for("index"))

    uploaded = request.files.get("file")
    key = request.form.get("key", "")
    password = request.form.get("password", "")

    if not uploaded or uploaded.filename == "":
        flash("No file uploaded.", "warning")
        return redirect(url_for("index"))
    if not key:
        flash("Please provide a key.", "warning")
        return redirect(url_for("index"))
    if not password:
        flash("Please provide an encryption password.", "warning")
        return redirect(url_for("index"))

    filename = secure_filename(uploaded.filename)
    tmp_path = BASE_DIR / ("tmp_" + filename)
    uploaded.save(tmp_path)

    try:
        with open(tmp_path, "rb") as f:
            data = f.read()

        enc = aes_encrypt_bytes(data, password, key)

        signature = sign_data(enc)
        sig_len_bytes = len(signature).to_bytes(4, "big")

        out_name = filename + "_enc.txt"
        out_path = LOCKED_DIR / out_name
        with open(out_path, "wb") as f:
            f.write(sig_len_bytes + signature + enc)

        write_hash_file(out_path, password)

        ok, info = send_alert_notification(
            f"File encrypted: {out_name} at {datetime.now()}. (Password not included in notification.)"
        )
        if not ok:
            flash(f"Alert failed: {info}", "warning")

        flash(f"File encrypted and stored in locked_files as {out_name}", "success")
        return render_template("result.html", message=f"Encrypted file: {out_name}")

    except Exception as e:
        flash(f"Encryption failed: {e}", "danger")
        return redirect(url_for("index"))
    finally:
        try:
            tmp_path.unlink()
        except Exception:
            pass

@app.route("/decrypt", methods=["POST"])
@login_required
def decrypt_file():
    ip = current_ip()

    blocked, secs_left = is_ip_blocked(ip)
    if blocked:
        flash(f"Your IP is temporarily blocked. Try again in {secs_left} seconds.", "danger")
        return redirect(url_for("index"))

    file_name = request.form.get("choose_file")
    key = request.form.get("key_decrypt", "")
    password = request.form.get("password_decrypt", "")

    if not file_name:
        flash("Please select a file to decrypt.", "warning")
        return redirect(url_for("index"))
    if key is None:
        key = ""
    if password is None:
        password = ""

    file_path = LOCKED_DIR / secure_filename(file_name)
    if not file_path.exists():
        flash("Selected encrypted file not found.", "danger")
        return redirect(url_for("index"))

    if not verify_hash_file(file_path, password):
        now = datetime.now()
        rec = ip_records.setdefault(ip, {"attempts": [], "blocked_until": None, "failed_decrypts": 0})
        rec["attempts"].append(now)
        rec["failed_decrypts"] += 1

        with open("caught.txt", "a") as logf:
            logf.write(f"{now}: IP {ip} - Failed decrypt attempt ({rec['failed_decrypts']}/3) for {file_name}\n")

        if rec["failed_decrypts"] >= 3:
            rec["blocked_until"] = now + timedelta(seconds=BLOCK_DURATION_SECONDS)
            rec["failed_decrypts"] = 0
            try:
                with open("blocked_ips.txt", "a") as bf:
                    bf.write(f"{now.isoformat()} - {ip} - blocked_until={rec['blocked_until'].isoformat()} - 3_failed_decrypts\n")
            except Exception:
                pass

            ok, info = send_alert_notification(
                f"[DECRYPT ALERT] IP {ip} blocked {BLOCK_DURATION_SECONDS}s after 3 failed decrypt attempts on {file_name} at {now}"
            )
            if not ok:
                flash(f"Alert failed: {info}", "warning")

            flash(f"Incorrect password. Your IP has been blocked for {BLOCK_DURATION_SECONDS} seconds.", "danger")
        else:
            remaining = 3 - rec["failed_decrypts"]
            flash(f"Incorrect password. {remaining} attempt(s) left before a {BLOCK_DURATION_SECONDS}-second block.", "danger")

        return redirect(url_for("index"))

    try:
        full_data = file_path.read_bytes()
        if len(full_data) < 4:
            raise ValueError("Encrypted file too small to contain signature length header.")

        sig_len = int.from_bytes(full_data[:4], "big")
        if sig_len <= 0 or (4 + sig_len) > len(full_data):
            raise ValueError(f"Invalid signature length header: {sig_len} (file len: {len(full_data)})")

        signature = full_data[4:4 + sig_len]
        enc_bytes = full_data[4 + sig_len:]

        sig_ok = verify_signature(enc_bytes, signature)
        if not sig_ok:
            with open("decrypt_errors.log", "a") as derr:
                derr.write(f"{datetime.now()}: SIG_FAIL - file={file_name} | sig_len={sig_len} | file_size={len(full_data)}\n")

            ok, info = send_alert_notification(
                f"[DECRYPT ALERT] Signature verification FAILED for {file_name} at {datetime.now()}. Possible tamper or key mismatch."
            )
            if not ok:
                flash(f"Alert failed: {info}", "warning")

            flash("Digital signature verification failed! File may be tampered.", "danger")
            return redirect(url_for("index"))

        flash("Digital signature verified successfully. File integrity confirmed.", "success")

        try:
            plain = aes_decrypt_bytes(enc_bytes, password, key)
        except Exception as ae:
            with open("decrypt_errors.log", "a") as derr:
                derr.write(
                    f"{datetime.now()}: AES_DECRYPT_FAIL file={file_name} "
                    f"password_provided={'yes' if password else 'no'} "
                    f"key_provided={'yes' if key else 'no'} error={repr(ae)}\n"
                )

            ok, info = send_alert_notification(
                f"[DECRYPT ALERT] AES decryption FAILED for {file_name} at {datetime.now()}. Likely wrong password/key or corrupted ciphertext."
            )
            if not ok:
                flash(f"Alert failed: {info}", "warning")

            flash("AES decryption failed: wrong password/key or ciphertext corrupted.", "danger")
            return redirect(url_for("index"))

        out_name = file_path.name.replace("_enc.txt", ".txt")
        out_path = DECRYPTED_DIR / out_name
        with open(out_path, "wb") as f:
            f.write(plain)

        rec = ip_records.setdefault(ip, {"attempts": [], "blocked_until": None, "failed_decrypts": 0})
        rec["failed_decrypts"] = 0

        with open("caught.txt", "a") as logf:
            logf.write(f"{datetime.now()}: IP {ip} - Successful decrypt for {file_name}\n")

        ok, info = send_alert_notification(
            f"[DECRYPT SUCCESS] {file_name} decrypted at {datetime.now()} and saved as {out_name}."
        )
        if not ok:
            flash(f"Alert failed: {info}", "warning")

        flash(f"Decryption successful. Saved to decrypted_files as {out_name}", "success")
        return render_template("result.html", message=f"Decrypted file: {out_name}")

    except Exception as e:
        with open("decrypt_errors.log", "a") as derr:
            derr.write(f"{datetime.now()}: UNHANDLED_DECRYPT_ERROR file={file_name} error={repr(e)}\n")
        ok, info = send_alert_notification(
            f"[DECRYPT ALERT] Unhandled error while decrypting {file_name} at {datetime.now()}: {type(e).__name__}"
        )
        if not ok:
            flash(f"Alert failed: {info}", "warning")
        flash(f"Decryption failed: {e}", "danger")
        return redirect(url_for("index"))


@app.route("/list_locked")
def list_locked():
    files = sorted([f.name for f in LOCKED_DIR.iterdir() if f.is_file() and not f.name.endswith(".hash")])
    return render_template("files.html", title="Locked Files", files=files, folder="locked")

@app.route("/list_decrypted")
def list_decrypted():
    files = sorted([f.name for f in DECRYPTED_DIR.iterdir() if f.is_file()])
    return render_template("files.html", title="Decrypted Files", files=files, folder="decrypted")

@app.route("/download/<folder>/<filename>")
def download_file(folder, filename):
    filename = secure_filename(filename)
    if folder == "locked":
        return send_from_directory(LOCKED_DIR, filename, as_attachment=True)
    if folder == "decrypted":
        return send_from_directory(DECRYPTED_DIR, filename, as_attachment=True)
    return "Invalid folder", 400

@app.route("/lock_file", methods=["POST"])
def lock_file_route():
    fname = request.form.get("to_lock")
    if not fname:
        flash("No filename provided to lock.", "warning")
        return redirect(url_for("index"))
    src = ENCRYPTED_DIR / secure_filename(fname)
    if not src.exists():
        flash("File to lock not found in encrypted_files.", "danger")
        return redirect(url_for("index"))
    dst = LOCKED_DIR / src.name
    shutil.move(str(src), str(dst))
    flash(f"{fname} moved to locked_files.", "success")
    return redirect(url_for("index"))

@app.route("/bruteforce", methods=["POST"])
def brute_force_endpoint():
    if not ADMIN_TOKEN:
        flash("Brute-force disabled on this server (ADMIN_TOKEN not set).", "danger")
        return redirect(url_for("index"))

    token = request.form.get("admin_token")
    filename = request.form.get("bf_file")

    runs_raw = request.form.get("runs", None)
    if runs_raw is None:
        runs_raw = request.form.get("max_len", "1000")
    try:
        max_runs = int(runs_raw)
        if max_runs <= 0:
            raise ValueError()
    except Exception:
        flash("Invalid runs value (must be a positive integer).", "danger")
        return redirect(url_for("index"))

    if token != ADMIN_TOKEN:
        flash("Invalid admin token.", "danger")
        return redirect(url_for("index"))

    from itertools import product
    import string

    file_path = LOCKED_DIR / secure_filename(filename)
    if not file_path.exists():
        flash("File not found.", "danger")
        return redirect(url_for("index"))

    hash_path = str(file_path) + ".hash"
    use_hash_check = os.path.exists(hash_path)

    file_bytes = file_path.read_bytes()
    chars = string.ascii_letters + string.digits
    tried = 0
    log_every = 1000
    MAX_CANDIDATE_LENGTH = 10

    for L in range(1, MAX_CANDIDATE_LENGTH + 1):
        if tried >= max_runs:
            break
        for combo in product(chars, repeat=L):
            if tried >= max_runs:
                break
            pw = ''.join(combo)
            tried += 1

            if use_hash_check:
                try:
                    if verify_hash_file(file_path, pw):
                        try:
                            _ = aes_decrypt_bytes(file_bytes, pw, "")
                        except Exception:
                            pass

                        ok, info = send_alert_notification(
                            f"[BRUTEFORCE SUCCESS] File: {file_path.name} | Method: hash_match "
                            f"| Candidate: {pw} | Tried: {tried} | Time: {datetime.now()}"
                        )
                        if not ok:
                            flash(f"Alert failed: {info}", "warning")

                        flash(f"Password candidate discovered (hash match): {pw}", "info")
                        return render_template("result.html", message=f"Candidate password: {pw}")
                except Exception:
                    pass
            else:
                try:
                    _ = aes_decrypt_bytes(file_bytes, pw, "")
                    ok, info = send_alert_notification(
                        f"[BRUTEFORCE SUCCESS] File: {file_path.name} | Method: decrypt_probe "
                        f"| Candidate: {pw} | Tried: {tried} | Time: {datetime.now()}"
                    )
                    if not ok:
                        flash(f"Alert failed: {info}", "warning")

                    flash(f"Potential AES key discovered: {pw} (verify with file hash)", "info")
                    return render_template("result.html", message=f"Potential key: {pw}")
                except Exception:
                    pass

            if tried % log_every == 0:
                with open("bruteforce_progress.log", "a") as p:
                    p.write(f"{datetime.now()}: tried {tried} candidates\n")

    ok, info = send_alert_notification(
        f"[BRUTEFORCE FAILED] File: {file_path.name} | Tried: {tried} candidates | Time: {datetime.now()}"
    )
    if not ok:
        flash(f"Alert failed: {info}", "warning")

    flash(f"Brute force finished (tried {tried} candidates; no key found).", "warning")
    return redirect(url_for("index"))

@app.route("/login")
def login():
    redirect_uri = url_for("authorize", _external=True)
    return google.authorize_redirect(redirect_uri)

@app.route("/login/callback")
def authorize():
    try:
        token = google.authorize_access_token()
        if not token:
            flash("Google login failed: no token returned.", "danger")
            return redirect(url_for("index"))

        user_info = None
        try:
            user_info = google.parse_id_token(token)
        except Exception:
            app.logger.debug("parse_id_token failed — falling back to userinfo endpoint")

        if not user_info:
            userinfo_url = None
            try:
                userinfo_url = google.server_metadata.get("userinfo_endpoint")
            except Exception:
                userinfo_url = None
            if not userinfo_url:
                userinfo_url = "https://openidconnect.googleapis.com/v1/userinfo"
            resp = google.get(userinfo_url)
            try:
                resp.raise_for_status()
                user_info = resp.json()
            except Exception as e:
                app.logger.exception("Failed to fetch userinfo: %s", e)
                flash("Failed to fetch user info from Google.", "danger")
                return redirect(url_for("index"))

        pre_user = {
            "id": user_info.get("sub") or user_info.get("id"),
            "email": user_info.get("email"),
            "name": user_info.get("name"),
            "picture": user_info.get("picture"),
        }
        session["pre_2fa_user"] = pre_user
        session.pop("2fa_verified", None)
        return redirect(url_for("twofactor_setup"))

    except Exception as e:
        app.logger.exception("Google login failed: %s", e)
        flash("Failed to fetch user info from Google.", "danger")
        return redirect(url_for("index"))

@app.route("/dashboard")
def dashboard():
    user = session.get("user")
    if not user:
        return redirect(url_for("login"))
    return render_template("dashboard.html", user=user)

@app.route("/logout")
def logout():
    session.pop("user", None)
    session.pop("2fa_verified", None)
    session.pop("pre_2fa_user", None)
    return redirect(url_for("index"))

@app.route("/twofactor_setup", methods=["GET"])
def twofactor_setup():
    pre = session.get("pre_2fa_user")
    if not pre:
        flash("No sign-in in progress. Please login with Google first.", "warning")
        return redirect(url_for("login"))

    user_id = pre["id"]
    email = pre.get("email") or f"user-{user_id}"
    store = load_twofa_store()

    if user_id not in store:
        secret = pyotp.random_base32()
        store[user_id] = {"secret": secret, "created_at": datetime.utcnow().isoformat()}
        save_twofa_store(store)
    else:
        secret = store[user_id]["secret"]

    issuer = os.getenv("APP_NAME") or "FileEncApp"
    totp = pyotp.TOTP(secret)
    provisioning_uri = totp.provisioning_uri(name=email, issuer_name=issuer)

    qr = qrcode.make(provisioning_uri)
    buffered = io.BytesIO()
    qr.save(buffered, format="PNG")
    qr_b64 = base64.b64encode(buffered.getvalue()).decode()

    error_param = request.args.get("error")
    inline_error = None
    if error_param == "invalid":
        inline_error = "Invalid or expired OTP. Please recheck your authenticator app and try again."

    return render_template(
        "twofactor_setup.html",
        qr_data=qr_b64,
        provisioning_uri=provisioning_uri,
        email=email,
        inline_error=inline_error
    )

@app.route("/twofactor_verify", methods=["POST"])
def twofactor_verify():
    pre = session.get("pre_2fa_user")
    if not pre:
        flash("No sign-in in progress. Please login with Google first.", "warning")
        return redirect(url_for("login"))

    otp = request.form.get("otp", "").strip()
    user_id = pre["id"]
    store = load_twofa_store()
    if user_id not in store:
        flash("2FA not configured for this account.", "danger")
        return redirect(url_for("twofactor_setup"))

    secret = store[user_id]["secret"]
    totp = pyotp.TOTP(secret)

    if totp.verify(otp, valid_window=1):
        session["user"] = pre
        session["2fa_verified"] = True
        session.pop("pre_2fa_user", None)
        flash(f"Welcome, {session['user']['name']}! ", "success")
        return redirect(url_for("index"))
    else:
        try:
            with open("failed_2fa.log", "a") as f:
                f.write(f"{datetime.now()}: Failed 2FA for user {pre.get('email')} ({user_id})\n")
        except Exception:
            pass

        flash("Incorrect OTP. Please try again.", "danger")
        return redirect(url_for("twofactor_setup", error="invalid"))

@app.route("/twilio_test")
def twilio_test():
    ok, info = send_alert_notification("Test alert from FileEncApp")
    if ok:
        return "Twilio test message sent."
    return f"Twilio test failed: {info}", 500

@app.route("/twilio_diag")
def twilio_diag():
    try:
        sid = os.environ.get("TWILIO_ACCOUNT_SID")
        token = os.environ.get("TWILIO_AUTH_TOKEN")
        to_num = os.environ.get("TARGET_PHONE_NUMBER")
        from_num = os.environ.get("TWILIO_PHONE_NUMBER")
        mssid = os.environ.get("TWILIO_MESSAGING_SERVICE_SID")

        if not sid or not token:
            return "TWILIO_ACCOUNT_SID or TWILIO_AUTH_TOKEN missing in env.", 500

        client = TwilioClient(sid, token)

        acct = client.api.accounts(sid).fetch()
        acct_type = getattr(acct, "type", "unknown")
        acct_status = getattr(acct, "status", "unknown")

        from_info = None
        from_caps = None
        if from_num:
            nums = client.incoming_phone_numbers.list(phone_number=from_num)
            if nums:
                from_info = {
                    "sid": nums[0].sid,
                    "phone_number": nums[0].phone_number,
                    "friendly_name": nums[0].friendly_name,
                }
                try:
                    from_caps = nums[0].capabilities
                except Exception:
                    from_caps = "unavailable"
            else:
                from_info = "not found in this account"

        verified = client.outgoing_caller_ids.list(limit=50)
        verified_list = [v.phone_number for v in verified]

        summary = {
            "account_sid_used_by_app": f"{sid[:6]}...{sid[-6:]}",
            "account_type": acct_type,
            "account_status": acct_status,
            "from_number_in_account": from_info,
            "from_number_capabilities": from_caps,
            "messaging_service_sid": mssid or "(not set)",
            "target_number": to_num,
            "is_target_in_verified_list": (to_num in verified_list),
            "verified_numbers_sample": verified_list[:10],
        }

        return "\n".join(f"{k}: {v}" for k, v in summary.items())

    except Exception as e:
        return f"/twilio_diag failed: {repr(e)}", 500

if __name__ == "__main__":
    app.run(debug=True)
