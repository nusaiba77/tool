import atexit
import base64
import glob
import logging
import os
import tempfile
from typing import Tuple

try:
    from flask import (
        Flask,
        request,
        render_template_string,
        send_file,
        redirect,
        url_for,
        flash
    )
    from cryptography.fernet import Fernet
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
    from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
    from cryptography.hazmat.primitives.asymmetric import rsa, padding
    from cryptography.hazmat.backends import default_backend
    import secrets
except ImportError as e:
    print(f"pip install flask cryptography")
    exit(1)


class AppConfig:
    SECRET_KEY = os.urandom(32)
    DEBUG = True
    PORT = 5001
    HOST = "127.0.0.1"
    MAX_CONTENT_LENGTH = 64 * 1024 * 1024  # رفع الحد إلى 64MB لدعم الفيديوهات
    ALLOWED_EXTENSIONS = {
        'txt', 'pdf', 'zip', 'enc',
        'png', 'jpg', 'jpeg', 'gif', 'bmp', 'webp', 'tiff',
        'mp3', 'wav', 'ogg', 'flac', 'aac', 'm4a',
        'mp4', 'mkv', 'avi', 'mov', 'wmv', 'webm',
        'doc', 'docx', 'xls', 'xlsx', 'ppt', 'pptx'
    }


app = Flask(__name__)
app.config.from_object(AppConfig)
app.secret_key = AppConfig.SECRET_KEY

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler("app_log.log", encoding='utf-8'),
        logging.StreamHandler()
    ]
)
logger = logging.getLogger(__name__)


class CryptoEngine:
    # ──────────────────────────────────────────────
    # مولّدات المفاتيح
    # ──────────────────────────────────────────────
    @staticmethod
    def derive_key_pbkdf2(password: str, salt: bytes = None, length: int = 32) -> Tuple[bytes, bytes]:
        if salt is None:
            salt = b'\x15\x9f\xbe\xda\x02\x95\xed\x9c'
        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=length,
            salt=salt,
            iterations=100000,
            backend=default_backend()
        )
        return kdf.derive(password.encode()), salt

    @staticmethod
    def derive_key_scrypt(password: str, salt: bytes = None, length: int = 32) -> Tuple[bytes, bytes]:
        if salt is None:
            salt = secrets.token_bytes(16)
        kdf = Scrypt(salt=salt, length=length, n=2**14, r=8, p=1, backend=default_backend())
        return kdf.derive(password.encode()), salt

    # ──────────────────────────────────────────────
    # Fernet (AES-128-CBC) — الوضع الافتراضي الأصلي
    # ──────────────────────────────────────────────
    @classmethod
    def encrypt_fernet(cls, data: bytes, password: str) -> bytes:
        raw_key, _ = cls.derive_key_pbkdf2(password)
        key = base64.urlsafe_b64encode(raw_key)
        return Fernet(key).encrypt(data)

    @classmethod
    def decrypt_fernet(cls, data: bytes, password: str) -> bytes:
        raw_key, _ = cls.derive_key_pbkdf2(password)
        key = base64.urlsafe_b64encode(raw_key)
        return Fernet(key).decrypt(data)

    # ──────────────────────────────────────────────
    # AES-256-GCM
    # ──────────────────────────────────────────────
    @classmethod
    def encrypt_aesgcm(cls, data: bytes, password: str) -> bytes:
        salt = secrets.token_bytes(16)
        key, _ = cls.derive_key_pbkdf2(password, salt=salt, length=32)
        nonce = secrets.token_bytes(12)
        aesgcm = AESGCM(key)
        ciphertext = aesgcm.encrypt(nonce, data, None)
        # التنسيق: [salt 16B][nonce 12B][ciphertext]
        return salt + nonce + ciphertext

    @classmethod
    def decrypt_aesgcm(cls, data: bytes, password: str) -> bytes:
        salt = data[:16]
        nonce = data[16:28]
        ciphertext = data[28:]
        key, _ = cls.derive_key_pbkdf2(password, salt=salt, length=32)
        aesgcm = AESGCM(key)
        return aesgcm.decrypt(nonce, ciphertext, None)

    # ──────────────────────────────────────────────
    # ChaCha20-Poly1305
    # ──────────────────────────────────────────────
    @classmethod
    def encrypt_chacha20(cls, data: bytes, password: str) -> bytes:
        salt = secrets.token_bytes(16)
        key, _ = cls.derive_key_scrypt(password, salt=salt, length=32)
        nonce = secrets.token_bytes(12)
        chacha = ChaCha20Poly1305(key)
        ciphertext = chacha.encrypt(nonce, data, None)
        # التنسيق: [salt 16B][nonce 12B][ciphertext]
        return salt + nonce + ciphertext

    @classmethod
    def decrypt_chacha20(cls, data: bytes, password: str) -> bytes:
        salt = data[:16]
        nonce = data[16:28]
        ciphertext = data[28:]
        key, _ = cls.derive_key_scrypt(password, salt=salt, length=32)
        chacha = ChaCha20Poly1305(key)
        return chacha.decrypt(nonce, ciphertext, None)

    # ──────────────────────────────────────────────
    # RSA-2048 (تشفير مفتاح عام/خاص — للنصوص الصغيرة)
    # ──────────────────────────────────────────────
    @classmethod
    def generate_rsa_keypair(cls) -> Tuple[bytes, bytes]:
        private_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=2048,
            backend=default_backend()
        )
        pub_pem = private_key.public_key().public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo
        )
        priv_pem = private_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption()
        )
        return pub_pem, priv_pem

    @classmethod
    def encrypt_rsa(cls, data: bytes, public_key_pem: bytes) -> bytes:
        pub_key = serialization.load_pem_public_key(public_key_pem, backend=default_backend())
        # RSA-OAEP مع SHA-256
        return pub_key.encrypt(
            data,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None
            )
        )

    @classmethod
    def decrypt_rsa(cls, data: bytes, private_key_pem: bytes) -> bytes:
        priv_key = serialization.load_pem_private_key(private_key_pem, password=None, backend=default_backend())
        return priv_key.decrypt(
            data,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None
            )
        )

    # ──────────────────────────────────────────────
    # الواجهة الموحّدة
    # ──────────────────────────────────────────────
    ALGORITHMS = {
        'fernet':  (encrypt_fernet.__func__,  decrypt_fernet.__func__,  'Fernet AES-128-CBC'),
        'aesgcm':  (encrypt_aesgcm.__func__,  decrypt_aesgcm.__func__,  'AES-256-GCM'),
        'chacha20':(encrypt_chacha20.__func__, decrypt_chacha20.__func__,'ChaCha20-Poly1305'),
    }

    @classmethod
    def encrypt_data(cls, data: bytes, password: str, algorithm: str = 'fernet') -> bytes:
        try:
            enc_fn, _, _ = cls.ALGORITHMS.get(algorithm, cls.ALGORITHMS['fernet'])
            return enc_fn(cls, data, password)
        except Exception as e:
            logger.error(f"Encryption error ({algorithm}): {e}")
            raise ValueError("فشلت عملية التشفير.")

    @classmethod
    def decrypt_data(cls, data: bytes, password: str, algorithm: str = 'fernet') -> bytes:
        try:
            _, dec_fn, _ = cls.ALGORITHMS.get(algorithm, cls.ALGORITHMS['fernet'])
            return dec_fn(cls, data, password)
        except Exception as e:
            logger.error(f"Decryption error ({algorithm}): {e}")
            raise ValueError("كلمة المرور خاطئة أو البيانات تالفة.")


# ══════════════════════════════════════════════════════════
#  HTML TEMPLATE
# ══════════════════════════════════════════════════════════
HTML_TEMPLATE = """
<!DOCTYPE html>
<html lang="ar" dir="rtl">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>نظام التشفير الآمن</title>
    <link href="https://fonts.googleapis.com/css2?family=IBM+Plex+Sans+Arabic:wght@300;400;500;600&display=swap" rel="stylesheet">
    <style>
        *, *::before, *::after { box-sizing: border-box; margin: 0; padding: 0; }

        :root {
            --ink: #0d0d0d;
            --ink-muted: #5a5a5a;
            --ink-faint: #a0a0a0;
            --surface: #f5f4f0;
            --card: #ffffff;
            --accent: #1a1a2e;
            --accent-2: #c8a96e;
            --border: #e0ddd6;
            --border-focus: #1a1a2e;
            --success: #1a6b3c;
            --success-bg: #edf7f1;
            --error: #8b1a1a;
            --error-bg: #fdf0f0;
            --radius: 4px;
            --radius-lg: 8px;
        }

        body {
            font-family: 'IBM Plex Sans Arabic', sans-serif;
            background: var(--surface);
            color: var(--ink);
            min-height: 100vh;
            display: flex;
            flex-direction: column;
        }

        header {
            background: var(--accent);
            color: #f5f4f0;
            padding: 1.25rem 2.5rem;
            display: flex;
            align-items: center;
            justify-content: space-between;
            border-bottom: 3px solid var(--accent-2);
        }

        .header-brand { display: flex; align-items: center; gap: 12px; }

        .header-icon {
            width: 36px; height: 36px;
            background: var(--accent-2);
            border-radius: var(--radius);
            display: flex; align-items: center; justify-content: center;
        }
        .header-icon svg { width: 18px; height: 18px; }

        .brand-name { font-size: 1.1rem; font-weight: 600; letter-spacing: .02em; color: #f5f4f0; }
        .brand-sub  { font-size: .7rem; color: var(--accent-2); letter-spacing: .08em; text-transform: uppercase; margin-top: 1px; }

        .header-badges { display: flex; gap: 6px; flex-wrap: wrap; justify-content: flex-end; }
        .header-badge {
            font-size: .65rem; color: var(--accent-2);
            border: 1px solid var(--accent-2);
            padding: 2px 8px; border-radius: 2px; letter-spacing: .06em;
        }

        main { flex: 1; max-width: 860px; width: 100%; margin: 2.5rem auto; padding: 0 1.5rem; }

        .flash-wrap { margin-bottom: 1.5rem; }
        .alert { padding: .85rem 1.1rem; border-radius: var(--radius); font-size: .9rem; font-weight: 500; border-right: 3px solid; }
        .alert-success { background: var(--success-bg); color: var(--success); border-color: var(--success); }
        .alert-error   { background: var(--error-bg);   color: var(--error);   border-color: var(--error);   }

        /* ── Main category tabs (صور / ملفات / صوتيات / فيديوهات / نصوص) ── */
        .tabs-wrap { background: var(--card); border: 1px solid var(--border); border-radius: var(--radius-lg); overflow: hidden; }

        .tabs-nav {
            display: flex; flex-wrap: wrap;
            border-bottom: 1px solid var(--border);
            background: #f9f8f5;
        }

        .tab-btn {
            flex: 1; min-width: 100px;
            padding: .85rem 1rem;
            border: none; background: none; cursor: pointer;
            font-family: inherit; font-size: .85rem; font-weight: 500;
            color: var(--ink-muted);
            transition: all .2s;
            border-bottom: 2px solid transparent;
            display: flex; align-items: center; justify-content: center; gap: 7px;
        }
        .tab-btn svg { width: 15px; height: 15px; flex-shrink: 0; }
        .tab-btn.active { color: var(--accent); background: var(--card); border-bottom-color: var(--accent-2); }
        .tab-btn:hover:not(.active) { color: var(--ink); background: #f1f0ec; }

        .panel { display: none; padding: 2rem; }
        .panel.active { display: block; }

        /* ── Operation sub-tabs (تشفير / فك تشفير) ── */
        .op-tabs { display: flex; border: 1px solid var(--border); border-radius: var(--radius); overflow: hidden; margin-bottom: 1.75rem; }
        .op-btn {
            flex: 1; padding: .6rem; border: none; background: #f9f8f5;
            font-family: inherit; font-size: .82rem; font-weight: 600;
            color: var(--ink-muted); cursor: pointer; transition: all .15s;
            display: flex; align-items: center; justify-content: center; gap: 6px;
        }
        .op-btn svg { width: 13px; height: 13px; }
        .op-btn.active { background: var(--accent); color: #f5f4f0; }
        .op-btn:hover:not(.active) { background: #ece9e3; color: var(--ink); }

        .op-panel { display: none; }
        .op-panel.active { display: block; }

        .section-label {
            font-size: .7rem; font-weight: 600; letter-spacing: .1em;
            text-transform: uppercase; color: var(--ink-faint);
            margin-bottom: 1.25rem;
            display: flex; align-items: center; gap: 8px;
        }
        .section-label::after { content: ''; flex: 1; height: 1px; background: var(--border); }

        .form-group { margin-bottom: 1.1rem; }

        label { display: block; font-size: .82rem; font-weight: 500; color: var(--ink-muted); margin-bottom: .4rem; }

        input[type="text"],
        input[type="password"],
        textarea,
        select {
            width: 100%; padding: .65rem .9rem;
            border: 1px solid var(--border); border-radius: var(--radius);
            font-family: inherit; font-size: .92rem; color: var(--ink);
            background: var(--surface); transition: border-color .15s; outline: none;
        }
        input:focus, textarea:focus, select:focus { border-color: var(--border-focus); background: #fff; }
        textarea { resize: vertical; min-height: 90px; }
        select { cursor: pointer; }

        .algo-row {
            display: flex; gap: 10px; align-items: flex-end;
            margin-bottom: 1.1rem;
        }
        .algo-row .form-group { flex: 1; margin-bottom: 0; }

        .algo-badge {
            font-size: .68rem; background: var(--accent);
            color: var(--accent-2); padding: 2px 8px;
            border-radius: var(--radius); letter-spacing: .05em;
            white-space: nowrap; margin-bottom: 2px;
        }

        .file-drop {
            border: 1.5px dashed var(--border);
            border-radius: var(--radius); padding: 1.5rem;
            text-align: center; cursor: pointer;
            transition: all .15s; background: var(--surface);
            position: relative;
        }
        .file-drop:hover { border-color: var(--accent); background: #f0efe9; }
        .file-drop input[type="file"] { position: absolute; inset: 0; opacity: 0; cursor: pointer; width: 100%; height: 100%; }
        .file-drop-icon { color: var(--ink-faint); margin-bottom: 6px; }
        .file-drop-icon svg { width: 22px; height: 22px; }
        .file-drop-text { font-size: .85rem; color: var(--ink-muted); }
        .file-drop-hint { font-size: .75rem; color: var(--ink-faint); margin-top: 3px; }

        .btn-row { display: flex; gap: 10px; margin-top: 1rem; }

        .btn {
            flex: 1; padding: .7rem 1.2rem;
            border: none; border-radius: var(--radius);
            font-family: inherit; font-size: .88rem; font-weight: 600;
            cursor: pointer; transition: all .15s;
            display: flex; align-items: center; justify-content: center; gap: 7px;
            letter-spacing: .02em;
        }
        .btn svg { width: 14px; height: 14px; }
        .btn-primary   { background: var(--accent); color: #f5f4f0; }
        .btn-primary:hover { background: #0d0d20; transform: translateY(-1px); }
        .btn-secondary { background: transparent; color: var(--accent); border: 1.5px solid var(--accent); }
        .btn-secondary:hover { background: var(--accent); color: #f5f4f0; }

        .result-wrap { margin-top: 1.5rem; border: 1px solid var(--border); border-radius: var(--radius); overflow: hidden; }
        .result-header {
            background: #f9f8f5; padding: .6rem 1rem;
            font-size: .75rem; font-weight: 600; color: var(--ink-muted);
            letter-spacing: .06em; text-transform: uppercase;
            border-bottom: 1px solid var(--border);
            display: flex; align-items: center; justify-content: space-between;
        }
        .copy-btn {
            background: none; border: 1px solid var(--border);
            border-radius: var(--radius); padding: 2px 10px;
            font-family: inherit; font-size: .72rem; color: var(--ink-muted);
            cursor: pointer; transition: all .15s;
        }
        .copy-btn:hover { border-color: var(--accent); color: var(--accent); }
        .result-body {
            padding: 1rem; background: var(--card);
            font-family: 'Courier New', monospace; font-size: .82rem;
            color: var(--ink); word-break: break-all; white-space: pre-wrap;
            line-height: 1.6; max-height: 200px; overflow-y: auto;
        }

        .rsa-key-box {
            background: #f9f8f5; border: 1px solid var(--border);
            border-radius: var(--radius); padding: 1rem;
            margin-top: 1rem;
        }
        .rsa-key-box label { margin-bottom: .3rem; }
        .rsa-key-box textarea { font-family: 'Courier New', monospace; font-size: .75rem; min-height: 110px; background: #fff; }
        .rsa-key-box .key-actions { display: flex; gap: 8px; margin-top: .5rem; }
        .key-btn {
            padding: .4rem .85rem; border: 1px solid var(--border);
            border-radius: var(--radius); background: var(--card);
            font-family: inherit; font-size: .75rem; cursor: pointer;
            color: var(--ink-muted); transition: all .15s;
        }
        .key-btn:hover { border-color: var(--accent); color: var(--accent); }

        footer {
            text-align: center; padding: 1.5rem;
            color: var(--ink-faint); font-size: .78rem;
            border-top: 1px solid var(--border); background: var(--card);
        }
        .footer-inner { display: flex; align-items: center; justify-content: center; gap: 16px; flex-wrap: wrap; }
        .footer-dot { width: 3px; height: 3px; border-radius: 50%; background: var(--border); }
    </style>
</head>
<body>

<header>
    <div class="header-brand">
        <div class="header-icon">
            <svg viewBox="0 0 24 24" fill="none" stroke="#0d0d0d" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round">
                <rect x="3" y="11" width="18" height="11" rx="2"/>
                <path d="M7 11V7a5 5 0 0 1 10 0v4"/>
            </svg>
        </div>
        <div>
            <div class="brand-name">نظام التشفير الآمن</div>
            <div class="brand-sub">Secure Encryption System</div>
        </div>
    </div>
    <div class="header-badges">
        <span class="header-badge">Fernet</span>
        <span class="header-badge">AES-256-GCM</span>
        <span class="header-badge">ChaCha20</span>
        <span class="header-badge">RSA-2048</span>
    </div>
</header>

<main>
    <div class="flash-wrap">
        {% with messages = get_flashed_messages(with_categories=true) %}
            {% if messages %}
                {% for category, message in messages %}
                    <div class="alert alert-{{ category }}">{{ message }}</div>
                {% endfor %}
            {% endif %}
        {% endwith %}
    </div>

    <div class="tabs-wrap">
        <!-- ══ تبويبات الفئات ══ -->
        <div class="tabs-nav">
            <button class="tab-btn active" onclick="openTab(event,'tab-images')">
                <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="3" width="18" height="18" rx="2"/><circle cx="8.5" cy="8.5" r="1.5"/><polyline points="21 15 16 10 5 21"/></svg>
                الصور
            </button>
            <button class="tab-btn" onclick="openTab(event,'tab-files')">
                <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M13 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V9z"/><polyline points="13 2 13 9 20 9"/></svg>
                الملفات
            </button>
            <button class="tab-btn" onclick="openTab(event,'tab-audio')">
                <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M9 18V5l12-2v13"/><circle cx="6" cy="18" r="3"/><circle cx="18" cy="16" r="3"/></svg>
                الصوتيات
            </button>
            <button class="tab-btn" onclick="openTab(event,'tab-video')">
                <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polygon points="23 7 16 12 23 17 23 7"/><rect x="1" y="5" width="15" height="14" rx="2"/></svg>
                الفيديوهات
            </button>
            <button class="tab-btn" onclick="openTab(event,'tab-text')">
                <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><line x1="17" y1="10" x2="3" y2="10"/><line x1="21" y1="6" x2="3" y2="6"/><line x1="21" y1="14" x2="3" y2="14"/><line x1="17" y1="18" x2="3" y2="18"/></svg>
                النصوص
            </button>
        </div>

        <!-- ══════════════ الصور ══════════════ -->
        <div id="tab-images" class="panel active">
            {{ file_panel('images', '/process/file/encrypt', '/process/file/decrypt',
                          'اختر ملف صورة', 'PNG · JPG · WEBP · GIF · BMP', 16) }}
        </div>

        <!-- ══════════════ الملفات ══════════════ -->
        <div id="tab-files" class="panel">
            {{ file_panel('files', '/process/file/encrypt', '/process/file/decrypt',
                          'اختر أي ملف', 'PDF · ZIP · DOCX · XLSX…', 16) }}
        </div>

        <!-- ══════════════ الصوتيات ══════════════ -->
        <div id="tab-audio" class="panel">
            {{ file_panel('audio', '/process/file/encrypt', '/process/file/decrypt',
                          'اختر ملف صوت', 'MP3 · WAV · OGG · FLAC · AAC', 64) }}
        </div>

        <!-- ══════════════ الفيديوهات ══════════════ -->
        <div id="tab-video" class="panel">
            {{ file_panel('video', '/process/file/encrypt', '/process/file/decrypt',
                          'اختر ملف فيديو', 'MP4 · MKV · AVI · MOV · WEBM', 64) }}
        </div>

        <!-- ══════════════ النصوص ══════════════ -->
        <div id="tab-text" class="panel">
            <div class="op-tabs">
                <button class="op-btn active" onclick="openOp(event,'text-enc-panel','text-tabs')">
                    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="11" width="18" height="11" rx="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg>
                    تشفير
                </button>
                <button class="op-btn" onclick="openOp(event,'text-dec-panel','text-tabs')">
                    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="11" width="18" height="11" rx="2"/><path d="M7 11V7a5 5 0 0 1 9.9-1"/></svg>
                    فك التشفير
                </button>
                <button class="op-btn" onclick="openOp(event,'text-rsa-panel','text-tabs')">
                    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 2l-2 2m-7.61 7.61a5.5 5.5 0 1 1-7.778 7.778 5.5 5.5 0 0 1 7.777-7.777zm0 0L15.5 7.5m0 0l3 3L22 7l-3-3m-3.5 3.5L19 4"/></svg>
                    RSA (مفاتيح)
                </button>
            </div>

            <!-- تشفير النص -->
            <div id="text-enc-panel" class="op-panel active">
                <div class="section-label">تشفير نص</div>
                <form action="/process/text/encrypt" method="POST">
                    <div class="form-group">
                        <label>النص</label>
                        <textarea name="text_content" placeholder="اكتب النص هنا..." required></textarea>
                    </div>
                    <div class="form-group">
                        <label>كلمة المرور</label>
                        <input type="password" name="text_pass" placeholder="8 رموز على الأقل" required minlength="8">
                    </div>
                    <div class="form-group">
                        <label>خوارزمية التشفير</label>
                        <select name="algorithm">
                            <option value="fernet">Fernet — AES-128-CBC (افتراضي)</option>
                            <option value="aesgcm">AES-256-GCM (أقوى)</option>
                            <option value="chacha20">ChaCha20-Poly1305 (سريع)</option>
                        </select>
                    </div>
                    <div class="btn-row">
                        <button type="submit" class="btn btn-primary">
                            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="11" width="18" height="11" rx="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg>
                            تشفير النص
                        </button>
                    </div>
                </form>
                {% if text_result and op == 'encrypt' %}
                <div class="result-wrap">
                    <div class="result-header"><span>النتيجة المشفرة</span><button class="copy-btn" onclick="copyResult('enc-result')">نسخ</button></div>
                    <div class="result-body" id="enc-result">{{ text_result }}</div>
                </div>
                {% endif %}
            </div>

            <!-- فك تشفير النص -->
            <div id="text-dec-panel" class="op-panel">
                <div class="section-label">فك تشفير نص</div>
                <form action="/process/text/decrypt" method="POST">
                    <div class="form-group">
                        <label>النص المشفر (Base64)</label>
                        <textarea name="text_content" placeholder="الصق النص المشفر هنا..." required></textarea>
                    </div>
                    <div class="form-group">
                        <label>كلمة المرور</label>
                        <input type="password" name="text_pass" placeholder="أدخل كلمة المرور" required>
                    </div>
                    <div class="form-group">
                        <label>خوارزمية التشفير المستخدمة</label>
                        <select name="algorithm">
                            <option value="fernet">Fernet — AES-128-CBC</option>
                            <option value="aesgcm">AES-256-GCM</option>
                            <option value="chacha20">ChaCha20-Poly1305</option>
                        </select>
                    </div>
                    <div class="btn-row">
                        <button type="submit" class="btn btn-secondary">
                            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="11" width="18" height="11" rx="2"/><path d="M7 11V7a5 5 0 0 1 9.9-1"/></svg>
                            فك التشفير
                        </button>
                    </div>
                </form>
                {% if text_result and op == 'decrypt' %}
                <div class="result-wrap">
                    <div class="result-header"><span>النص الأصلي</span><button class="copy-btn" onclick="copyResult('dec-result')">نسخ</button></div>
                    <div class="result-body" id="dec-result">{{ text_result }}</div>
                </div>
                {% endif %}
            </div>

            <!-- RSA -->
            <div id="text-rsa-panel" class="op-panel">
                <div class="section-label">تشفير RSA-2048 بمفتاح عام/خاص</div>
                <p style="font-size:.83rem;color:var(--ink-muted);margin-bottom:1rem;line-height:1.6;">
                    RSA مناسب للنصوص الصغيرة (أقل من 190 بايت). يُستخدم المفتاح العام للتشفير والمفتاح الخاص لفك التشفير.
                </p>

                <!-- توليد مفاتيح -->
                <div class="rsa-key-box">
                    <label>توليد زوج مفاتيح RSA-2048</label>
                    <div class="key-actions">
                        <button class="key-btn" onclick="generateKeys()">⚙ توليد مفاتيح جديدة</button>
                    </div>
                    <div style="margin-top:.85rem;">
                        <label>المفتاح العام (للتشفير)</label>
                        <textarea id="rsa-pub" readonly placeholder="اضغط زر التوليد..."></textarea>
                        <div class="key-actions"><button class="key-btn" onclick="copyResult('rsa-pub')">نسخ المفتاح العام</button></div>
                    </div>
                    <div style="margin-top:.75rem;">
                        <label>المفتاح الخاص (لفك التشفير)</label>
                        <textarea id="rsa-priv" readonly placeholder="اضغط زر التوليد..."></textarea>
                        <div class="key-actions"><button class="key-btn" onclick="copyResult('rsa-priv')">نسخ المفتاح الخاص</button></div>
                    </div>
                </div>

                <!-- تشفير RSA -->
                <div style="margin-top:1.5rem;">
                    <div class="section-label">تشفير بالمفتاح العام</div>
                    <form action="/process/rsa/encrypt" method="POST">
                        <div class="form-group">
                            <label>النص (أقل من 190 حرف)</label>
                            <textarea name="rsa_text" placeholder="النص المراد تشفيره..." required maxlength="190"></textarea>
                        </div>
                        <div class="form-group">
                            <label>المفتاح العام (PEM)</label>
                            <textarea name="rsa_pub_key" placeholder="الصق المفتاح العام هنا..." required style="font-family:'Courier New',monospace;font-size:.75rem;min-height:100px;"></textarea>
                        </div>
                        <div class="btn-row">
                            <button type="submit" class="btn btn-primary">تشفير RSA</button>
                        </div>
                    </form>
                    {% if text_result and op == 'rsa_encrypt' %}
                    <div class="result-wrap">
                        <div class="result-header"><span>النتيجة المشفرة (Base64)</span><button class="copy-btn" onclick="copyResult('rsa-enc-result')">نسخ</button></div>
                        <div class="result-body" id="rsa-enc-result">{{ text_result }}</div>
                    </div>
                    {% endif %}
                </div>

                <!-- فك تشفير RSA -->
                <div style="margin-top:1.5rem;">
                    <div class="section-label">فك التشفير بالمفتاح الخاص</div>
                    <form action="/process/rsa/decrypt" method="POST">
                        <div class="form-group">
                            <label>النص المشفر (Base64)</label>
                            <textarea name="rsa_cipher" placeholder="الصق النص المشفر..." required></textarea>
                        </div>
                        <div class="form-group">
                            <label>المفتاح الخاص (PEM)</label>
                            <textarea name="rsa_priv_key" placeholder="الصق المفتاح الخاص هنا..." required style="font-family:'Courier New',monospace;font-size:.75rem;min-height:100px;"></textarea>
                        </div>
                        <div class="btn-row">
                            <button type="submit" class="btn btn-secondary">فك تشفير RSA</button>
                        </div>
                    </form>
                    {% if text_result and op == 'rsa_decrypt' %}
                    <div class="result-wrap">
                        <div class="result-header"><span>النص الأصلي</span><button class="copy-btn" onclick="copyResult('rsa-dec-result')">نسخ</button></div>
                        <div class="result-body" id="rsa-dec-result">{{ text_result }}</div>
                    </div>
                    {% endif %}
                </div>
            </div>
        </div><!-- /tab-text -->
    </div><!-- /tabs-wrap -->
</main>

<footer>
    <div class="footer-inner">
        <span>Fernet · AES-256-GCM · ChaCha20-Poly1305 · RSA-2048</span>
        <div class="footer-dot"></div>
        <span>PBKDF2-SHA256 · Scrypt</span>
        <div class="footer-dot"></div>
        <span>التشفير يتم محلياً على الخادم</span>
        <div class="footer-dot"></div>
        <span>2026</span>
    </div>
</footer>

<script>
// ── Tab switching ──
function openTab(evt, id) {
    document.querySelectorAll('.panel').forEach(p => { p.style.display='none'; p.classList.remove('active'); });
    document.querySelectorAll('.tab-btn').forEach(b => b.classList.remove('active'));
    const panel = document.getElementById(id);
    panel.style.display = 'block'; panel.classList.add('active');
    evt.currentTarget.classList.add('active');
}

// ── Op sub-tab switching ──
function openOp(evt, id, group) {
    const parent = document.getElementById(group) ||
                   evt.currentTarget.closest('.panel');
    parent.querySelectorAll('.op-panel').forEach(p => p.classList.remove('active'));
    parent.querySelectorAll('.op-btn').forEach(b => b.classList.remove('active'));
    document.getElementById(id).classList.add('active');
    evt.currentTarget.classList.add('active');
}

// ── Copy helper ──
function copyResult(id) {
    const el = document.getElementById(id);
    if (!el) return;
    navigator.clipboard.writeText(el.value || el.innerText).then(() => {
        const btns = document.querySelectorAll('.copy-btn, .key-btn');
        btns.forEach(b => { if (b.onclick && b.onclick.toString().includes(id)) { const t = b.textContent; b.textContent='✓ تم'; setTimeout(()=>b.textContent=t,2000); }});
    });
}

// ── File drop labels ──
document.querySelectorAll('.file-drop').forEach(drop => {
    drop.querySelector('input').addEventListener('change', function() {
        if (this.files[0]) drop.querySelector('.file-drop-text').textContent = this.files[0].name;
    });
});

// ── RSA key generation (via server) ──
function generateKeys() {
    fetch('/api/rsa/generate')
        .then(r => r.json())
        .then(d => {
            document.getElementById('rsa-pub').value = d.public_key;
            document.getElementById('rsa-priv').value = d.private_key;
        })
        .catch(() => alert('فشل توليد المفاتيح'));
}

// ── On page load: restore active tab from URL hash ──
(function() {
    const hash = location.hash.replace('#','');
    if (hash) {
        const btn = document.querySelector(`[onclick*="${hash}"]`);
        if (btn) btn.click();
    }
})();
</script>
</body>
</html>
"""

# ── Jinja2 macro helper ──────────────────────────────────────────────────────
from jinja2 import Environment

_jinja_env = Environment()

FILE_PANEL_MACRO = """
{% macro file_panel(tab_id, enc_url, dec_url, label, hint, max_mb) %}
<div>
    <!-- op sub-tabs -->
    <div class="op-tabs" id="{{ tab_id }}-tabs">
        <button class="op-btn active" onclick="openOp(event,'{{ tab_id }}-enc','{{ tab_id }}-panel-wrap')">
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="11" width="18" height="11" rx="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg>
            تشفير
        </button>
        <button class="op-btn" onclick="openOp(event,'{{ tab_id }}-dec','{{ tab_id }}-panel-wrap')">
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="11" width="18" height="11" rx="2"/><path d="M7 11V7a5 5 0 0 1 9.9-1"/></svg>
            فك التشفير
        </button>
    </div>

    <div id="{{ tab_id }}-panel-wrap">
        <!-- Encrypt -->
        <div id="{{ tab_id }}-enc" class="op-panel active">
            <div class="section-label">تشفير {{ label }}</div>
            <form action="{{ enc_url }}" method="POST" enctype="multipart/form-data">
                <input type="hidden" name="tab_id" value="{{ tab_id }}">
                <div class="form-group">
                    <label>{{ label }}</label>
                    <div class="file-drop">
                        <input type="file" name="file_data" required>
                        <div class="file-drop-icon">
                            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><polyline points="16 16 12 12 8 16"/><line x1="12" y1="12" x2="12" y2="21"/><path d="M20.39 18.39A5 5 0 0 0 18 9h-1.26A8 8 0 1 0 3 16.3"/></svg>
                        </div>
                        <div class="file-drop-text">اسحب الملف أو انقر للاختيار</div>
                        <div class="file-drop-hint">{{ hint }} · الحد الأقصى {{ max_mb }} MB</div>
                    </div>
                </div>
                <div class="form-group">
                    <label>كلمة المرور</label>
                    <input type="password" name="file_pass" placeholder="8 رموز على الأقل" required minlength="8">
                </div>
                <div class="form-group">
                    <label>خوارزمية التشفير</label>
                    <select name="algorithm">
                        <option value="fernet">Fernet — AES-128-CBC (افتراضي)</option>
                        <option value="aesgcm">AES-256-GCM (أقوى)</option>
                        <option value="chacha20">ChaCha20-Poly1305 (سريع للملفات الكبيرة)</option>
                    </select>
                </div>
                <div class="btn-row">
                    <button type="submit" class="btn btn-primary">
                        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="11" width="18" height="11" rx="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg>
                        تشفير وتحميل
                    </button>
                </div>
            </form>
        </div>

        <!-- Decrypt -->
        <div id="{{ tab_id }}-dec" class="op-panel">
            <div class="section-label">فك تشفير {{ label }}</div>
            <form action="{{ dec_url }}" method="POST" enctype="multipart/form-data">
                <div class="form-group">
                    <label>اختر الملف المشفر (.enc)</label>
                    <div class="file-drop">
                        <input type="file" name="file_data" required>
                        <div class="file-drop-icon">
                            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><polyline points="16 16 12 12 8 16"/><line x1="12" y1="12" x2="12" y2="21"/><path d="M20.39 18.39A5 5 0 0 0 18 9h-1.26A8 8 0 1 0 3 16.3"/></svg>
                        </div>
                        <div class="file-drop-text">اسحب الملف المشفر أو انقر للاختيار</div>
                        <div class="file-drop-hint">ملفات .enc فقط</div>
                    </div>
                </div>
                <div class="form-group">
                    <label>كلمة المرور</label>
                    <input type="password" name="file_pass" placeholder="أدخل كلمة المرور" required>
                </div>
                <div class="form-group">
                    <label>خوارزمية التشفير المستخدمة عند التشفير</label>
                    <select name="algorithm">
                        <option value="fernet">Fernet — AES-128-CBC</option>
                        <option value="aesgcm">AES-256-GCM</option>
                        <option value="chacha20">ChaCha20-Poly1305</option>
                    </select>
                </div>
                <div class="btn-row">
                    <button type="submit" class="btn btn-secondary">
                        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="11" width="18" height="11" rx="2"/><path d="M7 11V7a5 5 0 0 1 9.9-1"/><line x1="12" y1="16" x2="12" y2="16.01"/></svg>
                        فك التشفير وتحميل
                    </button>
                </div>
            </form>
        </div>
    </div>
</div>
{% endmacro %}
"""

# دمج الـ macro مع القالب الرئيسي
HTML_TEMPLATE = FILE_PANEL_MACRO + HTML_TEMPLATE


# ══════════════════════════════════════════════════════════
#  ROUTES
# ══════════════════════════════════════════════════════════

@app.route("/")
def home():
    return render_template_string(HTML_TEMPLATE)


@app.route("/process/file/encrypt", methods=["POST"])
def file_encrypt_handler():
    try:
        uploaded_file = request.files.get("file_data")
        password = request.form.get("file_pass")
        algorithm = request.form.get("algorithm", "fernet")

        if not uploaded_file or not uploaded_file.filename:
            flash("يرجى اختيار ملف صالح!", "error")
            return redirect(url_for("home"))

        file_bytes = uploaded_file.read()
        encrypted_data = CryptoEngine.encrypt_data(file_bytes, password, algorithm)

        temp_dir = tempfile.gettempdir()
        temp_file_path = os.path.join(temp_dir, f"{uploaded_file.filename}.enc")

        with open(temp_file_path, "wb") as f:
            f.write(encrypted_data)

        logger.info(f"File encrypted [{algorithm}]: {uploaded_file.filename}")
        return send_file(temp_file_path, as_attachment=True, download_name=f"{uploaded_file.filename}.enc")

    except Exception as e:
        flash(f"فشل التشفير: {str(e)}", "error")
        return redirect(url_for("home"))


@app.route("/process/file/decrypt", methods=["POST"])
def file_decrypt_handler():
    try:
        uploaded_file = request.files.get("file_data")
        password = request.form.get("file_pass")
        algorithm = request.form.get("algorithm", "fernet")

        if not uploaded_file or not uploaded_file.filename:
            flash("يرجى اختيار ملف مشفر!", "error")
            return redirect(url_for("home"))

        encrypted_bytes = uploaded_file.read()
        decrypted_data = CryptoEngine.decrypt_data(encrypted_bytes, password, algorithm)

        original_name = uploaded_file.filename.replace(".enc", "")
        temp_dir = tempfile.gettempdir()
        temp_file_path = os.path.join(temp_dir, f"dec_{original_name}")

        with open(temp_file_path, "wb") as f:
            f.write(decrypted_data)

        logger.info(f"File decrypted [{algorithm}]: {original_name}")
        return send_file(temp_file_path, as_attachment=True, download_name=original_name)

    except Exception as e:
        flash(f"خطأ: {str(e)}", "error")
        return redirect(url_for("home"))


@app.route("/process/text/encrypt", methods=["POST"])
def text_encrypt_handler():
    try:
        text = request.form.get("text_content")
        password = request.form.get("text_pass")
        algorithm = request.form.get("algorithm", "fernet")

        if not text:
            flash("النص فارغ!", "error")
            return redirect(url_for("home"))

        encrypted_bytes = CryptoEngine.encrypt_data(text.encode(), password, algorithm)
        result_encoded = base64.b64encode(encrypted_bytes).decode()

        return render_template_string(HTML_TEMPLATE, text_result=result_encoded, op='encrypt')

    except Exception as e:
        flash(f"حدث خطأ: {str(e)}", "error")
        return redirect(url_for("home"))


@app.route("/process/text/decrypt", methods=["POST"])
def text_decrypt_handler():
    try:
        encoded_text = request.form.get("text_content")
        password = request.form.get("text_pass")
        algorithm = request.form.get("algorithm", "fernet")

        if not encoded_text:
            flash("لا يوجد نص لفك تشفيره!", "error")
            return redirect(url_for("home"))

        encrypted_bytes = base64.b64decode(encoded_text)
        decrypted_bytes = CryptoEngine.decrypt_data(encrypted_bytes, password, algorithm)

        return render_template_string(HTML_TEMPLATE, text_result=decrypted_bytes.decode(), op='decrypt')

    except Exception as e:
        flash(f"خطأ فك تشفير: {str(e)}", "error")
        return redirect(url_for("home"))


# ── RSA routes ──────────────────────────────────────────────────────────────

@app.route("/api/rsa/generate")
def rsa_generate():
    from flask import jsonify
    pub, priv = CryptoEngine.generate_rsa_keypair()
    return jsonify({"public_key": pub.decode(), "private_key": priv.decode()})


@app.route("/process/rsa/encrypt", methods=["POST"])
def rsa_encrypt_handler():
    try:
        text = request.form.get("rsa_text", "")
        pub_key_pem = request.form.get("rsa_pub_key", "").encode()

        if not text or not pub_key_pem:
            flash("يرجى إدخال النص والمفتاح العام!", "error")
            return redirect(url_for("home"))

        encrypted = CryptoEngine.encrypt_rsa(text.encode(), pub_key_pem)
        result = base64.b64encode(encrypted).decode()
        return render_template_string(HTML_TEMPLATE, text_result=result, op='rsa_encrypt')

    except Exception as e:
        flash(f"خطأ RSA تشفير: {str(e)}", "error")
        return redirect(url_for("home"))


@app.route("/process/rsa/decrypt", methods=["POST"])
def rsa_decrypt_handler():
    try:
        cipher_b64 = request.form.get("rsa_cipher", "")
        priv_key_pem = request.form.get("rsa_priv_key", "").encode()

        if not cipher_b64 or not priv_key_pem:
            flash("يرجى إدخال النص المشفر والمفتاح الخاص!", "error")
            return redirect(url_for("home"))

        encrypted = base64.b64decode(cipher_b64)
        decrypted = CryptoEngine.decrypt_rsa(encrypted, priv_key_pem)
        return render_template_string(HTML_TEMPLATE, text_result=decrypted.decode(), op='rsa_decrypt')

    except Exception as e:
        flash(f"خطأ RSA فك تشفير: {str(e)}", "error")
        return redirect(url_for("home"))


# ── Cleanup ──────────────────────────────────────────────────────────────────

def perform_cleanup():
    logger.info("Starting system cleanup...")
    temp_pattern = os.path.join(tempfile.gettempdir(), "*.enc")
    files = glob.glob(temp_pattern)
    for f in files:
        try:
            os.remove(f)
            logger.info(f"Removed temp file: {f}")
        except OSError:
            pass


atexit.register(perform_cleanup)


if __name__ == "__main__":
    print(f"Server started at http://{AppConfig.HOST}:{AppConfig.PORT}")
    app.run(host=AppConfig.HOST, port=AppConfig.PORT, debug=AppConfig.DEBUG)