# auth.py
import json
import base64
import hashlib
from datetime import datetime
from Crypto.PublicKey import RSA
from Crypto.Cipher import AES
from Crypto.Protocol.KDF import PBKDF2
from Crypto.Util.Padding import unpad
from Crypto.Hash import SHA256

def load_private_key(username, master_password):
    folder = username.lower()
    filepath = f"{folder}/{username.lower()}_private.pem"
    try:
        with open(filepath, "r") as f:
            data = json.load(f)
    except FileNotFoundError:
        print(f"[-] {filepath} not found. Run keygen.py first.")
        return None

    # Flaw 7 Fix: check key expiry
    expires_at = data.get("expires_at")
    if expires_at and datetime.fromisoformat(expires_at) < datetime.now():
        print(f"[-] {username}'s key has expired. Please regenerate keys in Key Setup.")
        return None

    encrypted_private_key = base64.b64decode(data["encrypted_private_key"])
    salt = base64.b64decode(data["salt"])
    iv = base64.b64decode(data["iv"])
    iterations = data["iterations"]

    derived_key = PBKDF2(
        master_password.encode(),
        salt,
        dkLen=32,
        count=iterations,
        prf=lambda p, s: __import__('hmac').new(p, s, SHA256).digest()
    )

    try:
        cipher = AES.new(derived_key, AES.MODE_CBC, iv)
        decrypted = unpad(cipher.decrypt(encrypted_private_key), AES.block_size)
        print(f"[+] {username}'s private key unlocked successfully.")
        return RSA.import_key(decrypted)
    except Exception:
        print(f"[-] Wrong password for {username}. Access denied.")
        return None

def load_public_key(username):
    folder = username.lower()
    filepath = f"{folder}/{username.lower()}_public.pem"
    fingerprint_path = f"{folder}/{username.lower()}_fingerprint.txt"

    try:
        with open(filepath, "rb") as f:
            public_key_bytes = f.read()
    except FileNotFoundError:
        print(f"[-] {filepath} not found. Run keygen.py first.")
        return None

    try:
        with open(fingerprint_path, "r") as f:
            stored_fingerprint = f.read().strip()

        actual_fingerprint = hashlib.sha256(public_key_bytes).hexdigest()

        if actual_fingerprint != stored_fingerprint:
            print(f"[-] WARNING: {username}'s public key fingerprint mismatch!")
            print(f"[-] Key may have been tampered with. Aborting.")
            return None

        print(f"[+] {username}'s public key fingerprint verified.")

    except FileNotFoundError:
        print(f"[!] Warning: No fingerprint found for {username}. Consider regenerating keys.")

    return RSA.import_key(public_key_bytes)