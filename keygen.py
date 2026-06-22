# keygen.py
import os
import json
import base64
import hashlib
from datetime import datetime, timedelta
from Crypto.PublicKey import RSA
from Crypto.Cipher import AES
from Crypto.Protocol.KDF import PBKDF2
from Crypto.Util.Padding import pad
from Crypto.Hash import SHA256

def generate_keys(username, master_password):
    print(f"\n[*] Generating RSA 2048-bit key pair for {username}...")

    rsa_key = RSA.generate(2048)
    private_key = rsa_key.export_key()
    public_key = rsa_key.publickey().export_key()
    print(f"[+] RSA key pair generated for {username}.")

    salt = os.urandom(32)
    derived_key = PBKDF2(
        master_password.encode(),
        salt,
        dkLen=32,
        count=310000,
        prf=lambda p, s: __import__('hmac').new(p, s, SHA256).digest()
    )

    iv = os.urandom(16)
    cipher = AES.new(derived_key, AES.MODE_CBC, iv)
    encrypted_private_key = cipher.encrypt(pad(private_key, AES.block_size))
    print(f"[+] Private key encrypted with master password.")

    # Flaw 7 Fix: added created_at and expires_at
    private_key_data = {
        "encrypted_private_key": base64.b64encode(encrypted_private_key).decode(),
        "salt": base64.b64encode(salt).decode(),
        "iv": base64.b64encode(iv).decode(),
        "iterations": 310000,
        "created_at": datetime.now().isoformat(),
        "expires_at": (datetime.now() + timedelta(days=365)).isoformat()
    }

    folder = username.lower()
    os.makedirs(folder, exist_ok=True)

    with open(f"{folder}/{username.lower()}_private.pem", "w") as f:
        json.dump(private_key_data, f, indent=4)

    with open(f"{folder}/{username.lower()}_public.pem", "wb") as f:
        f.write(public_key)

    fingerprint = hashlib.sha256(public_key).hexdigest()
    with open(f"{folder}/{username.lower()}_fingerprint.txt", "w") as f:
        f.write(fingerprint)

    print(f"[+] Keys saved to {folder}/ folder.")
    print(f"[+] Public key fingerprint: {fingerprint[:32]}...")
    print(f"[+] Key expires: {(datetime.now() + timedelta(days=365)).strftime('%Y-%m-%d')}")
    print(f"[✓] Key generation complete for {username}.\n")


if __name__ == "__main__":
    print("=== SecureVault — Key Generation ===\n")

    print("--- Setting up ALICE ---")
    alice_password = input("Set Alice's master password: ")
    generate_keys("alice", alice_password)

    print("--- Setting up BOB ---")
    bob_password = input("Set Bob's master password: ")
    generate_keys("bob", bob_password)

    print("=== Both users are ready. ===")