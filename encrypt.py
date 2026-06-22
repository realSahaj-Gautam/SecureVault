# encrypt.py - AES-GCM replaces AES-CBC+HMAC (Flaw 4 Fix)

import os
import json
import base64
from datetime import datetime, timedelta
from Crypto.Cipher import AES, PKCS1_OAEP
from Crypto.Signature import pkcs1_15
from Crypto.Hash import SHA256
from modules.auth import load_public_key, load_private_key

VAULT_FILE = "vault.json"

def load_vault():
    try:
        with open(VAULT_FILE, "r") as f:
            return json.load(f)
    except FileNotFoundError:
        return {"secrets": {}}

def save_vault(vault):
    with open(VAULT_FILE, "w") as f:
        json.dump(vault, f, indent=4)
    os.chmod(VAULT_FILE, 0o600)  # owner read/write only
    
def encrypt_secret(secret_name, secret_value, alice_password, expiry_days=30):
    print(f"\n[*] Encrypting secret: '{secret_name}' for Bob...")

    bob_public_key = load_public_key("bob")
    alice_private_key = load_private_key("alice", alice_password)

    if not bob_public_key or not alice_private_key:
        print("[-] Could not load keys. Aborting.")
        return False

    aes_key = os.urandom(32)

    # Flaw 4 Fix: AES-GCM encrypts AND authenticates — no separate HMAC needed
    cipher_aes = AES.new(aes_key, AES.MODE_GCM)
    ciphertext, tag = cipher_aes.encrypt_and_digest(secret_value.encode())
    nonce = cipher_aes.nonce
    print("[+] Secret encrypted with AES-256-GCM (authenticated).")

    cipher_rsa = PKCS1_OAEP.new(bob_public_key)
    encrypted_aes_key = cipher_rsa.encrypt(aes_key)
    print("[+] AES key encrypted with Bob's RSA public key.")

    package = ciphertext + encrypted_aes_key + nonce + tag
    hash_obj = SHA256.new(package)
    signature = pkcs1_15.new(alice_private_key).sign(hash_obj)
    print("[+] Package signed with Alice's RSA private key.")

    vault = load_vault()
    existing = vault["secrets"].get(secret_name, {})
    versions = existing.get("versions", [])
    current_version = len(versions) + 1

    entry = {
        "version": current_version,
        "ciphertext": base64.b64encode(ciphertext).decode(),
        "encrypted_aes_key": base64.b64encode(encrypted_aes_key).decode(),
        "nonce": base64.b64encode(nonce).decode(),
        "tag": base64.b64encode(tag).decode(),
        "signature": base64.b64encode(signature).decode(),
        "created_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "expires_at": (datetime.now() + timedelta(days=expiry_days)).strftime("%Y-%m-%d %H:%M:%S"),
        "created_by": "alice",
        "status": "active"
    }

    versions.append(entry)
    vault["secrets"][secret_name] = {"current_version": current_version, "versions": versions}
    save_vault(vault)
    print(f"[✓] Secret '{secret_name}' saved as version {current_version}.")
    print(f"[✓] Expires: {entry['expires_at']}\n")
    return True

def delete_secret(secret_name):
    vault = load_vault()
    if secret_name in vault["secrets"]:
        del vault["secrets"][secret_name]
        save_vault(vault)
        print(f"[✓] Secret '{secret_name}' deleted.")
        return True
    print(f"[-] Secret '{secret_name}' not found.")
    return False

def encrypt_file(secret_name, file_path, alice_password, expiry_days=30):
    print(f"\n[*] Encrypting file: '{file_path}' for Bob...")

    if not os.path.exists(file_path):
        print(f"[-] File not found: {file_path}")
        return False

    file_size = os.path.getsize(file_path)
    file_name = os.path.basename(file_path)
    file_extension = os.path.splitext(file_name)[1]
    print(f"[+] File size: {file_size} bytes, Type: {file_extension}")

    bob_public_key = load_public_key("bob")
    alice_private_key = load_private_key("alice", alice_password)

    if not bob_public_key or not alice_private_key:
        print("[-] Could not load keys. Aborting.")
        return False

    try:
        with open(file_path, "rb") as f:
            file_content = f.read()
    except Exception as e:
        print(f"[-] Error reading file: {e}")
        return False

    aes_key = os.urandom(32)
    cipher_aes = AES.new(aes_key, AES.MODE_GCM)
    ciphertext, tag = cipher_aes.encrypt_and_digest(file_content)
    nonce = cipher_aes.nonce
    print("[+] File encrypted with AES-256-GCM (authenticated).")

    cipher_rsa = PKCS1_OAEP.new(bob_public_key)
    encrypted_aes_key = cipher_rsa.encrypt(aes_key)
    print("[+] AES key encrypted with Bob's RSA public key.")

    package = ciphertext + encrypted_aes_key + nonce + tag
    hash_obj = SHA256.new(package)
    signature = pkcs1_15.new(alice_private_key).sign(hash_obj)
    print("[+] Package signed with Alice's RSA private key.")

    vault = load_vault()
    existing = vault["secrets"].get(secret_name, {})
    versions = existing.get("versions", [])
    current_version = len(versions) + 1

    entry = {
        "version": current_version,
        "type": "file",
        "file_name": file_name,
        "file_extension": file_extension,
        "file_size": file_size,
        "ciphertext": base64.b64encode(ciphertext).decode(),
        "encrypted_aes_key": base64.b64encode(encrypted_aes_key).decode(),
        "nonce": base64.b64encode(nonce).decode(),
        "tag": base64.b64encode(tag).decode(),
        "signature": base64.b64encode(signature).decode(),
        "created_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "expires_at": (datetime.now() + timedelta(days=expiry_days)).strftime("%Y-%m-%d %H:%M:%S"),
        "created_by": "alice",
        "status": "active"
    }

    versions.append(entry)
    vault["secrets"][secret_name] = {"current_version": current_version, "versions": versions}
    save_vault(vault)
    print(f"[✓] File '{file_name}' saved as '{secret_name}' version {current_version}.")
    print(f"[✓] Expires: {entry['expires_at']}\n")
    return True

def list_secrets():
    vault = load_vault()
    secrets = vault.get("secrets", {})
    if not secrets:
        return []
    result = []
    now = datetime.now()
    for name, data in secrets.items():
        versions = data.get("versions", [])
        if versions:
            latest = versions[-1]
            expires = datetime.strptime(latest["expires_at"], "%Y-%m-%d %H:%M:%S")
            status = "expired" if now > expires else "active"
            result.append({
                "name": name,
                "version": data["current_version"],
                "created_at": latest["created_at"],
                "expires_at": latest["expires_at"],
                "type": latest.get("type", "text"),
                "status": status
            })
    return result

def encrypt_secret_for_user(secret_name, secret_value, sender_username, sender_password, recipient_username, expiry_days=30):
    print(f"\n[*] {sender_username} → {recipient_username}: Encrypting '{secret_name}'...")

    from modules.user_management import user_exists
    if not user_exists(recipient_username):
        print(f"[-] Recipient user '{recipient_username}' not found.")
        return False

    recipient_public_key = load_public_key(recipient_username)
    sender_private_key = load_private_key(sender_username, sender_password)

    if not recipient_public_key or not sender_private_key:
        print("[-] Could not load keys. Aborting.")
        return False

    aes_key = os.urandom(32)
    cipher_aes = AES.new(aes_key, AES.MODE_GCM)
    ciphertext, tag = cipher_aes.encrypt_and_digest(secret_value.encode())
    nonce = cipher_aes.nonce
    print("[+] Secret encrypted with AES-256-GCM.")

    cipher_rsa = PKCS1_OAEP.new(recipient_public_key)
    encrypted_aes_key = cipher_rsa.encrypt(aes_key)

    package = ciphertext + encrypted_aes_key + nonce + tag
    hash_obj = SHA256.new(package)
    signature = pkcs1_15.new(sender_private_key).sign(hash_obj)

    vault = load_vault()
    existing = vault["secrets"].get(secret_name, {})
    versions = existing.get("versions", [])
    current_version = len(versions) + 1

    entry = {
        "version": current_version,
        "ciphertext": base64.b64encode(ciphertext).decode(),
        "encrypted_aes_key": base64.b64encode(encrypted_aes_key).decode(),
        "nonce": base64.b64encode(nonce).decode(),
        "tag": base64.b64encode(tag).decode(),
        "signature": base64.b64encode(signature).decode(),
        "created_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "expires_at": (datetime.now() + timedelta(days=expiry_days)).strftime("%Y-%m-%d %H:%M:%S"),
        "created_by": sender_username,
        "recipient": recipient_username,
        "status": "active"
    }

    versions.append(entry)
    vault["secrets"][secret_name] = {"current_version": current_version, "versions": versions}
    save_vault(vault)
    print(f"[✓] Secret '{secret_name}' saved as version {current_version}.")
    print(f"[✓] Expires: {entry['expires_at']}\n")
    return True

def encrypt_file_for_user(secret_name, file_path, sender_username, sender_password, recipient_username, expiry_days=30):
    print(f"\n[*] {sender_username} → {recipient_username}: Encrypting file '{file_path}'...")

    from modules.user_management import user_exists
    if not os.path.exists(file_path):
        print(f"[-] File not found: {file_path}")
        return False

    if not user_exists(recipient_username):
        print(f"[-] Recipient user '{recipient_username}' not found.")
        return False

    file_size = os.path.getsize(file_path)
    file_name = os.path.basename(file_path)
    file_extension = os.path.splitext(file_name)[1]

    recipient_public_key = load_public_key(recipient_username)
    sender_private_key = load_private_key(sender_username, sender_password)

    if not recipient_public_key or not sender_private_key:
        print("[-] Could not load keys. Aborting.")
        return False

    try:
        with open(file_path, "rb") as f:
            file_content = f.read()
    except Exception as e:
        print(f"[-] Error reading file: {e}")
        return False

    aes_key = os.urandom(32)
    cipher_aes = AES.new(aes_key, AES.MODE_GCM)
    ciphertext, tag = cipher_aes.encrypt_and_digest(file_content)
    nonce = cipher_aes.nonce

    cipher_rsa = PKCS1_OAEP.new(recipient_public_key)
    encrypted_aes_key = cipher_rsa.encrypt(aes_key)

    package = ciphertext + encrypted_aes_key + nonce + tag
    hash_obj = SHA256.new(package)
    signature = pkcs1_15.new(sender_private_key).sign(hash_obj)

    vault = load_vault()
    existing = vault["secrets"].get(secret_name, {})
    versions = existing.get("versions", [])
    current_version = len(versions) + 1

    entry = {
        "version": current_version,
        "type": "file",
        "file_name": file_name,
        "file_extension": file_extension,
        "file_size": file_size,
        "ciphertext": base64.b64encode(ciphertext).decode(),
        "encrypted_aes_key": base64.b64encode(encrypted_aes_key).decode(),
        "nonce": base64.b64encode(nonce).decode(),
        "tag": base64.b64encode(tag).decode(),
        "signature": base64.b64encode(signature).decode(),
        "created_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "expires_at": (datetime.now() + timedelta(days=expiry_days)).strftime("%Y-%m-%d %H:%M:%S"),
        "created_by": sender_username,
        "recipient": recipient_username,
        "status": "active"
    }

    versions.append(entry)
    vault["secrets"][secret_name] = {"current_version": current_version, "versions": versions}
    save_vault(vault)
    print(f"[✓] File '{file_name}' saved as '{secret_name}' version {current_version}.")
    print(f"[✓] Expires: {entry['expires_at']}\n")
    return True