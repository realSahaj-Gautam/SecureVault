# decrypt.py - AES-GCM replaces AES-CBC+HMAC (Flaw 4 Fix)

import os
import json
import base64
from datetime import datetime
from Crypto.Cipher import AES, PKCS1_OAEP
from Crypto.Signature import pkcs1_15
from Crypto.Hash import SHA256
from modules.auth import load_private_key, load_public_key

VAULT_FILE = "vault.json"
LOCKOUT_FILE = "lockout.json"
MAX_ATTEMPTS = 3

def check_lockout(username):
    try:
        with open(LOCKOUT_FILE, "r") as f:
            data = json.load(f)
        user_data = data.get(username, {})
        attempts = user_data.get("attempts", 0)
        if attempts >= MAX_ATTEMPTS:
            locked_at = user_data.get("locked_at")
            if locked_at:
                elapsed = datetime.now() - datetime.fromisoformat(locked_at)
                if elapsed.seconds > 1800:
                    reset_attempts(username)
                    return False
            print(f"[-] Account locked after {MAX_ATTEMPTS} failed attempts.")
            return True
    except FileNotFoundError:
        pass
    return False

def record_failed_attempt(username):
    try:
        with open(LOCKOUT_FILE, "r") as f:
            data = json.load(f)
    except FileNotFoundError:
        data = {}
    user_data = data.get(username, {"attempts": 0})
    user_data["attempts"] += 1
    user_data["locked_at"] = datetime.now().isoformat()
    data[username] = user_data
    with open(LOCKOUT_FILE, "w") as f:
        json.dump(data, f, indent=4)
    remaining = MAX_ATTEMPTS - user_data["attempts"]
    if remaining > 0:
        print(f"[-] Wrong password. {remaining} attempts remaining.")
    else:
        print(f"[-] Account locked. Too many failed attempts.")

def reset_attempts(username):
    try:
        with open(LOCKOUT_FILE, "r") as f:
            data = json.load(f)
        data[username] = {"attempts": 0}
        with open(LOCKOUT_FILE, "w") as f:
            json.dump(data, f, indent=4)
    except FileNotFoundError:
        pass

def decrypt_secret(bob_password, secret_name=None, version=None):
    print("\n[*] Bob is decrypting a secret...")

    if check_lockout("bob"):
        return None

    bob_private_key = load_private_key("bob", bob_password)
    if not bob_private_key:
        record_failed_attempt("bob")
        return None

    reset_attempts("bob")
    alice_public_key = load_public_key("alice")

    try:
        with open(VAULT_FILE, "r") as f:
            vault = json.load(f)
    except FileNotFoundError:
        print("[-] Vault not found.")
        return None

    secrets = vault.get("secrets", {})
    if not secret_name:
        if not secrets:
            print("[-] No secrets in vault.")
            return None
        secret_name = list(secrets.keys())[0]

    if secret_name not in secrets:
        print(f"[-] Secret '{secret_name}' not found.")
        return None

    versions = secrets[secret_name]["versions"]
    if version:
        entry = next((v for v in versions if v["version"] == version), None)
        if not entry:
            print(f"[-] Version {version} not found.")
            return None
    else:
        entry = versions[-1]

    expires = datetime.strptime(entry["expires_at"], "%Y-%m-%d %H:%M:%S")
    if datetime.now() > expires:
        print(f"[-] Secret '{secret_name}' has expired.")
        return None

    ciphertext = base64.b64decode(entry["ciphertext"])
    encrypted_aes_key = base64.b64decode(entry["encrypted_aes_key"])
    nonce = base64.b64decode(entry["nonce"])
    tag = base64.b64decode(entry["tag"])
    signature = base64.b64decode(entry["signature"])

    print("[*] Verifying Alice's digital signature...")
    try:
        package = ciphertext + encrypted_aes_key + nonce + tag
        hash_obj = SHA256.new(package)
        pkcs1_15.new(alice_public_key).verify(hash_obj, signature)
        print("[+] Signature verified — message genuinely from Alice.")
    except Exception:
        print("[-] Signature verification FAILED!")
        return None

    cipher_rsa = PKCS1_OAEP.new(bob_private_key)
    aes_key = cipher_rsa.decrypt(encrypted_aes_key)
    print("[+] AES key recovered.")

    # Flaw 4 Fix: GCM verify+decrypt in one step — raises error if tampered
    try:
        cipher_aes = AES.new(aes_key, AES.MODE_GCM, nonce=nonce)
        plaintext = cipher_aes.decrypt_and_verify(ciphertext, tag).decode()
        print("[+] GCM tag verified — integrity confirmed.")
    except ValueError:
        print("[-] GCM authentication FAILED — data tampered!")
        return None

    print(f"\n[✓] Secret name   : {secret_name}")
    print(f"[✓] Secret value  : {plaintext}")
    print(f"[✓] Version       : {entry['version']}")
    print(f"[✓] Created at    : {entry['created_at']}")
    print(f"[✓] Expires at    : {entry['expires_at']}")
    print(f"[✓] Sent by       : {entry['created_by']}\n")
    return plaintext

def decrypt_file(bob_password, secret_name=None, output_dir=".", version=None):
    print("\n[*] Bob is decrypting a file...")

    if check_lockout("bob"):
        return None

    bob_private_key = load_private_key("bob", bob_password)
    if not bob_private_key:
        record_failed_attempt("bob")
        return None

    reset_attempts("bob")
    alice_public_key = load_public_key("alice")

    try:
        with open(VAULT_FILE, "r") as f:
            vault = json.load(f)
    except FileNotFoundError:
        print("[-] Vault not found.")
        return None

    secrets = vault.get("secrets", {})
    if not secret_name:
        if not secrets:
            print("[-] No secrets in vault.")
            return None
        secret_name = list(secrets.keys())[0]

    if secret_name not in secrets:
        print(f"[-] Secret '{secret_name}' not found.")
        return None

    versions = secrets[secret_name]["versions"]
    entry = versions[-1] if not version else next((v for v in versions if v["version"] == version), None)
    if not entry:
        print(f"[-] Version {version} not found.")
        return None

    if entry.get("type") != "file":
        print(f"[-] Secret '{secret_name}' is not a file.")
        return None

    expires = datetime.strptime(entry["expires_at"], "%Y-%m-%d %H:%M:%S")
    if datetime.now() > expires:
        print(f"[-] File '{secret_name}' has expired.")
        return None

    ciphertext = base64.b64decode(entry["ciphertext"])
    encrypted_aes_key = base64.b64decode(entry["encrypted_aes_key"])
    nonce = base64.b64decode(entry["nonce"])
    tag = base64.b64decode(entry["tag"])
    signature = base64.b64decode(entry["signature"])

    print("[*] Verifying Alice's digital signature...")
    try:
        package = ciphertext + encrypted_aes_key + nonce + tag
        hash_obj = SHA256.new(package)
        pkcs1_15.new(alice_public_key).verify(hash_obj, signature)
        print("[+] Signature verified — message genuinely from Alice.")
    except Exception:
        print("[-] Signature verification FAILED!")
        return None

    cipher_rsa = PKCS1_OAEP.new(bob_private_key)
    aes_key = cipher_rsa.decrypt(encrypted_aes_key)
    print("[+] AES key recovered.")

    try:
        cipher_aes = AES.new(aes_key, AES.MODE_GCM, nonce=nonce)
        file_content = cipher_aes.decrypt_and_verify(ciphertext, tag)
        print("[+] GCM tag verified — integrity confirmed.")
    except ValueError:
        print("[-] GCM authentication FAILED — data tampered!")
        return None

    output_path = os.path.join(output_dir, entry["file_name"])
    try:
        with open(output_path, "wb") as f:
            f.write(file_content)
        print(f"[+] File written to: {output_path}")
    except Exception as e:
        print(f"[-] Error writing file: {e}")
        return None

    print(f"\n[✓] File name     : {entry['file_name']}")
    print(f"[✓] Version       : {entry['version']}")
    print(f"[✓] Created at    : {entry['created_at']}")
    print(f"[✓] Expires at    : {entry['expires_at']}")
    print(f"[✓] Sent by       : {entry['created_by']}\n")
    return output_path

def decrypt_secret_for_user(username, password, secret_name=None, version=None):
    print(f"\n[*] {username} is decrypting a secret...")

    if check_lockout(username):
        return None

    user_private_key = load_private_key(username, password)
    if not user_private_key:
        record_failed_attempt(username)
        return None

    reset_attempts(username)

    from modules.user_management import get_user_info, update_last_login
    if not get_user_info(username):
        print(f"[-] User '{username}' not found.")
        return None

    try:
        with open(VAULT_FILE, "r") as f:
            vault = json.load(f)
    except FileNotFoundError:
        print("[-] Vault not found.")
        return None

    secrets = vault.get("secrets", {})
    if not secret_name:
        if not secrets:
            print("[-] No secrets in vault.")
            return None
        secret_name = list(secrets.keys())[0]

    if secret_name not in secrets:
        print(f"[-] Secret '{secret_name}' not found.")
        return None

    versions = secrets[secret_name]["versions"]
    entry = versions[-1] if not version else next((v for v in versions if v["version"] == version), None)
    if not entry:
        print(f"[-] Version {version} not found.")
        return None

    from modules.access_control import can_decrypt
    if not can_decrypt(username, secret_name, entry["created_by"]):
        print(f"[-] Access denied.")
        return None

    expires = datetime.strptime(entry["expires_at"], "%Y-%m-%d %H:%M:%S")
    if datetime.now() > expires:
        print(f"[-] Secret '{secret_name}' has expired.")
        return None

    ciphertext = base64.b64decode(entry["ciphertext"])
    encrypted_aes_key = base64.b64decode(entry["encrypted_aes_key"])
    nonce = base64.b64decode(entry["nonce"])
    tag = base64.b64decode(entry["tag"])
    signature = base64.b64decode(entry["signature"])

    sender_username = entry["created_by"]
    sender_public_key = load_public_key(sender_username)

    print(f"[*] Verifying {sender_username}'s digital signature...")
    try:
        package = ciphertext + encrypted_aes_key + nonce + tag
        hash_obj = SHA256.new(package)
        pkcs1_15.new(sender_public_key).verify(hash_obj, signature)
        print(f"[+] Signature verified — message genuinely from {sender_username}.")
    except Exception:
        print("[-] Signature verification FAILED!")
        return None

    cipher_rsa = PKCS1_OAEP.new(user_private_key)
    aes_key = cipher_rsa.decrypt(encrypted_aes_key)

    try:
        cipher_aes = AES.new(aes_key, AES.MODE_GCM, nonce=nonce)
        plaintext = cipher_aes.decrypt_and_verify(ciphertext, tag).decode()
        print("[+] GCM tag verified — integrity confirmed.")
    except ValueError:
        print("[-] GCM authentication FAILED — data tampered!")
        return None

    print(f"\n[✓] Secret name   : {secret_name}")
    print(f"[✓] Secret value  : {plaintext}")
    print(f"[✓] Version       : {entry['version']}")
    print(f"[✓] Created at    : {entry['created_at']}")
    print(f"[✓] Created by    : {sender_username}")
    print(f"[✓] Expires at    : {entry['expires_at']}\n")

    update_last_login(username)
    return plaintext

def decrypt_file_for_user(username, password, secret_name=None, output_dir=".", version=None):
    print(f"\n[*] {username} is decrypting a file...")

    if check_lockout(username):
        return None

    user_private_key = load_private_key(username, password)
    if not user_private_key:
        record_failed_attempt(username)
        return None

    reset_attempts(username)

    from modules.user_management import get_user_info, update_last_login
    if not get_user_info(username):
        print(f"[-] User '{username}' not found.")
        return None

    try:
        with open(VAULT_FILE, "r") as f:
            vault = json.load(f)
    except FileNotFoundError:
        print("[-] Vault not found.")
        return None

    secrets = vault.get("secrets", {})
    if not secret_name:
        if not secrets:
            print("[-] No secrets in vault.")
            return None
        secret_name = list(secrets.keys())[0]

    if secret_name not in secrets:
        print(f"[-] Secret '{secret_name}' not found.")
        return None

    versions = secrets[secret_name]["versions"]
    entry = versions[-1] if not version else next((v for v in versions if v["version"] == version), None)
    if not entry or entry.get("type") != "file":
        print(f"[-] File not found.")
        return None

    from modules.access_control import can_decrypt
    if not can_decrypt(username, secret_name, entry["created_by"]):
        print(f"[-] Access denied.")
        return None

    expires = datetime.strptime(entry["expires_at"], "%Y-%m-%d %H:%M:%S")
    if datetime.now() > expires:
        print(f"[-] File '{secret_name}' has expired.")
        return None

    ciphertext = base64.b64decode(entry["ciphertext"])
    encrypted_aes_key = base64.b64decode(entry["encrypted_aes_key"])
    nonce = base64.b64decode(entry["nonce"])
    tag = base64.b64decode(entry["tag"])
    signature = base64.b64decode(entry["signature"])

    sender_username = entry["created_by"]
    sender_public_key = load_public_key(sender_username)

    print(f"[*] Verifying {sender_username}'s digital signature...")
    try:
        package = ciphertext + encrypted_aes_key + nonce + tag
        hash_obj = SHA256.new(package)
        pkcs1_15.new(sender_public_key).verify(hash_obj, signature)
        print(f"[+] Signature verified.")
    except Exception:
        print("[-] Signature verification FAILED!")
        return None

    cipher_rsa = PKCS1_OAEP.new(user_private_key)
    aes_key = cipher_rsa.decrypt(encrypted_aes_key)

    try:
        cipher_aes = AES.new(aes_key, AES.MODE_GCM, nonce=nonce)
        file_content = cipher_aes.decrypt_and_verify(ciphertext, tag)
        print("[+] GCM tag verified — integrity confirmed.")
    except ValueError:
        print("[-] GCM authentication FAILED — data tampered!")
        return None

    output_path = os.path.join(output_dir, entry["file_name"])
    try:
        with open(output_path, "wb") as f:
            f.write(file_content)
        print(f"[+] File written to: {output_path}")
    except Exception as e:
        print(f"[-] Error writing file: {e}")
        return None

    print(f"\n[✓] File name     : {entry['file_name']}")
    print(f"[✓] Version       : {entry['version']}")
    print(f"[✓] Created at    : {entry['created_at']}")
    print(f"[✓] Expires at    : {entry['expires_at']}\n")

    update_last_login(username)
    return output_path