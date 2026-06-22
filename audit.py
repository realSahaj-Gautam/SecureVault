# audit.py
# Records every action in a signed, chained audit log
# Each entry is RSA signed and chained with SHA-256
# This provides non-repudiation — actions cannot be denied

import json
import base64
import hashlib
from datetime import datetime
from Crypto.Signature import pkcs1_15
from Crypto.Hash import SHA256
from modules.auth import load_private_key, load_public_key

AUDIT_LOG_FILE = "audit_log.json"

def get_last_hash():
    try:
        with open(AUDIT_LOG_FILE, "r") as f:
            log = json.load(f)
            if log["entries"]:
                last = log["entries"][-1]
                entry_str = json.dumps(last, sort_keys=True)
                return hashlib.sha256(entry_str.encode()).hexdigest()
    except FileNotFoundError:
        pass
    return "0000000000000000000000000000000000000000000000000000000000000000"

def log_action(username, action, secret_name, password):
    print(f"[*] Logging action: {action} by {username}...")

    private_key = load_private_key(username, password)
    if not private_key:
        print("[-] Could not load private key for audit log.")
        return False

    # Build log entry
    entry = {
        "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "user": username,
        "action": action,
        "secret_name": secret_name,
        "previous_hash": get_last_hash()
    }

    # Sign the entry
    entry_str = json.dumps(entry, sort_keys=True)
    hash_obj = SHA256.new(entry_str.encode())
    signature = pkcs1_15.new(private_key).sign(hash_obj)
    entry["signature"] = base64.b64encode(signature).decode()

    # Load or create log file
    try:
        with open(AUDIT_LOG_FILE, "r") as f:
            log = json.load(f)
    except FileNotFoundError:
        log = {"entries": []}

    log["entries"].append(entry)

    with open(AUDIT_LOG_FILE, "w") as f:
        json.dump(log, f, indent=4)

    print(f"[+] Action logged and signed successfully.")
    return True

def verify_log():
    print("\n[*] Verifying audit log integrity...")
    try:
        with open(AUDIT_LOG_FILE, "r") as f:
            log = json.load(f)
    except FileNotFoundError:
        print("[-] No audit log found.")
        return

    entries = log["entries"]
    prev_hash = "0000000000000000000000000000000000000000000000000000000000000000"

    for i, entry in enumerate(entries):
        # Verify chain
        if entry["previous_hash"] != prev_hash:
            print(f"[-] Chain broken at entry {i+1} — log tampered!")
            return

        # Verify signature
        signature = base64.b64decode(entry["signature"])
        entry_copy = {k: v for k, v in entry.items() if k != "signature"}
        entry_str = json.dumps(entry_copy, sort_keys=True)

        public_key = load_public_key(entry["user"])
        try:
            hash_obj = SHA256.new(entry_str.encode())
            pkcs1_15.new(public_key).verify(hash_obj, signature)
        except Exception:
            print(f"[-] Signature invalid at entry {i+1} — log tampered!")
            return

        prev_hash = hashlib.sha256(json.dumps(entry, sort_keys=True).encode()).hexdigest()
        print(f"[+] Entry {i+1}: {entry['action']} by {entry['user']} at {entry['timestamp']} — ✓ verified")

    print(f"\n[✓] Audit log fully verified — {len(entries)} entries, all intact.\n")

if __name__ == "__main__":
    print("=== SecureVault — Audit Log ===")
    print("1. Log an action")
    print("2. Verify audit log")
    choice = input("Choose: ")

    if choice == "1":
        username = input("Username (alice/bob): ")
        password = input("Master password: ")
        action = input("Action (ENCRYPT/DECRYPT): ")
        secret = input("Secret name: ")
        log_action(username, action, secret, password)
    elif choice == "2":
        verify_log()