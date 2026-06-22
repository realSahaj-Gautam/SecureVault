# vault.py
# Main system — connects all modules
# This is the entry point for the entire SecureVault system

from modules.keygen import generate_keys
from modules.encrypt import encrypt_secret
from modules.decrypt import decrypt_secret
from modules.audit import log_action, verify_log

def main():
    while True:
        print("\n╔══════════════════════════════════════╗")
        print("║         SecureVault System           ║")
        print("║  Cryptographic Secrets Protection    ║")
        print("╠══════════════════════════════════════╣")
        print("║  1. Setup — Generate Keys            ║")
        print("║  2. Alice — Encrypt secret for Bob   ║")
        print("║  3. Bob   — Decrypt secret           ║")
        print("║  4. View  — Audit Log                ║")
        print("║  5. Verify — Audit Log Integrity     ║")
        print("║  6. Exit                             ║")
        print("╚══════════════════════════════════════╝")

        choice = input("\nChoose an option: ").strip()

        if choice == "1":
            print("\n--- Setting up ALICE ---")
            alice_password = input("Set Alice's master password: ")
            generate_keys("alice", alice_password)
            print("\n--- Setting up BOB ---")
            bob_password = input("Set Bob's master password: ")
            generate_keys("bob", bob_password)

        elif choice == "2":
            alice_password = input("\nEnter Alice's master password: ")
            secret_name = input("Enter secret name: ")
            secret_value = input("Enter secret value: ")
            success = encrypt_secret(secret_name, secret_value, alice_password)
            if success:
                log_action("alice", "ENCRYPT", secret_name, alice_password)

        elif choice == "3":
            bob_password = input("\nEnter Bob's master password: ")
            decrypt_secret(bob_password)
            log_action("bob", "DECRYPT", "secret", bob_password)

        elif choice == "4":
            try:
                import json
                with open("audit_log.json", "r") as f:
                    log = json.load(f)
                print("\n=== Audit Log Entries ===")
                for i, entry in enumerate(log["entries"]):
                    print(f"\nEntry {i+1}:")
                    print(f"  User      : {entry['user']}")
                    print(f"  Action    : {entry['action']}")
                    print(f"  Secret    : {entry['secret_name']}")
                    print(f"  Timestamp : {entry['timestamp']}")
            except FileNotFoundError:
                print("[-] No audit log found yet.")

        elif choice == "5":
            verify_log()

        elif choice == "6":
            print("\n[✓] Exiting SecureVault. Goodbye.\n")
            break

        else:
            print("[-] Invalid option. Try again.")

if __name__ == "__main__":
    main()