"""
Password Hash Generator
Project: Password Security Lab

Generates MD5, SHA-256, and bcrypt hashes for one lab-only test password.
Use a synthetic password created for this exercise. Never enter a real or
reused account password.

Install bcrypt before running:
    python -m pip install bcrypt
"""

import getpass
import hashlib
import sys

try:
    import bcrypt
except ImportError:
    print("The 'bcrypt' package is not installed.")
    print("Install it with: python -m pip install bcrypt")
    sys.exit(1)


def generate_hashes(password):
    """Return MD5, SHA-256, and salted bcrypt hashes for the given text."""
    password_bytes = password.encode("utf-8")

    md5_hash = hashlib.md5(password_bytes).hexdigest()
    sha256_hash = hashlib.sha256(password_bytes).hexdigest()

    # bcrypt generates a fresh random salt for each hash.
    bcrypt_hash = bcrypt.hashpw(
        password_bytes,
        bcrypt.gensalt()
    ).decode("utf-8")

    return md5_hash, sha256_hash, bcrypt_hash


def main():
    print("=== Password Hash Generator ===")
    print("Use only a temporary test password made for this lab.")
    password = getpass.getpass("Enter your lab test password (hidden): ")

    if not password:
        print("Error: Password cannot be empty.")
        return

    md5_hash, sha256_hash, bcrypt_hash = generate_hashes(password)

    print("\n--- Generated Hashes ---")
    print(f"MD5:    {md5_hash}")
    print(f"SHA256: {sha256_hash}")
    print(f"bcrypt: {bcrypt_hash}")

    print("\n--- Notes ---")
    print("- MD5 is outdated and should not be used for password storage.")
    print("- SHA-256 is a fast hash; by itself, it is not ideal for password storage.")
    print("- bcrypt is designed for password hashing and includes a salt.")
    print("- Running this program again may produce a different bcrypt hash")
    print("  because bcrypt generates a new random salt each time.")


if __name__ == "__main__":
    main()
