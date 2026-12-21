"""
Brute-force Demonstration
Project: Password Security Lab

Attempts to recover deliberately SHORT test passwords from sample
hashes by trying every possible combination of characters up to a
given length (a classic brute-force attack).

This is for educational use only, against passwords you generate
yourself in this lab. Never run this against real account hashes.
"""

import hashlib
import itertools
import string
import time

try:
    import bcrypt
except ImportError:
    bcrypt = None


# --------------------------------------------------------------------
# Step 1: Create sample hashes to attack (stand-ins for "stolen" hashes)
# --------------------------------------------------------------------

def make_sample_hashes():
    """Create a small set of deliberately short/weak sample passwords
    and return their MD5, SHA-256 and bcrypt hashes."""
    sample_passwords = ["ab", "12", "7g", "xy"]

    samples = []
    for pwd in sample_passwords:
        pwd_bytes = pwd.encode("utf-8")
        entry = {
            "plaintext_for_reference": pwd,  # only kept so we can verify results
            "md5": hashlib.md5(pwd_bytes).hexdigest(),
            "sha256": hashlib.sha256(pwd_bytes).hexdigest(),
        }
        if bcrypt is not None:
            # NOTE: real bcrypt hashes use a cost factor (commonly 10-12)
            # that is deliberately slow. A brute force at that cost would
            # take far too long for a short classroom demo, so this lab
            # uses a much lower cost factor (rounds=4) purely to keep the
            # bcrypt demonstration finishing in a reasonable time. Real
            # systems should NOT lower bcrypt's cost factor like this.
            entry["bcrypt"] = bcrypt.hashpw(
                pwd_bytes, bcrypt.gensalt(rounds=4)
            ).decode("utf-8")
        samples.append(entry)
    return samples


# --------------------------------------------------------------------
# Step 2: Brute-force functions for each hash type
# --------------------------------------------------------------------

def candidate_generator(max_length, charset):
    """Yield every possible string up to max_length built from charset,
    shortest first."""
    for length in range(1, max_length + 1):
        for combo in itertools.product(charset, repeat=length):
            yield "".join(combo)


def brute_force_md5(target_hash, max_length=3, charset=string.ascii_lowercase + string.digits):
    start = time.perf_counter()
    attempts = 0
    for candidate in candidate_generator(max_length, charset):
        attempts += 1
        if hashlib.md5(candidate.encode("utf-8")).hexdigest() == target_hash:
            return candidate, attempts, time.perf_counter() - start
    return None, attempts, time.perf_counter() - start


def brute_force_sha256(target_hash, max_length=3, charset=string.ascii_lowercase + string.digits):
    start = time.perf_counter()
    attempts = 0
    for candidate in candidate_generator(max_length, charset):
        attempts += 1
        if hashlib.sha256(candidate.encode("utf-8")).hexdigest() == target_hash:
            return candidate, attempts, time.perf_counter() - start
    return None, attempts, time.perf_counter() - start


def brute_force_bcrypt(target_hash, max_length=3, charset=string.ascii_lowercase + string.digits):
    """bcrypt is intentionally slow, so keep max_length very small or
    this will take a long time even for 'short' passwords."""
    if bcrypt is None:
        return None, 0, 0.0

    target_bytes = target_hash.encode("utf-8")
    start = time.perf_counter()
    attempts = 0
    for candidate in candidate_generator(max_length, charset):
        attempts += 1
        if bcrypt.checkpw(candidate.encode("utf-8"), target_bytes):
            return candidate, attempts, time.perf_counter() - start
    return None, attempts, time.perf_counter() - start


# --------------------------------------------------------------------
# Step 3: Run the demonstration and compare results
# --------------------------------------------------------------------

def main():
    print("=== Brute-force Demonstration (Educational) ===")
    print("Recovering deliberately short test passwords from sample hashes.\n")

    samples = make_sample_hashes()
    charset = string.ascii_lowercase + string.digits
    max_length = 3        # search space for MD5 / SHA-256 (fast hashes)
    bcrypt_max_length = 2  # smaller search space for bcrypt (slow hash)

    for i, sample in enumerate(samples, start=1):
        print(f"--- Sample #{i} (reference plaintext: '{sample['plaintext_for_reference']}') ---")

        md5_found, md5_attempts, md5_time = brute_force_md5(
            sample["md5"], max_length=max_length, charset=charset
        )
        print(f"MD5:    recovered='{md5_found}'  attempts={md5_attempts}  time={md5_time:.4f}s")

        sha_found, sha_attempts, sha_time = brute_force_sha256(
            sample["sha256"], max_length=max_length, charset=charset
        )
        print(f"SHA256: recovered='{sha_found}'  attempts={sha_attempts}  time={sha_time:.4f}s")

        if bcrypt is not None and "bcrypt" in sample:
            print("bcrypt: brute-forcing (this is much slower by design, so a smaller search space is used)...")
            bcrypt_found, bcrypt_attempts, bcrypt_time = brute_force_bcrypt(
                sample["bcrypt"], max_length=bcrypt_max_length, charset=charset
            )
            print(f"bcrypt: recovered='{bcrypt_found}'  attempts={bcrypt_attempts}  time={bcrypt_time:.4f}s")
        else:
            print("bcrypt: skipped ('bcrypt' package not installed)")

        print()

    print("--- Observations ---")
    print("- MD5 and SHA-256 are fast hashes: even short brute-force runs")
    print("  complete quickly, since millions of hashes/sec are possible.")
    print("- bcrypt is deliberately slow (it includes a cost/work factor),")
    print("  so brute-forcing even very short passwords takes far longer")
    print("  with the same number of attempts.")
    print("- This demonstrates why bcrypt (or similar slow, salted hashes")
    print("  like scrypt/Argon2) is recommended for password storage,")
    print("  while MD5 and plain SHA-256 are not.")


if __name__ == "__main__":
    main()
