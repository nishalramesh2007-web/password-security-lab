"""
Password Strength Checker
Project: Password Security Lab

This program checks a password for basic strength indicators:
- Length
- Uppercase letters
- Lowercase letters
- Numbers
- Special characters

This is an educational checker, not a guarantee that a password is secure.
"""

import getpass
import string


def check_password_strength(password):
    """Return a score, rating, and improvement suggestions."""
    checks = {
        "At least 12 characters": len(password) >= 12,
        "Contains an uppercase letter": any(ch.isupper() for ch in password),
        "Contains a lowercase letter": any(ch.islower() for ch in password),
        "Contains a number": any(ch.isdigit() for ch in password),
        "Contains a special character": any(ch in string.punctuation for ch in password),
    }

    score = sum(checks.values())

    if score <= 2:
        rating = "Weak"
    elif score <= 4:
        rating = "Moderate"
    else:
        rating = "Strong"

    suggestions = [
        description
        for description, passed in checks.items()
        if not passed
    ]

    return score, rating, checks, suggestions


def main():
    print("=== Password Strength Checker ===")
    password = getpass.getpass("Enter a password (input will be hidden): ")

    score, rating, checks, suggestions = check_password_strength(password)

    print("\n--- Results ---")
    for description, passed in checks.items():
        status = "PASS" if passed else "NOT MET"
        print(f"{status}: {description}")

    print(f"\nScore: {score}/5")
    print(f"Strength: {rating}")

    if suggestions:
        print("\nSuggestions:")
        for suggestion in suggestions:
            print(f"- {suggestion}")
    else:
        print("\nYour password meets all the basic checks.")

    print("\nNote: Avoid reusing passwords. Use a unique password for each account.")


if __name__ == "__main__":
    main()
