#!/usr/bin/env python3
"""
Password Strength Checker
--------------------------
Evaluates password strength using:
  1. Rule-based checks (length, character variety, common patterns)
  2. Shannon entropy calculation (bits of randomness)
  3. Common password / dictionary check

Usage:
    python password_checker.py
    python password_checker.py --password "MyP@ssw0rd123"
    python password_checker.py --generate

Author: <your name>
License: MIT
"""

import argparse
import getpass
import math
import re
import secrets
import string
import sys
from dataclasses import dataclass, field


# A small sample of extremely common passwords for demo purposes.
# In a real tool you'd load this from a much larger list (e.g. rockyou.txt)
COMMON_PASSWORDS = {
    "password", "123456", "123456789", "qwerty", "abc123", "password1",
    "111111", "letmein", "welcome", "monkey", "iloveyou", "admin",
    "12345678", "sunshine", "princess", "dragon", "football",
}


@dataclass
class StrengthResult:
    score: int  # 0-100
    rating: str  # Very Weak, Weak, Moderate, Strong, Very Strong
    entropy_bits: float
    issues: list = field(default_factory=list)
    suggestions: list = field(default_factory=list)


class PasswordChecker:
    """Evaluates password strength using rule-based checks + entropy."""

    MIN_LENGTH = 8
    RECOMMENDED_LENGTH = 12

    def __init__(self, common_passwords: set = None):
        self.common_passwords = common_passwords or COMMON_PASSWORDS

    def _character_pool_size(self, password: str) -> int:
        """Estimate the size of the character set used in the password."""
        pool = 0
        if re.search(r"[a-z]", password):
            pool += 26
        if re.search(r"[A-Z]", password):
            pool += 26
        if re.search(r"[0-9]", password):
            pool += 10
        if re.search(r"[^a-zA-Z0-9]", password):
            pool += 32  # approximate count of common special characters
        return pool or 1

    def calculate_entropy(self, password: str) -> float:
        """
        Calculate Shannon entropy estimate in bits:
        entropy = length * log2(pool_size)
        This approximates the search space an attacker would need to brute force.
        """
        pool_size = self._character_pool_size(password)
        if not password:
            return 0.0
        return round(len(password) * math.log2(pool_size), 2)

    def _has_sequential_chars(self, password: str) -> bool:
        """Detect simple sequences like 'abc', '123', 'xyz'."""
        lowered = password.lower()
        sequences = "abcdefghijklmnopqrstuvwxyz0123456789"
        for i in range(len(lowered) - 2):
            chunk = lowered[i:i + 3]
            if chunk in sequences or chunk[::-1] in sequences:
                return True
        return False

    def _has_repeated_chars(self, password: str) -> bool:
        """Detect 3+ repeated characters in a row, e.g. 'aaa' or '111'."""
        return bool(re.search(r"(.)\1{2,}", password))

    def check(self, password: str) -> StrengthResult:
        issues = []
        suggestions = []
        score = 0

        if not password:
            return StrengthResult(0, "Very Weak", 0.0, ["Password is empty"], ["Enter a password"])

        # --- Length checks ---
        length = len(password)
        if length < self.MIN_LENGTH:
            issues.append(f"Too short ({length} chars, minimum {self.MIN_LENGTH})")
            suggestions.append(f"Use at least {self.MIN_LENGTH} characters")
        elif length < self.RECOMMENDED_LENGTH:
            score += 15
            suggestions.append(f"Consider {self.RECOMMENDED_LENGTH}+ characters for better security")
        else:
            score += 25

        # --- Character variety checks ---
        has_lower = bool(re.search(r"[a-z]", password))
        has_upper = bool(re.search(r"[A-Z]", password))
        has_digit = bool(re.search(r"[0-9]", password))
        has_special = bool(re.search(r"[^a-zA-Z0-9]", password))

        variety_count = sum([has_lower, has_upper, has_digit, has_special])
        score += variety_count * 10

        if not has_lower:
            issues.append("No lowercase letters")
            suggestions.append("Add lowercase letters")
        if not has_upper:
            issues.append("No uppercase letters")
            suggestions.append("Add uppercase letters")
        if not has_digit:
            issues.append("No numbers")
            suggestions.append("Add numbers")
        if not has_special:
            issues.append("No special characters")
            suggestions.append("Add special characters (e.g. !@#$%^&*)")

        # --- Common password check ---
        if password.lower() in self.common_passwords:
            issues.append("This is a commonly used / leaked password")
            suggestions.append("Avoid common passwords - use a unique passphrase")
            score = min(score, 10)  # cap score heavily

        # --- Pattern checks ---
        if self._has_sequential_chars(password):
            issues.append("Contains sequential characters (e.g. 'abc', '123')")
            suggestions.append("Avoid predictable sequences")
            score -= 10

        if self._has_repeated_chars(password):
            issues.append("Contains repeated characters (e.g. 'aaa', '111')")
            suggestions.append("Avoid repeating the same character")
            score -= 10

        # --- Entropy calculation ---
        entropy = self.calculate_entropy(password)
        if entropy < 28:
            issues.append(f"Low entropy ({entropy} bits) - easily brute-forced")
        elif entropy < 60:
            score += 10
        else:
            score += 20

        score = max(0, min(100, score))

        # --- Rating ---
        if score < 20:
            rating = "Very Weak"
        elif score < 40:
            rating = "Weak"
        elif score < 60:
            rating = "Moderate"
        elif score < 80:
            rating = "Strong"
        else:
            rating = "Very Strong"

        return StrengthResult(score, rating, entropy, issues, suggestions)


def generate_strong_password(length: int = 16) -> str:
    """
    Generate a cryptographically secure random password using `secrets`
    (NOT `random` - random is not safe for security-sensitive use cases).
    """
    if length < 8:
        raise ValueError("Password length should be at least 8 characters")

    alphabet = string.ascii_letters + string.digits + "!@#$%^&*()-_=+"
    while True:
        password = "".join(secrets.choice(alphabet) for _ in range(length))
        # Ensure at least one of each character class for guaranteed variety
        if (any(c.islower() for c in password)
                and any(c.isupper() for c in password)
                and any(c.isdigit() for c in password)
                and any(c in "!@#$%^&*()-_=+" for c in password)):
            return password


def print_result(password: str, result: StrengthResult) -> None:
    masked = password[0] + "*" * (len(password) - 2) + password[-1] if len(password) > 2 else "*" * len(password)
    print(f"\nPassword: {masked}")
    print(f"Score:    {result.score}/100")
    print(f"Rating:   {result.rating}")
    print(f"Entropy:  {result.entropy_bits} bits")

    if result.issues:
        print("\nIssues found:")
        for issue in result.issues:
            print(f"  - {issue}")

    if result.suggestions:
        print("\nSuggestions:")
        for suggestion in result.suggestions:
            print(f"  - {suggestion}")

    if not result.issues:
        print("\nNo issues found. Great password!")


def main():
    parser = argparse.ArgumentParser(description="Check password strength or generate a secure password.")
    parser.add_argument("--password", "-p", help="Password to check (avoid using this flag on shared terminals/shell history)")
    parser.add_argument("--generate", "-g", action="store_true", help="Generate a strong random password")
    parser.add_argument("--length", "-l", type=int, default=16, help="Length for generated password (default 16)")
    args = parser.parse_args()

    checker = PasswordChecker()

    if args.generate:
        pw = generate_strong_password(args.length)
        print(f"Generated password: {pw}")
        result = checker.check(pw)
        print_result(pw, result)
        return

    if args.password:
        password = args.password
    else:
        # getpass hides input and avoids leaving the password in shell history
        password = getpass.getpass("Enter password to check: ")

    result = checker.check(password)
    print_result(password, result)


if __name__ == "__main__":
    sys.exit(main())
