"""
Unit tests for password_checker.py
Run with: python -m pytest tests/
"""

import sys
import os

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from password_checker import PasswordChecker, generate_strong_password


class TestPasswordChecker:

    def setup_method(self):
        self.checker = PasswordChecker()

    def test_empty_password(self):
        result = self.checker.check("")
        assert result.score == 0
        assert result.rating == "Very Weak"

    def test_common_password_flagged(self):
        result = self.checker.check("password")
        assert "commonly used" in " ".join(result.issues).lower()
        assert result.rating in ("Very Weak", "Weak")

    def test_short_password_flagged(self):
        result = self.checker.check("Ab1!")
        assert any("short" in issue.lower() for issue in result.issues)

    def test_strong_password(self):
        result = self.checker.check("Tr@ilblazer92$Kite")
        assert result.rating in ("Strong", "Very Strong")
        assert result.score >= 60

    def test_missing_character_classes(self):
        result = self.checker.check("alllowercase")
        assert any("uppercase" in i.lower() for i in result.issues)
        assert any("numbers" in i.lower() for i in result.issues)
        assert any("special" in i.lower() for i in result.issues)

    def test_sequential_chars_detected(self):
        result = self.checker.check("abc12345XY")
        assert any("sequential" in i.lower() for i in result.issues)

    def test_repeated_chars_detected(self):
        result = self.checker.check("Paaaassword1!")
        assert any("repeated" in i.lower() for i in result.issues)

    def test_entropy_increases_with_length(self):
        short = self.checker.calculate_entropy("Abc123!")
        long = self.checker.calculate_entropy("Abc123!Abc123!Abc123!")
        assert long > short

    def test_entropy_zero_for_empty(self):
        assert self.checker.calculate_entropy("") == 0.0


class TestPasswordGenerator:

    def test_generated_password_length(self):
        pw = generate_strong_password(20)
        assert len(pw) == 20

    def test_generated_password_has_variety(self):
        pw = generate_strong_password(16)
        assert any(c.islower() for c in pw)
        assert any(c.isupper() for c in pw)
        assert any(c.isdigit() for c in pw)
        assert any(not c.isalnum() for c in pw)

    def test_generated_password_scores_high(self):
        checker = PasswordChecker()
        pw = generate_strong_password(16)
        result = checker.check(pw)
        assert result.rating in ("Strong", "Very Strong")

    def test_minimum_length_enforced(self):
        try:
            generate_strong_password(4)
            assert False, "Should have raised ValueError"
        except ValueError:
            pass
