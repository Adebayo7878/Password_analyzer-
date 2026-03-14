"""
tests.py — Tests unitaires du Password Strength Analyzer
Lance avec : python3 tests.py
"""

import unittest
from analyzer import (
    calculate_entropy,
    calculate_charset_size,
    check_criteria,
    calculate_score,
    estimate_crack_time,
    detect_weaknesses,
    analyze,
)


class TestCharsetSize(unittest.TestCase):

    def test_only_lowercase(self):
        self.assertEqual(calculate_charset_size("abcdef"), 26)

    def test_lower_upper(self):
        self.assertEqual(calculate_charset_size("abcABC"), 52)

    def test_alphanumeric(self):
        # minuscules (26) + chiffres (10) = 36
        self.assertEqual(calculate_charset_size("abc123"), 36)

    def test_full_alphanumeric(self):
        # minuscules (26) + majuscules (26) + chiffres (10) = 62
        self.assertEqual(calculate_charset_size("abcABC123"), 62)

    def test_full_charset(self):
        self.assertEqual(calculate_charset_size("aB3!"), 94)

    def test_empty(self):
        self.assertEqual(calculate_charset_size(""), 0)


class TestEntropy(unittest.TestCase):

    def test_empty_password(self):
        self.assertEqual(calculate_entropy(""), 0.0)

    def test_short_numeric(self):
        e = calculate_entropy("1234")
        self.assertGreater(e, 0)
        self.assertLess(e, 20)

    def test_long_complex(self):
        e = calculate_entropy("Tr0ub4dor&3_Correct")
        self.assertGreater(e, 80)

    def test_entropy_increases_with_length(self):
        e1 = calculate_entropy("abc")
        e2 = calculate_entropy("abcdef")
        self.assertGreater(e2, e1)

    def test_entropy_increases_with_charset(self):
        e1 = calculate_entropy("aaaaaaaa")
        e2 = calculate_entropy("aAbB1!2@")
        self.assertGreater(e2, e1)


class TestCriteria(unittest.TestCase):

    def test_all_pass(self):
        c = check_criteria("Tr0ub4dor&3!")
        self.assertTrue(c["has_lowercase"])
        self.assertTrue(c["has_uppercase"])
        self.assertTrue(c["has_digit"])
        self.assertTrue(c["has_special"])
        self.assertTrue(c["length_8"])
        self.assertTrue(c["not_common"])

    def test_common_password(self):
        c = check_criteria("password")
        self.assertFalse(c["not_common"])

    def test_too_short(self):
        c = check_criteria("abc")
        self.assertFalse(c["length_8"])

    def test_no_special(self):
        c = check_criteria("HelloWorld123")
        self.assertFalse(c["has_special"])

    def test_repeated_chars(self):
        c = check_criteria("aaabbb123")
        self.assertFalse(c["no_repeat"])

    def test_sequence_detected(self):
        c = check_criteria("MyPass123")
        self.assertFalse(c["no_sequence"])


class TestScore(unittest.TestCase):

    def test_common_password_score_zero(self):
        criteria = check_criteria("password")
        score, level, _ = calculate_score("password", criteria, 0)
        self.assertEqual(score, 0)
        self.assertEqual(level, "Compromis")

    def test_strong_password(self):
        pwd = "Xk9@mPqZ!2024Lv"
        criteria = check_criteria(pwd)
        entropy = calculate_entropy(pwd)
        score, level, _ = calculate_score(pwd, criteria, entropy)
        self.assertGreaterEqual(score, 60)

    def test_weak_password(self):
        pwd = "abc"
        criteria = check_criteria(pwd)
        entropy = calculate_entropy(pwd)
        score, _, _ = calculate_score(pwd, criteria, entropy)
        self.assertLess(score, 40)


class TestCrackTime(unittest.TestCase):

    def test_zero_entropy(self):
        result = estimate_crack_time(0)
        self.assertIn("instantané", result["human"])

    def test_high_entropy(self):
        result = estimate_crack_time(128)
        self.assertIn("siècle", result["human"])

    def test_medium_entropy(self):
        result = estimate_crack_time(40)
        level = result["level"]
        self.assertIn(level, ["critical", "weak", "medium"])


class TestWeaknesses(unittest.TestCase):

    def test_common_password_warning(self):
        criteria = check_criteria("password")
        issues = detect_weaknesses("password", criteria)
        severities = [s for s, _ in issues]
        self.assertIn("CRITIQUE", severities)

    def test_no_weaknesses_for_strong(self):
        pwd = "Xk9@mPqZ!2024Lv"
        criteria = check_criteria(pwd)
        issues = detect_weaknesses(pwd, criteria)
        self.assertEqual(len(issues), 0)

    def test_short_password_issue(self):
        criteria = check_criteria("hi")
        issues = detect_weaknesses("hi", criteria)
        messages = [m for _, m in issues]
        self.assertTrue(any("court" in m.lower() for m in messages))


class TestAnalyze(unittest.TestCase):

    def test_full_analysis_keys(self):
        result = analyze("TestPassword@2024!")
        required_keys = ["score", "level", "entropy_bits", "crack_time", "criteria", "weaknesses", "suggestions"]
        for key in required_keys:
            self.assertIn(key, result)

    def test_empty_password(self):
        result = analyze("")
        self.assertIn("error", result)

    def test_suggestions_generated(self):
        result = analyze("simplepass")
        self.assertIsInstance(result["suggestions"], list)
        self.assertGreater(len(result["suggestions"]), 0)


if __name__ == "__main__":
    print("\n" + "="*60)
    print("  Tests unitaires — Password Strength Analyzer")
    print("="*60 + "\n")
    unittest.main(verbosity=2)
