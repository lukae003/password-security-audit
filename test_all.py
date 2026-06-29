"""
tests/test_all.py
Jedinicni testovi za sve module projekta.
"""

import sys
import os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))

import unittest
import time
import hashlib
from src.password_checker import check_password_strength, hash_bcrypt, verify_bcrypt, calculate_entropy
from src.brute_force_simulator import dictionary_attack, estimate_crack_time, hash_password
from src.login_security import LoginSecuritySystem


class TestPasswordChecker(unittest.TestCase):

    def test_weak_password(self):
        result = check_password_strength("123456")
        self.assertEqual(result["strength"], "Slaba")

    def test_strong_password(self):
        result = check_password_strength("S3cur3_P@ssw0rd!")
        self.assertIn(result["strength"], ["Jaka", "Veoma jaka"])

    def test_entropy_increases_with_length(self):
        e1 = calculate_entropy("abc")
        e2 = calculate_entropy("abcdef")
        self.assertGreater(e2, e1)

    def test_bcrypt_verify(self):
        pwd = "TestLozinka99!"
        hashed = hash_bcrypt(pwd)
        self.assertTrue(verify_bcrypt(pwd, hashed))
        self.assertFalse(verify_bcrypt("pogresnalozinka", hashed))

    def test_common_password_flagged(self):
        result = check_password_strength("password")
        self.assertEqual(result["score"], 0)

    def test_feedback_empty_for_strong(self):
        result = check_password_strength("Tr0ub4dor&3_X!")
        self.assertIn(result["strength"], ["Jaka", "Veoma jaka"])


class TestBruteForce(unittest.TestCase):

    def test_dictionary_attack_finds_common(self):
        target = hash_password("sunshine")
        result = dictionary_attack(target)
        self.assertTrue(result["success"])
        self.assertEqual(result["password_found"], "sunshine")

    def test_dictionary_attack_fails_strong(self):
        target = hash_password("Xk!9#mQpZ2@")
        result = dictionary_attack(target)
        self.assertFalse(result["success"])

    def test_crack_time_increases_with_length(self):
        t1 = estimate_crack_time(6, 62)
        t2 = estimate_crack_time(10, 62)
        self.assertGreater(t2["seconds"], t1["seconds"])

    def test_crack_time_structure(self):
        result = estimate_crack_time(8, 94)
        self.assertIn("estimated_time", result)
        self.assertIn("max_combinations", result)


class TestLoginSecurity(unittest.TestCase):

    def setUp(self):
        self.system = LoginSecuritySystem()

    def test_correct_login(self):
        result = self.system.attempt_login("admin", "AdminPass123!")
        self.assertTrue(result["success"])

    def test_wrong_password(self):
        result = self.system.attempt_login("admin", "pogresnalozinka")
        self.assertFalse(result["success"])

    def test_lockout_after_max_attempts(self):
        for _ in range(5):
            self.system.attempt_login("user1", "pogresan")
        result = self.system.attempt_login("user1", "pogresan")
        self.assertTrue(result["locked"])

    def test_reset_token_single_use(self):
        token_info = self.system.generate_reset_token("user1")
        r1 = self.system.reset_password(token_info["token"], "NovLozinka!1")
        r2 = self.system.reset_password(token_info["token"], "NovLozinka!2")
        self.assertTrue(r1["success"])
        self.assertFalse(r2["success"])

    def test_is_locked_false_initially(self):
        self.assertFalse(self.system.is_locked("admin"))

    def test_security_report_structure(self):
        self.system.attempt_login("admin", "pogresan")
        report = self.system.get_security_report()
        self.assertIn("total_attempts", report)
        self.assertIn("failed_logins", report)
        self.assertIn("locked_accounts", report)

    def test_reset_nonexistent_user(self):
        result = self.system.generate_reset_token("nepostojeci_korisnik")
        self.assertFalse(result["success"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
