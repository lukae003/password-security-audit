"""
password_checker.py
Modul za proveru jacine lozinki i nacina cuvanja.
"""

import hashlib
import re
import math
import bcrypt
import os
from datetime import datetime


# === NACIN CUVANJA LOZINKI ===

def hash_md5(password: str) -> str:
    """NESIGURNO - MD5 hashing (prikazano kao primer lose prakse)."""
    return hashlib.md5(password.encode()).hexdigest()


def hash_sha256(password: str) -> str:
    """Bolje, ali i dalje bez solta - SHA-256."""
    return hashlib.sha256(password.encode()).hexdigest()


def hash_sha256_with_salt(password: str, salt: str = None) -> dict:
    """SHA-256 sa random saltom."""
    if salt is None:
        salt = os.urandom(16).hex()
    hashed = hashlib.sha256((salt + password).encode()).hexdigest()
    return {"salt": salt, "hash": hashed}


def hash_bcrypt(password: str) -> str:
    """PREPORUCENO - bcrypt sa automatskim saltom i cost faktorom."""
    hashed = bcrypt.hashpw(password.encode(), bcrypt.gensalt(rounds=12))
    return hashed.decode()


def verify_bcrypt(password: str, hashed: str) -> bool:
    """Verifikacija bcrypt lozinke."""
    return bcrypt.checkpw(password.encode(), hashed.encode())


# === JACINA LOZINKE ===

def calculate_entropy(password: str) -> float:
    """Izracunava entropiju lozinke u bitovima."""
    charset = 0
    if re.search(r'[a-z]', password):
        charset += 26
    if re.search(r'[A-Z]', password):
        charset += 26
    if re.search(r'\d', password):
        charset += 10
    if re.search(r'[!@#$%^&*()_+\-=\[\]{};:\'",.<>?/\\|`~]', password):
        charset += 32
    if charset == 0:
        return 0.0
    return len(password) * math.log2(charset)


def check_password_strength(password: str) -> dict:
    """
    Proverava jacinu lozinke po vise kriterijuma.
    Vraca recnik sa ocenom, skorom i preporukama.
    """
    score = 0
    feedback = []

    # Duzina
    if len(password) >= 8:
        score += 1
    else:
        feedback.append("Lozinka treba da ima najmanje 8 karaktera.")

    if len(password) >= 12:
        score += 1
    if len(password) >= 16:
        score += 1

    # Kompleksnost
    if re.search(r'[a-z]', password):
        score += 1
    else:
        feedback.append("Dodajte mala slova.")

    if re.search(r'[A-Z]', password):
        score += 1
    else:
        feedback.append("Dodajte velika slova.")

    if re.search(r'\d', password):
        score += 1
    else:
        feedback.append("Dodajte brojeve.")

    if re.search(r'[!@#$%^&*()_+\-=\[\]{};:\'",.<>?/\\|`~]', password):
        score += 1
    else:
        feedback.append("Dodajte specijalne karaktere (!@#$...).")

    # Poznate lose lozinke
    common = ["password", "123456", "lozinka", "qwerty", "admin", "letmein", "welcome"]
    if password.lower() in common:
        score = 0
        feedback.append("Ova lozinka je poznata i veoma nesigurna!")

    # Ponavljanje karaktera
    if re.search(r'(.)\1{2,}', password):
        score -= 1
        feedback.append("Izbegavajte ponavljanje istih karaktera (npr. 'aaa').")

    # Entropija
    entropy = calculate_entropy(password)

    # Ocena
    if score <= 2:
        strength = "Slaba"
    elif score <= 4:
        strength = "Srednja"
    elif score <= 6:
        strength = "Jaka"
    else:
        strength = "Veoma jaka"

    return {
        "password": password,
        "score": score,
        "max_score": 8,
        "strength": strength,
        "entropy_bits": round(entropy, 2),
        "length": len(password),
        "feedback": feedback,
        "timestamp": datetime.now().isoformat()
    }


if __name__ == "__main__":
    test_passwords = ["123456", "Password1", "S3cur3P@ssw0rd!", "lozinka"]
    print("=== PROVERA JACINE LOZINKI ===\n")
    for pwd in test_passwords:
        result = check_password_strength(pwd)
        print(f"Lozinka: {result['password']}")
        print(f"  Jacina : {result['strength']} ({result['score']}/{result['max_score']})")
        print(f"  Entropija: {result['entropy_bits']} bita")
        if result['feedback']:
            print(f"  Preporuke: {'; '.join(result['feedback'])}")
        print()
