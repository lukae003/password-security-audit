"""
brute_force_simulator.py
Simulacija napada pogadjanjem lozinki (brute-force i dictionary attack).
Sluzi iskljucivo u edukativne i test svrhe.
"""

import hashlib
import time
import itertools
import string
from typing import Optional


COMMON_PASSWORDS = [
    "123456", "password", "12345678", "qwerty", "abc123",
    "monkey", "1234567", "letmein", "trustno1", "dragon",
    "baseball", "iloveyou", "master", "sunshine", "ashley",
    "bailey", "passw0rd", "shadow", "123123", "654321",
    "superman", "qazwsx", "michael", "football", "lozinka",
    "admin", "welcome", "login", "hello", "pass"
]


def hash_password(password: str, method: str = "sha256") -> str:
    """Hesuira lozinku zadatom metodom."""
    if method == "md5":
        return hashlib.md5(password.encode()).hexdigest()
    elif method == "sha256":
        return hashlib.sha256(password.encode()).hexdigest()
    return hashlib.sha256(password.encode()).hexdigest()


def dictionary_attack(target_hash: str, method: str = "sha256",
                      wordlist: list = None) -> dict:
    """
    Recnicki napad - pokusava lozinke iz liste poznatih lozinki.
    """
    if wordlist is None:
        wordlist = COMMON_PASSWORDS

    start_time = time.time()
    attempts = 0

    for word in wordlist:
        attempts += 1
        if hash_password(word, method) == target_hash:
            elapsed = time.time() - start_time
            return {
                "success": True,
                "password_found": word,
                "attempts": attempts,
                "time_seconds": round(elapsed, 4),
                "method": "Dictionary Attack"
            }

    elapsed = time.time() - start_time
    return {
        "success": False,
        "password_found": None,
        "attempts": attempts,
        "time_seconds": round(elapsed, 4),
        "method": "Dictionary Attack"
    }


def brute_force_attack(target_hash: str, method: str = "sha256",
                       max_length: int = 4,
                       charset: str = None) -> dict:
    """
    Brute-force napad - isprobava sve kombinacije do max_length karaktera.
    UPOZORENJE: Sporo za duge lozinke - samo za demonstraciju.
    """
    if charset is None:
        charset = string.digits + string.ascii_lowercase

    start_time = time.time()
    attempts = 0

    for length in range(1, max_length + 1):
        for combo in itertools.product(charset, repeat=length):
            candidate = "".join(combo)
            attempts += 1
            if hash_password(candidate, method) == target_hash:
                elapsed = time.time() - start_time
                return {
                    "success": True,
                    "password_found": candidate,
                    "attempts": attempts,
                    "time_seconds": round(elapsed, 4),
                    "method": f"Brute Force (charset={len(charset)}, max_len={max_length})"
                }

    elapsed = time.time() - start_time
    return {
        "success": False,
        "password_found": None,
        "attempts": attempts,
        "time_seconds": round(elapsed, 4),
        "method": f"Brute Force (charset={len(charset)}, max_len={max_length})"
    }


def estimate_crack_time(password_length: int, charset_size: int,
                        guesses_per_second: int = 1_000_000_000) -> dict:
    """
    Procenjuje vreme potrebno za brute-force napad.
    Podrazumevana brzina: 1 milijarda pokusaja/sec (GPU napad).
    """
    max_combinations = charset_size ** password_length
    seconds = max_combinations / guesses_per_second

    if seconds < 60:
        human_time = f"{seconds:.2f} sekundi"
    elif seconds < 3600:
        human_time = f"{seconds/60:.2f} minuta"
    elif seconds < 86400:
        human_time = f"{seconds/3600:.2f} sati"
    elif seconds < 31536000:
        human_time = f"{seconds/86400:.2f} dana"
    else:
        human_time = f"{seconds/31536000:.2f} godina"

    return {
        "password_length": password_length,
        "charset_size": charset_size,
        "max_combinations": max_combinations,
        "guesses_per_second": guesses_per_second,
        "estimated_time": human_time,
        "seconds": seconds
    }


if __name__ == "__main__":
    print("=== SIMULACIJA NAPADA POGADJANJEM LOZINKI ===\n")

    # Dictionary attack
    target = hash_password("sunshine")
    result = dictionary_attack(target)
    print(f"Dictionary Attack:")
    print(f"  Pronadjena: {result['password_found']}")
    print(f"  Pokusaja  : {result['attempts']}")
    print(f"  Vreme     : {result['time_seconds']}s\n")

    # Brute force (kratka lozinka)
    target2 = hash_password("ab3")
    result2 = brute_force_attack(target2, max_length=3)
    print(f"Brute Force napad:")
    print(f"  Pronadjena: {result2['password_found']}")
    print(f"  Pokusaja  : {result2['attempts']}")
    print(f"  Vreme     : {result2['time_seconds']}s\n")

    # Procena vremena
    print("Procena vremena brute-force napada:")
    scenarios = [
        (6, 26),
        (8, 62),
        (12, 94),
        (16, 94),
    ]
    for length, charset in scenarios:
        est = estimate_crack_time(length, charset)
        print(f"  Duzina {length}, skup {charset} znakova: ~{est['estimated_time']}")
