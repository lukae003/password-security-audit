"""
audit_runner.py
Glavni skript koji pokrece sve provere i generise konacni izvestaj.
"""

import json
from datetime import datetime
from src.password_checker import (
    check_password_strength, hash_md5, hash_sha256,
    hash_sha256_with_salt, hash_bcrypt, verify_bcrypt
)
from src.brute_force_simulator import (
    dictionary_attack, brute_force_attack,
    estimate_crack_time, hash_password
)
from src.login_security import LoginSecuritySystem


SEPARATOR = "=" * 60


def section(title: str):
    print(f"\n{SEPARATOR}")
    print(f"  {title}")
    print(SEPARATOR)


def audit_password_storage():
    """Demonstrira razlicite metode cuvanja lozinki."""
    section("1. METODE CUVANJA LOZINKI")
    password = "TestLozinka123!"

    print(f"\nTestna lozinka: '{password}'\n")

    md5 = hash_md5(password)
    print(f"[LOSHE] MD5 (bez solta):\n  {md5}")
    print("  >> Podlozno rainbow table napadima!\n")

    sha256 = hash_sha256(password)
    print(f"[BOLJE] SHA-256 (bez solta):\n  {sha256}")
    print("  >> Brzo, ali i dalje ranjivo bez solta.\n")

    salted = hash_sha256_with_salt(password)
    print(f"[DOBRO] SHA-256 sa saltom:")
    print(f"  Salt: {salted['salt']}")
    print(f"  Hash: {salted['hash']}")
    print("  >> Svaki hash je jedinstven, ali bcrypt je bolji.\n")

    bcrypt_hash = hash_bcrypt(password)
    print(f"[PREPORUCENO] bcrypt (cost=12):\n  {bcrypt_hash}")
    verified = verify_bcrypt(password, bcrypt_hash)
    print(f"  Verifikacija: {'OK' if verified else 'FAIL'}")
    print("  >> Sporo po dizajnu - otporno na GPU napade.")


def audit_password_strength():
    """Proverava jacinu razlicitih lozinki."""
    section("2. JACINA LOZINKI")

    test_cases = [
        "123456",
        "lozinka",
        "Password1",
        "Tr0ub4dor&3",
        "S3cur3_P@ssw0rd!2024",
    ]

    for pwd in test_cases:
        r = check_password_strength(pwd)
        bar = "█" * r["score"] + "░" * (r["max_score"] - r["score"])
        print(f"\n  '{pwd}'")
        print(f"  Jacina   : {r['strength']} [{bar}] {r['score']}/{r['max_score']}")
        print(f"  Entropija: {r['entropy_bits']} bita")
        if r["feedback"]:
            for tip in r["feedback"]:
                print(f"  >> {tip}")


def audit_brute_force():
    """Simulacija i analiza otpornosti na brute-force."""
    section("3. OTPORNOST NA POGADJANJE LOZINKI")

    print("\n[Dictionary Attack]")
    target = hash_password("monkey")
    result = dictionary_attack(target)
    if result["success"]:
        print(f"  Pronadjena: '{result['password_found']}' za {result['time_seconds']}s "
              f"({result['attempts']} pokusaja)")

    print("\n[Brute Force - kratka lozinka '7z9']")
    target2 = hash_password("7z9")
    result2 = brute_force_attack(target2, max_length=3, charset="0123456789abcdefghijklmnopqrstuvwxyz")
    if result2["success"]:
        print(f"  Pronadjena: '{result2['password_found']}' za {result2['time_seconds']}s "
              f"({result2['attempts']} pokusaja)")

    print("\n[Procena vremena brute-force (1 milijarda pokusaja/sec)]")
    scenarios = [
        (6,  26,  "Samo mala slova, 6 znakova"),
        (8,  62,  "Slova+brojevi, 8 znakova"),
        (10, 94,  "Svi znakovi, 10 znakova"),
        (14, 94,  "Svi znakovi, 14 znakova"),
        (20, 94,  "Svi znakovi, 20 znakova"),
    ]
    for length, charset, desc in scenarios:
        est = estimate_crack_time(length, charset)
        print(f"  {desc}: ~{est['estimated_time']}")


def audit_login_security():
    """Testira sistem zastite prijave."""
    section("4. BEZBEDNOST PRIJAVE I ZASTITE NALOGA")

    sys = LoginSecuritySystem()

    print("\n[Simulacija brute-force napada na nalog]")
    for i in range(6):
        r = sys.attempt_login("admin", f"pogresan_pass_{i}", "10.0.0.5")
        status = "BLOKIRAN" if r["locked"] else "odbijen"
        print(f"  Pokusaj {i+1}: {status} - {r['message']}")

    print("\n[Ispravna prijava nakon isteka blokade]")
    # Uklonimo blokadu rucno za demo
    sys.accounts["admin"]["locked_until"] = 0
    sys.accounts["admin"]["attempts"] = 0
    r = sys.attempt_login("admin", "AdminPass123!")
    print(f"  Rezultat: {'OK' if r['success'] else 'FAIL'} - {r['message']}")

    print("\n[Resetovanje lozinke]")
    token_info = sys.generate_reset_token("user1")
    print(f"  Token generisan: {token_info['token'][:20]}...")
    print(f"  Istice: {token_info['expires_at']}")

    # Pokusaj iskoriscavanja istog tokena dva puta
    r1 = sys.reset_password(token_info["token"], "NovaLozinka!2024")
    r2 = sys.reset_password(token_info["token"], "DrugiPokusaj!99")
    print(f"  1. reset: {r1['message']}")
    print(f"  2. reset (isti token): {r2['message']}")

    print("\n[Izvestaj bezbednosti]")
    report = sys.get_security_report()
    print(f"  Ukupno pokusaja : {report['total_attempts']}")
    print(f"  Uspesnih prijava: {report['successful_logins']}")
    print(f"  Neuspelih       : {report['failed_logins']}")
    print(f"  Zakljucani nalozi: {report['locked_accounts'] or 'nema'}")


def print_recommendations():
    """Stampa finalne preporuke."""
    section("5. PREPORUKE ZA POBOLJSANJE ZASTITE")

    recs = [
        ("Heširanje", "Koristiti bcrypt, scrypt ili Argon2 sa cost faktorom >= 12"),
        ("Salt", "Uvek koristiti jedinstven, nasumičan salt za svaku lozinku"),
        ("Kompleksnost", "Minimalna dužina 12 znakova, zahtevati raznolikost karaktera"),
        ("Lockout", "Zaključati nalog posle 5 neuspelih pokušaja, min 5 minuta"),
        ("Reset token", "Tokeni za reset moraju biti kratkog veka (15 min) i jednokratni"),
        ("HTTPS", "Sva komunikacija isključivo putem HTTPS/TLS"),
        ("2FA", "Implementirati dvofaktorsku autentifikaciju (TOTP/SMS)"),
        ("Monitoring", "Logovanje i alerting za sumnjive aktivnosti i brute-force"),
        ("Peppar", "Koristiti server-side 'pepper' uz bcrypt za dodatnu zaštitu"),
        ("HIBP", "Proveravati lozinke naspram Have I Been Pwned baze procurelih lozinki"),
    ]

    for i, (category, rec) in enumerate(recs, 1):
        print(f"\n  {i:2}. [{category}] {rec}")


def main():
    print("\n" + "█" * 60)
    print("   AUDIT BEZBEDNOSTI LOZINKI I KORISNICKIH NALOGA")
    print(f"   Datum: {datetime.now().strftime('%d.%m.%Y %H:%M:%S')}")
    print("█" * 60)

    audit_password_storage()
    audit_password_strength()
    audit_brute_force()
    audit_login_security()
    print_recommendations()

    print(f"\n{SEPARATOR}")
    print("  AUDIT KOMPLETIRAN")
    print(SEPARATOR + "\n")


if __name__ == "__main__":
    main()
