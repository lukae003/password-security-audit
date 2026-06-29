"""
login_security.py
Bezbednost prijave i zastita naloga:
- Zakljucavanje naloga posle visekratnih neuspelih pokusaja
- Simulacija resetovanja lozinke
- Detekcija sumnjivih aktivnosti
"""

import time
import hashlib
import os
import secrets
from datetime import datetime, timedelta
from collections import defaultdict


class LoginSecuritySystem:
    """
    Sistem za pracenje i zastitu od napada na prijavu.
    """

    MAX_ATTEMPTS = 5           # Maksimalan broj pokusaja
    LOCKOUT_DURATION = 300     # Zakljucavanje na 300 sekundi (5 minuta)
    SUSPICIOUS_THRESHOLD = 10  # Prag za sumnjive aktivnosti

    def __init__(self):
        # Cuva: username -> {"attempts": int, "locked_until": float, "last_attempt": float}
        self.accounts = {}
        # Log svih pokusaja prijave
        self.login_log = []
        # Lozinke korisnika (u produkciji bcrypt hesuirane)
        self._users = {
            "admin": hashlib.sha256("AdminPass123!".encode()).hexdigest(),
            "user1": hashlib.sha256("MyP@ssw0rd".encode()).hexdigest(),
        }
        # Aktivni tokeni za resetovanje lozinke
        self._reset_tokens = {}

    def _get_account_state(self, username: str) -> dict:
        if username not in self.accounts:
            self.accounts[username] = {
                "attempts": 0,
                "locked_until": 0,
                "last_attempt": 0
            }
        return self.accounts[username]

    def is_locked(self, username: str) -> bool:
        """Proverava da li je nalog trenutno zakljucan."""
        state = self._get_account_state(username)
        if state["locked_until"] > time.time():
            return True
        elif state["locked_until"] != 0:
            # Vreme zakljucavanja isteklo - resetuj brojac
            state["attempts"] = 0
            state["locked_until"] = 0
        return False

    def attempt_login(self, username: str, password: str,
                      ip_address: str = "127.0.0.1") -> dict:
        """
        Pokusaj prijave korisnika.
        Vraca recnik sa rezultatom i porukom.
        """
        timestamp = datetime.now().isoformat()
        state = self._get_account_state(username)

        # Provjera zakljucanosti
        if self.is_locked(username):
            remaining = int(state["locked_until"] - time.time())
            log_entry = {
                "timestamp": timestamp, "username": username,
                "ip": ip_address, "success": False,
                "reason": "account_locked"
            }
            self.login_log.append(log_entry)
            return {
                "success": False,
                "message": f"Nalog je zakljucan. Pokusajte za {remaining} sekundi.",
                "locked": True,
                "attempts_used": state["attempts"]
            }

        # Verifikacija lozinke
        pwd_hash = hashlib.sha256(password.encode()).hexdigest()
        correct = self._users.get(username) == pwd_hash

        if correct:
            state["attempts"] = 0
            log_entry = {
                "timestamp": timestamp, "username": username,
                "ip": ip_address, "success": True, "reason": "ok"
            }
            self.login_log.append(log_entry)
            return {
                "success": True,
                "message": "Uspesna prijava.",
                "locked": False,
                "attempts_used": 0
            }
        else:
            state["attempts"] += 1
            state["last_attempt"] = time.time()
            remaining_attempts = self.MAX_ATTEMPTS - state["attempts"]

            if state["attempts"] >= self.MAX_ATTEMPTS:
                state["locked_until"] = time.time() + self.LOCKOUT_DURATION
                log_entry = {
                    "timestamp": timestamp, "username": username,
                    "ip": ip_address, "success": False, "reason": "locked_now"
                }
                self.login_log.append(log_entry)
                return {
                    "success": False,
                    "message": f"Previse neuspelih pokusaja. Nalog zakljucan na {self.LOCKOUT_DURATION}s.",
                    "locked": True,
                    "attempts_used": state["attempts"]
                }

            log_entry = {
                "timestamp": timestamp, "username": username,
                "ip": ip_address, "success": False, "reason": "wrong_password"
            }
            self.login_log.append(log_entry)
            return {
                "success": False,
                "message": f"Pogresno korisnicko ime ili lozinka. Preostalo pokusaja: {remaining_attempts}.",
                "locked": False,
                "attempts_used": state["attempts"]
            }

    def generate_reset_token(self, username: str) -> dict:
        """
        Generise siguran token za resetovanje lozinke.
        Token istice za 15 minuta.
        """
        if username not in self._users:
            return {"success": False, "message": "Korisnik ne postoji."}

        token = secrets.token_urlsafe(32)
        expires_at = datetime.now() + timedelta(minutes=15)
        self._reset_tokens[token] = {
            "username": username,
            "expires_at": expires_at,
            "used": False
        }
        reset_link = f"https://example.com/reset-password?token={token}"
        return {
            "success": True,
            "token": token,
            "reset_link": reset_link,
            "expires_at": expires_at.isoformat(),
            "message": f"Token generisan. Istice: {expires_at.strftime('%H:%M:%S')}"
        }

    def reset_password(self, token: str, new_password: str) -> dict:
        """
        Resetuje lozinku koristeci validan token.
        """
        if token not in self._reset_tokens:
            return {"success": False, "message": "Nevazeci token."}

        token_data = self._reset_tokens[token]

        if token_data["used"]:
            return {"success": False, "message": "Token je vec iskoriscen."}

        if datetime.now() > token_data["expires_at"]:
            del self._reset_tokens[token]
            return {"success": False, "message": "Token je istekao."}

        # Postavi novu lozinku
        username = token_data["username"]
        self._users[username] = hashlib.sha256(new_password.encode()).hexdigest()
        token_data["used"] = True

        return {
            "success": True,
            "message": f"Lozinka za '{username}' je uspesno promenjena."
        }

    def get_security_report(self) -> dict:
        """Generise izvestaj o bezbednosti prijava."""
        total = len(self.login_log)
        successful = sum(1 for e in self.login_log if e["success"])
        failed = total - successful
        locked_accounts = [u for u, s in self.accounts.items()
                          if s["locked_until"] > time.time()]

        # IP adrese sa vise od threshold neuspelih pokusaja
        ip_failures = defaultdict(int)
        for entry in self.login_log:
            if not entry["success"]:
                ip_failures[entry["ip"]] += 1
        suspicious_ips = {ip: cnt for ip, cnt in ip_failures.items()
                         if cnt >= self.SUSPICIOUS_THRESHOLD}

        return {
            "total_attempts": total,
            "successful_logins": successful,
            "failed_logins": failed,
            "locked_accounts": locked_accounts,
            "suspicious_ips": suspicious_ips,
            "report_generated": datetime.now().isoformat()
        }


if __name__ == "__main__":
    print("=== BEZBEDNOST PRIJAVE ===\n")
    sys = LoginSecuritySystem()

    # Simulacija napada
    print("Simulacija brute-force napada na 'admin':")
    for i in range(7):
        result = sys.attempt_login("admin", f"pogresna{i}", "192.168.1.100")
        print(f"  Pokusaj {i+1}: {result['message']}")

    print()

    # Resetovanje lozinke
    print("Resetovanje lozinke:")
    token_info = sys.generate_reset_token("user1")
    print(f"  {token_info['message']}")
    reset_result = sys.reset_password(token_info["token"], "NovaJakLozinka!99")
    print(f"  Reset: {reset_result['message']}")

    print()
    report = sys.get_security_report()
    print(f"Izvestaj: {report['total_attempts']} ukupno, "
          f"{report['failed_logins']} neuspelih, "
          f"zakljucani: {report['locked_accounts']}")
