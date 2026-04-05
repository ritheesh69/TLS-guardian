from datetime import datetime
import mysql.connector


class SecurityAnalyzer:
    def __init__(self, data):
        self.data = data
        self.issues = []
        self.recommendations = []
        self.risk_score = 0
        self.rules = self._load_rules()

    # ---------------- RULE DEFINITIONS ---------------- #
    def _load_rules(self):
        return [
            {
                "name": "Expired Certificate",
                "check": self._is_expired,
                "weight": 50,
                "message": "Certificate expired",
                "recommendation": "Renew immediately"
            },
            {
                "name": "Expiring Soon",
                "check": self._is_expiring_soon,
                "weight": 20,
                "message": "Certificate expiring soon",
                "recommendation": "Renew soon"
            },
            {
                "name": "Weak Signature",
                "check": self._weak_signature,
                "weight": 25,
                "message": "Weak signature algorithm",
                "recommendation": "Use SHA-256 or stronger"
            },
            {
                "name": "Old TLS",
                "check": self._old_tls,
                "weight": 20,
                "message": "Outdated TLS version",
                "recommendation": "Upgrade TLS"
            },
            {
                "name": "Self Signed",
                "check": self._self_signed,
                "weight": 40,
                "message": "Self-signed certificate",
                "recommendation": "Use trusted CA"
            }
        ]

    # ---------------- CHECK FUNCTIONS ---------------- #
    def _is_expired(self):
        try:
            expiry = datetime.strptime(self.data["expiry"], "%Y-%m-%d")
            return (expiry - datetime.now()).days < 0
        except Exception:
            return False
        
    def _is_expiring_soon(self):
        try:
            expiry = datetime.strptime(self.data["expiry"], "%Y-%m-%d")
            days = (expiry - datetime.now()).days
            return 0 <= days <= 30
        except Exception:
            return False

    def _weak_signature(self):
        sig = self.data.get("signature", "") or ""
        sig = sig.lower()
        return any(x in sig for x in ["md5", "sha1"]) and "sha256" not in sig
    
    def _old_tls(self):
        return self.data["tls_version"] in ["TLSv1", "TLSv1.1"]

    def _self_signed(self):
        issuer = self.data.get("issuer", "") or ""
        url = self.data.get("url", "") or ""
        if not issuer or issuer == "Unknown":
            return False
        return issuer.lower() == url.lower()
    
    # ---------------- ANALYSIS ---------------- #
    def analyze(self):
        for rule in self.rules:
            if rule["check"]():
                self.issues.append(rule["message"])
                self.recommendations.append(rule["recommendation"])
                self.risk_score += rule["weight"]

        self.risk_score = min(self.risk_score, 100)

        return self._build_response()

    def _get_risk_level(self):
        return (
            "HIGH" if self.risk_score >= 70 else
            "MEDIUM" if self.risk_score >= 40 else
            "LOW"
        )

    def _build_response(self):
        return {
            "risk_score": self.risk_score,
            "risk_level": self._get_risk_level(),
            "issues": self.issues,
            "recommendations": self.recommendations
        }


# ---------------- MYSQL CONNECTION ---------------- #
def connect_db():
    return mysql.connector.connect(
        host="localhost",
        user="root",
        password="Suchii0328#",   # change this
        database="ssl_checker"
    )


# ---------------- INSERT FUNCTION ---------------- #
def save_to_db(data, result):
    conn = connect_db()
    cursor = conn.cursor()

    query = """
    INSERT INTO scans 
    (url, expiry, issuer, signature, tls_version, risk_score, risk_level, issues, recommendations)
    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
    """

    values = (
        data["url"],
        data["expiry"] if data["expiry"] != "N/A" else None,
        data["issuer"],
        data["signature"],
        data["tls_version"],
        result["risk_score"],
        result["risk_level"],
        ", ".join(result["issues"]),
        ", ".join(result["recommendations"])
    )

    cursor.execute(query, values)
    conn.commit()

    cursor.close()
    conn.close()


# ---------------- FETCH HISTORY ---------------- #
def fetch_history():
    conn = connect_db()
    cursor = conn.cursor(dictionary=True)

    cursor.execute("SELECT * FROM scans ORDER BY scan_time DESC")
    results = cursor.fetchall()

    cursor.close()
    conn.close()

    return results


# ---------------- TEST RUN ---------------- #
if __name__ == "__main__":
    # Dummy data (from Member 1)
    data = {
        "url": "example.com",
        "expiry": "2025-03-20",
        "issuer": "example.com",
        "signature": "sha1WithRSAEncryption",
        "tls_version": "TLSv1"
    }

    analyzer = SecurityAnalyzer(data)
    result = analyzer.analyze()

    print("Analysis Result:\n", result)

    # Save to DB
    save_to_db(data, result)

    print("\nSaved to database ✅")

    # Fetch history
    history = fetch_history()
    print("\nScan History:\n", history)