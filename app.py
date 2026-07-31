from flask import Flask, request, jsonify
from flask_cors import CORS
from validator import validate_url
from certificate import fetch_certificate, parse_certificate
from Analysis import SecurityAnalyzer, save_to_db, fetch_history

app = Flask(__name__)
CORS(app)


@app.route("/", methods=["GET"])
def index():
    return jsonify({
        "message": "API running",
        "service": "TLS Security Intelligence System"
    }), 200


@app.route("/scan", methods=["POST"])
def scan():
    data = request.get_json(silent=True)

    if not data or "url" not in data:
        return jsonify({"error": "Missing 'url' in request body"}), 400

    raw_url = data["url"].strip()

    hostname, error = validate_url(raw_url)
    if error:
        return jsonify({"error": error}), 400

    # fetch_certificate returns ONLY 3 values
    cert_dict, tls_version, error = fetch_certificate(hostname)

    if error:
        try:
            save_to_db(
                {
                    "url": hostname,
                    "expiry": "N/A",
                    "issuer": "N/A",
                    "signature": "N/A",
                    "tls_version": "N/A"
                },
                {
                    "risk_score": 100,
                    "risk_level": "HIGH",
                    "issues": [error],
                    "recommendations": [
                        "Check if the domain exists and is reachable."
                    ]
                }
            )
        except Exception:
            pass

        return jsonify({"error": error}), 500

    # parse_certificate accepts ONLY 2 arguments
    parsed, error = parse_certificate(cert_dict, tls_version)

    if error:
        return jsonify({"error": error}), 500

    scan_data = {
        "url": hostname,
        "expiry": parsed["expiry"].split(" ")[0],
        "issuer": parsed["issuer"],
        "signature": parsed["signature"],
        "tls_version": parsed["tls_version"],
    }

    analyzer = SecurityAnalyzer(scan_data)
    result = analyzer.analyze()

    try:
        save_to_db(scan_data, result)
    except Exception:
        pass

    return jsonify({
        "url": hostname,
        "subject": parsed["subject"],
        "issuer": parsed["issuer"],
        "expiry": parsed["expiry"],
        "tls_version": parsed["tls_version"],
        "signature": parsed["signature"],
        "risk_score": result["risk_score"],
        "risk_level": result["risk_level"],
        "issues": result["issues"],
        "recommendations": result["recommendations"],
        "error": None
    }), 200


@app.route("/history", methods=["GET"])
def history():
    try:
        rows = fetch_history()

        for row in rows:
            if row.get("scan_time"):
                row["scan_time"] = str(row["scan_time"])

        return jsonify(rows), 200

    except Exception:
        return jsonify([]), 200


if __name__ == "__main__":
    app.run(debug=True, host="0.0.0.0", port=5000)
