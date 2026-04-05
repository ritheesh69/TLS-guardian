
# # from flask import Flask, request, jsonify
# # from utils.validator import validate_url
# # from utils.certificate import fetch_certificate, parse_certificate

# # app = Flask(__name__)

# # try:
# #     from flask_cors import CORS
# #     CORS(app)
# # except ImportError:
# #     @app.after_request
# #     def add_cors_headers(response):
# #         response.headers["Access-Control-Allow-Origin"] = "*"
# #         response.headers["Access-Control-Allow-Headers"] = "Content-Type"
# #         response.headers["Access-Control-Allow-Methods"] = "GET, POST, OPTIONS"
# #         return response



# # @app.route("/", methods=["GET"])
# # def index():
# #     return jsonify({"message": "API running", "service": "TLS Security Intelligence System"}), 200


# # @app.route("/scan", methods=["POST"])
# # def scan():

# #     data = request.get_json(silent=True)
# #     if not data or "url" not in data:
# #         return jsonify({
# #             "url": None,
# #             "expiry": None,
# #             "issuer": None,
# #             "subject": None,
# #             "signature": None,
# #             "tls_version": None,
# #             "error": "Request body must be JSON with a 'url' field."
# #         }), 400

# #     raw_url = data["url"].strip()

# #     hostname, validation_error = validate_url(raw_url)
# #     if validation_error:
# #         return jsonify({
# #             "url": raw_url,
# #             "expiry": None,
# #             "issuer": None,
# #             "subject": None,
# #             "signature": None,
# #             "tls_version": None,
# #             "error": validation_error
# #         }), 400

# #     raw_cert, tls_version, fetch_error = fetch_certificate(hostname)
# #     if fetch_error:
# #         return jsonify({
# #             "url": raw_url,
# #             "expiry": None,
# #             "issuer": None,
# #             "subject": None,
# #             "signature": None,
# #             "tls_version": None,
# #             "error": fetch_error
# #         }), 502

# #     cert_data, parse_error = parse_certificate(raw_cert, tls_version)
# #     if parse_error:
# #         return jsonify({
# #             "url": raw_url,
# #             "expiry": None,
# #             "issuer": None,
# #             "subject": None,
# #             "signature": None,
# #             "tls_version": None,
# #             "error": parse_error
# #         }), 500

# #     return jsonify({
# #         "url": raw_url,
# #         "expiry": cert_data["expiry"],
# #         "issuer": cert_data["issuer"],
# #         "subject": cert_data["subject"],
# #         "signature": cert_data["signature"],
# #         "tls_version": cert_data["tls_version"],
# #         "error": None
# #     }), 200


# # if __name__ == "__main__":
# #     print("Starting TLS Security Intelligence System...")
# #     print("API available at: http://localhost:5000")
# #     app.run(debug=True, host="0.0.0.0", port=5000)
# from flask import Flask, request, jsonify
# from utils.validator import validate_url
# from utils.certificate import fetch_certificate, parse_certificate

# app = Flask(__name__)


# @app.route("/", methods=["GET"])
# def index():
#     return jsonify({
#         "message": "API running",
#         "service": "TLS Security Intelligence System"
#     }), 200


# @app.route("/scan", methods=["POST"])
# def scan():

#     data = request.get_json(silent=True)

#     if not data or "url" not in data:
#         return jsonify({
#             "url": None,
#             "subject": None,
#             "issuer": None,
#             "expiry": None,
#             "tls_version": None,
#             "signature": None,
#             "error": "Missing 'url' in request body"
#         }), 400

#     raw_url = data.get("url")

#     hostname, error = validate_url(raw_url)
#     if error:
#         return jsonify({
#             "url": raw_url,
#             "subject": None,
#             "issuer": None,
#             "expiry": None,
#             "tls_version": None,
#             "signature": None,
#             "error": error
#         }), 400

#     cert_dict, cert_der, tls_version, error = fetch_certificate(hostname)

#     if error:
#         return jsonify({
#             "url": hostname,
#             "subject": None,
#             "issuer": None,
#             "expiry": None,
#             "tls_version": None,
#             "signature": None,
#             "error": error
#         }), 500

#     parsed, error = parse_certificate(cert_dict, cert_der, tls_version)

#     if error:
#         return jsonify({
#             "url": hostname,
#             "subject": None,
#             "issuer": None,
#             "expiry": None,
#             "tls_version": None,
#             "signature": None,
#             "error": error
#         }), 500

#     return jsonify({
#         "url": hostname,
#         "subject": parsed.get("subject"),
#         "issuer": parsed.get("issuer"),
#         "expiry": parsed.get("expiry"),
#         "tls_version": parsed.get("tls_version"),
#         "signature": parsed.get("signature"),
#         "error": None
#     }), 200


# if __name__ == "__main__":
#     app.run(debug=True)


from flask import Flask, request, jsonify
from flask_cors import CORS
from utils.validator import validate_url
from utils.certificate import fetch_certificate, parse_certificate
from Analysis import SecurityAnalyzer, save_to_db, fetch_history

app = Flask(__name__)
CORS(app)

@app.route("/", methods=["GET"])
def index():
    return jsonify({"message": "API running", "service": "TLS Security Intelligence System"}), 200

@app.route("/scan", methods=["POST"])
def scan():
    data = request.get_json(silent=True)
    if not data or "url" not in data:
        return jsonify({"error": "Missing 'url' in request body"}), 400

    raw_url = data.get("url", "").strip()
    hostname, error = validate_url(raw_url)
    if error:
        return jsonify({"error": error}), 400

    cert_dict, cert_der, tls_version, error = fetch_certificate(hostname)
    if error:
        # Save failed scan to history
        try:
            save_to_db(
                {"url": hostname, "expiry": "N/A", "issuer": "N/A", "signature": "N/A", "tls_version": "N/A"},
                {"risk_score": 100, "risk_level": "HIGH", "issues": [error], "recommendations": ["Check if domain is valid and reachable"]}
            )
        except Exception:
            pass
        return jsonify({"error": error}), 500
    parsed, error = parse_certificate(cert_dict, cert_der, tls_version)
    if error:
        return jsonify({"error": error}), 500

    # Run security analysis
    scan_data = {
        "url": hostname,
        "expiry": parsed["expiry"].split(" ")[0],  # trim to YYYY-MM-DD
        "issuer": parsed["issuer"],
        "signature": parsed["signature"],
        "tls_version": parsed["tls_version"],
    }

    analyzer = SecurityAnalyzer(scan_data)
    result = analyzer.analyze()

    try:
        save_to_db(scan_data, result)
    except Exception:
        pass  # don't crash if DB is unavailable

    return jsonify({
        "url": hostname,
        "subject": parsed.get("subject"),
        "issuer": parsed.get("issuer"),
        "expiry": scan_data["expiry"],
        "tls_version": parsed.get("tls_version"),
        "signature": parsed.get("signature"),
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
        # convert datetime objects to strings for JSON
        for row in rows:
            if row.get("scan_time"):
                row["scan_time"] = str(row["scan_time"])
        return jsonify(rows), 200
    except Exception as e:
        return jsonify([]), 200  # return empty list if DB down

if __name__ == "__main__":
    app.run(debug=True, host="0.0.0.0", port=5000)

