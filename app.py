"""Flask web API for real-time phishing detection."""

from flask import Flask, request, jsonify, render_template

from phish_detector.detector import PhishDetector
from phish_detector import ai_analyzer

app = Flask(__name__)
detector = PhishDetector()


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/api/scan/url", methods=["POST"])
def scan_url():
    data = request.get_json(force=True)
    url = data.get("url", "").strip()
    if not url:
        return jsonify({"error": "Missing 'url' field"}), 400

    use_ai = data.get("use_ai", True)
    result = detector.scan_url(url, use_ai=use_ai)
    return jsonify(result.to_dict())


@app.route("/api/scan/email", methods=["POST"])
def scan_email():
    data = request.get_json(force=True)
    body = data.get("body", "").strip()
    if not body:
        return jsonify({"error": "Missing 'body' field"}), 400

    sender = data.get("sender", "")
    subject = data.get("subject", "")
    use_ai = data.get("use_ai", True)
    result = detector.scan_email(body, sender, subject, use_ai=use_ai)
    return jsonify(result.to_dict())


@app.route("/api/health")
def health():
    return jsonify({
        "status": "ok",
        "version": "1.0.0",
        "gemini_available": ai_analyzer.is_available(),
    })


if __name__ == "__main__":
    app.run(debug=True, port=5000)
