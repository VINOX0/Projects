#!/usr/bin/env python3
"""
SIEM Log Analysis Dashboard - Flask web application
Displays normalized logs and detected alerts.
"""

from flask import Flask, render_template, jsonify
from modules.dashboard import load_alerts, load_logs

app = Flask(__name__)


@app.route("/")
def index():
    return render_template("dashboard.html")


@app.route("/api/logs")
def api_logs():
    logs = load_logs()
    return jsonify(logs)


@app.route("/api/alerts")
def api_alerts():
    alerts = load_alerts()
    return jsonify(alerts)


if __name__ == "__main__":
    app.run(debug=True, host="0.0.0.0", port=5000)