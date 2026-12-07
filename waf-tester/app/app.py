#!/usr/bin/env python3
"""
Vulnerable Flask application for WAF testing.
Contains intentional injection points for educational purposes.
"""

from flask import Flask, request, render_template_string

app = Flask(__name__)

SEARCH_TEMPLATE = """
<h2>Search Results</h2>
<p>You searched for: {{ query }}</p>
"""

PAGE_TEMPLATE = """
<h2>Page</h2>
<p>Displaying: {{ name }}</p>
"""


@app.route("/search")
def search():
    query = request.args.get("q", "")
    return render_template_string(SEARCH_TEMPLATE, query=query)


@app.route("/page")
def page():
    name = request.args.get("name", "")
    return render_template_string(PAGE_TEMPLATE, name=name)


@app.route("/login", methods=["POST"])
def login():
    username = request.form.get("username", "")
    password = request.form.get("password", "")
    return f"<h2>Login Attempt</h2><p>User: {username}</p>"


@app.route("/")
def index():
    return "<h2>Vulnerable App</h2><p>Endpoints: /search?q=, /page?name=, /login (POST)</p>"


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)