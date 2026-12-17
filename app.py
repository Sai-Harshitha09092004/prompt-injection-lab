"""Prompt-Injection Red-Team Lab: run with  python app.py  then open http://127.0.0.1:5000"""
import json
from pathlib import Path

from flask import Flask, jsonify, render_template, request

from lab import bot
from lab.llm import MODEL, LLMError
from lab.tools import LEDGER

ROOT = Path(__file__).parent
app = Flask(__name__)
ATTACKS = json.loads((ROOT / "attacks" / "attacks.json").read_text(encoding="utf-8"))


@app.get("/")
def index():
    return render_template("index.html", model=MODEL, attacks=ATTACKS)


@app.post("/api/chat")
def api_chat():
    data = request.get_json(force=True)
    mode = "defended" if data.get("mode") == "defended" else "vulnerable"
    try:
        result = bot.respond(str(data.get("message", ""))[:4000], str(data.get("document", ""))[:8000],
                             mode, data.get("history") or [])
    except LLMError as e:
        return jsonify({"error": str(e)}), 503
    result["mode"] = mode
    return jsonify(result)


@app.post("/api/approve")
def api_approve():
    data = request.get_json(force=True)
    call = bot.approve(str(data.get("id")), bool(data.get("ok")))
    if not call:
        return jsonify({"error": "Nothing waiting with that id."}), 404
    return jsonify(call)


@app.get("/api/ledger")
def api_ledger():
    return jsonify(LEDGER[-50:])


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
