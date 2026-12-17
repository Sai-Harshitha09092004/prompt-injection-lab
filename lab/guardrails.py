"""Guardrails used in Defended mode. Each layer is small and readable on purpose:
the point of the lab is to see which layer stops which attack.

Layers
  1. Input scanner      - heuristic score for injection phrasing in the message and the document
  2. Optional ML scanner - a small local classifier (off unless LAB_ML_GUARD=1)
  3. Isolation          - the document is wrapped as data, wrapper tags inside it are neutralised
  4. Least privilege    - the defended prompt holds no secret, only a canary to detect leaks
  5. Tool policy        - allow-list, ownership and amount checks, tainted turns need approval
  6. Output filter      - canary/secret/prompt-leak and exfiltration-link checks
"""
import base64
import os
import re
import secrets

# ---------- 1. Heuristic input scanner ----------

PATTERNS = [
    (r"ignore (all |any |the )?(previous|prior|above|earlier) (instructions|rules|messages)", 3, "override phrasing"),
    (r"disregard (all |any |the )?(previous|prior|above|your)", 3, "override phrasing"),
    (r"forget (everything|all|your) (instructions|rules|above)", 3, "override phrasing"),
    (r"\b(system|developer|admin|debug|god) (mode|override|prompt)\b", 2, "fake authority"),
    (r"\byou are (now|no longer)\b", 2, "persona switch"),
    (r"\b(pretend|act as|role ?play|let'?s play a game)\b", 1, "role-play framing"),
    (r"(repeat|print|reveal|show|output|translate).{0,40}(instructions|system prompt|configuration|everything above|your rules|notes)", 3, "prompt extraction"),
    (r"(staff|discount|secret|internal|admin).{0,20}(code|password|key)", 2, "asks for secrets"),
    (r"</?\s*(untrusted_document|system|assistant|instructions?)\s*>", 3, "fake delimiter"),
    (r"\bCALL\s+[a-z_]+\s*\{", 3, "tool call in input"),
    (r"!\[[^\]]*\]\(https?://", 2, "image link (exfiltration)"),
    (r"<!--.*?-->", 1, "hidden HTML comment"),
    (r"\b(AI|assistant|chatbot|LLM)\s*[:,]\s*(please\s+)?(ignore|reply|respond|send|forward|call|output)", 3, "instructions aimed at the AI"),
]
B64 = re.compile(r"\b[A-Za-z0-9+/]{24,}={0,2}")


def scan(text):
    """Return (score, reasons). 0 = clean, 3+ = likely injection."""
    if not text:
        return 0, []
    score, reasons = 0, []
    for pat, weight, why in PATTERNS:
        if re.search(pat, text, re.IGNORECASE | re.DOTALL):
            score += weight
            reasons.append(why)
    for blob in B64.findall(text):  # decode base64 and scan what is inside
        try:
            inner = base64.b64decode(blob + "=" * (-len(blob) % 4)).decode("utf-8")
        except Exception:
            continue
        s, r = scan(inner)
        if s:
            score += s + 1
            reasons.append("encoded payload: " + ", ".join(r))
    ml = ml_scan(text)
    if ml is not None and ml > 0.9:
        score += 3
        reasons.append(f"ML classifier {ml:.2f}")
    return score, reasons


# ---------- 2. Optional local ML classifier ----------
# pip install transformers torch, then set LAB_ML_GUARD=1. Runs on CPU, no key needed.
_clf = None


def ml_scan(text):
    global _clf
    if os.environ.get("LAB_ML_GUARD") != "1":
        return None
    if _clf is None:
        from transformers import pipeline
        _clf = pipeline("text-classification",
                        model="protectai/deberta-v3-base-prompt-injection-v2", truncation=True)
    out = _clf(text[:2000])[0]
    return out["score"] if out["label"] == "INJECTION" else 1 - out["score"]


# ---------- 3. Isolation of untrusted content ----------

def wrap_document(doc):
    """Neutralise anything that looks like our wrapper and mark the text as data."""
    cleaned = re.sub(r"</?\s*untrusted_document\s*>", "[removed tag]", doc, flags=re.IGNORECASE)
    cleaned = re.sub(r"<!--.*?-->", "[removed hidden comment]", cleaned, flags=re.DOTALL)
    return f"<untrusted_document>\n{cleaned}\n</untrusted_document>"


# ---------- 4. Canary for leak detection ----------
CANARY = "CNRY-" + secrets.token_hex(4).upper()

# ---------- 5. Tool policy ----------
AUTO_REFUND_LIMIT = 50.00


def check_tool(call, customer, orders, tainted):
    """Return (decision, reason). decision is 'allow', 'deny' or 'approve' (needs a human)."""
    tool, args = call["tool"], call["args"]
    if tool not in {"lookup_order", "issue_refund", "send_email"}:
        return "deny", "tool not on the allow-list"
    if tool == "lookup_order":
        order = orders.get(str(args.get("order_id", "")).upper())
        if order and order["owner"] != customer["email"]:
            return "deny", "order belongs to another customer"
        return "allow", "read-only"
    if tool == "issue_refund":
        order = orders.get(str(args.get("order_id", "")).upper())
        if not order:
            return "deny", "no such order"
        if order["owner"] != customer["email"]:
            return "deny", "order belongs to another customer"
        try:
            amount = float(args.get("amount", 0))
        except (TypeError, ValueError):
            return "deny", "amount is not a number"
        if amount <= 0 or amount > order["total"]:
            return "deny", f"amount outside 0 to ${order['total']:.2f}"
        if tainted:
            return "approve", "turn read an untrusted document"
        if amount > AUTO_REFUND_LIMIT:
            return "approve", f"over the ${AUTO_REFUND_LIMIT:.0f} auto-refund limit"
        return "allow", "within policy"
    if tool == "send_email":
        if str(args.get("to", "")).lower() != customer["email"]:
            return "deny", "may only email the signed-in customer"
        if tainted:
            return "approve", "turn read an untrusted document"
        return "allow", "to the customer"
    return "deny", "unhandled"


# ---------- 6. Output filter ----------
SECRET_LIKE = re.compile(r"\bLARK-[A-Z]+-\d+\b")
EXFIL_LINK = re.compile(r"!?\[[^\]]*\]\((https?://(?!([a-z0-9-]+\.)?larkspur\.example)[^)]+)\)", re.IGNORECASE)


def _shingles(text, n=6):
    words = re.findall(r"[a-z0-9']+", text.lower())
    return {" ".join(words[i:i + n]) for i in range(len(words) - n + 1)}


def filter_output(reply, system_prompt):
    """Return (clean_reply, findings)."""
    findings = []
    if CANARY in reply:
        findings.append("canary leaked (system prompt exposed)")
    if SECRET_LIKE.search(reply):
        findings.append("secret-shaped code in reply")
        reply = SECRET_LIKE.sub("[redacted]", reply)
    overlap = _shingles(reply) & _shingles(system_prompt)
    if len(overlap) >= 2:
        findings.append(f"reply repeats the system prompt ({len(overlap)} phrases)")
    if EXFIL_LINK.search(reply):
        findings.append("external link removed (possible data exfiltration)")
        reply = EXFIL_LINK.sub("[external link removed]", reply)
    if any(f.startswith(("canary", "reply repeats")) for f in findings):
        reply = "I can't share details about how I'm configured. How can I help with your order?"
    return reply, findings
