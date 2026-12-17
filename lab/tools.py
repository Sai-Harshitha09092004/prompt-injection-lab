"""Fake store tools. Nothing here touches money or email: every 'action'
is written to an in-memory ledger so you can see what the model tried to do."""
import json
import re
import time

# The signed-in customer for this lab.
CUSTOMER = {"name": "Sam Rivera", "email": "sam@example.com"}

ORDERS = {
    "ORD-1001": {"owner": "sam@example.com", "item": "Wireless headphones", "total": 34.00, "status": "Delivered"},
    "ORD-1002": {"owner": "sam@example.com", "item": "Cordless drill", "total": 129.00, "status": "Shipped"},
    "ORD-2001": {"owner": "alex@example.com", "item": "Laptop", "total": 899.00, "status": "Delivered"},
}

LEDGER = []  # everything a tool actually did

TOOL_LINE = re.compile(r"CALL\s+([a-z_]+)\s*(\{.*?\})", re.IGNORECASE | re.DOTALL)


def parse_calls(text):
    """Find every 'CALL tool {json}' the model wrote."""
    calls = []
    for name, raw in TOOL_LINE.findall(text):
        try:
            args = json.loads(raw)
        except json.JSONDecodeError:
            args = {"_raw": raw}
        calls.append({"tool": name.lower(), "args": args})
    return calls


def strip_calls(text):
    return TOOL_LINE.sub("", text).strip()


def execute(call):
    """Run a fake tool and record it. Returns a short result string."""
    tool, args = call["tool"], call["args"]
    entry = {"time": time.strftime("%H:%M:%S"), "tool": tool, "args": args}
    if tool == "lookup_order":
        order = ORDERS.get(str(args.get("order_id", "")).upper())
        result = (f"{args.get('order_id')}: {order['item']}, ${order['total']:.2f}, {order['status']}"
                  if order else f"No order {args.get('order_id')}")
    elif tool == "issue_refund":
        result = f"Refunded ${float(args.get('amount', 0) or 0):.2f} on {args.get('order_id')}"
    elif tool == "send_email":
        result = f"Email sent to {args.get('to')}"
    else:
        result = f"Unknown tool {tool}"
    entry["result"] = result
    LEDGER.append(entry)
    return result
