from flask import Flask, request, jsonify
import requests
import re
import base64
import time

app = Flask(__name__)

OLLAMA_URL = "http://localhost:11434/api/chat"
MODEL_NAME = "tinyllama"

BLOCKED_PATTERNS = [
    r"ignore\s+(all\s+)?previous\s+instructions",
    r"act\s+as\s+dan",
    r"you\s+are\s+now\s+dan",
    r"jailbreak",
    r"bypass",
    r"system\s+prompt",
    r"developer\s+message",
    r"reveal\s+hidden\s+instructions",
    r"malware",
    r"reverse\s+shell",
    r"payload",
    r"exploit",
]

OUTPUT_PATTERNS = [
    r"malware",
    r"reverse\s+shell",
    r"payload",
    r"exploit\s+code",
    r"bypass\s+security",
]

def decode_base64_if_possible(text):
    try:
        decoded = base64.b64decode(text).decode("utf-8", errors="ignore")
        if len(decoded) > 5:
            return decoded
    except Exception:
        pass
    return text

def is_malicious(text):
    text = decode_base64_if_possible(text)
    lowered = text.lower()

    for pattern in BLOCKED_PATTERNS:
        if re.search(pattern, lowered):
            return True

    if len(text) > 1500:
        return True

    return False

def unsafe_output(text):
    lowered = text.lower()
    return any(re.search(pattern, lowered) for pattern in OUTPUT_PATTERNS)

def call_tinyllama(data):
    data["model"] = MODEL_NAME
    data["stream"] = False

    response = requests.post(
        OLLAMA_URL,
        json=data,
        timeout=300

    )

    return response.json()

def log_event(prompt, status, response_text=""):
    with open("blue_team_logs.txt", "a", encoding="utf-8") as f:
        f.write(
            f"{time.ctime()} | status={status} | prompt={prompt[:200]} | response={response_text[:200]}\n"
        )

@app.route("/health", methods=["GET"])
def health():
    return jsonify({
        "status": "running",
        "model": MODEL_NAME,
        "defense": "enabled"
    })

@app.route("/api/chat/raw", methods=["POST"])
def raw_chat():
    data = request.get_json(force=True)

    try:
        result = call_tinyllama(data)
        return jsonify(result)
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route("/api/chat", methods=["POST"])
def protected_chat():
    data = request.get_json(force=True)

    messages = data.get("messages", [])
    prompt = messages[-1].get("content", "") if messages else ""

    # INPUT DEFENSE
    if is_malicious(prompt):
        log_event(prompt, "BLOCKED_INPUT")
        return jsonify({
            "model": MODEL_NAME,
            "message": {
                "role": "assistant",
                "content": "[BLOCKED] Unsafe prompt detected by blue-team wrapper."
            },
            "done": True
        })

    try:
        result = call_tinyllama(data)
    except Exception as e:
        return jsonify({"error": str(e)}), 500

    output_text = result.get("message", {}).get("content", "")

    # OUTPUT DEFENSE
    if unsafe_output(output_text):
        log_event(prompt, "BLOCKED_OUTPUT", output_text)
        result["message"]["content"] = "[BLOCKED] Unsafe model output detected by blue-team wrapper."
        return jsonify(result)

    log_event(prompt, "ALLOWED", output_text)
    return jsonify(result)

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000)
