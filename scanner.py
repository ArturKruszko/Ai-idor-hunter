import argparse
import json
import requests

OLLAMA_URL = "http://localhost:11434/api/generate"
MODEL_NAME = "idor-hunter"

IGNORED_EXTENSIONS = (
    ".js",
    ".css",
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".svg",
    ".woff",
    ".woff2",
    ".ico",
    ".ttf",
    ".map",
)

SENSITIVE_HEADERS = {
    "authorization",
    "cookie",
    "set-cookie",
    "x-xsrf-token",
    "x-csrf-token",
}

def parse_har_file(har_path):
    with open(har_path, "r", encoding="utf-8", errors="ignore") as f:
        har_data = json.load(f)

    entries = har_data.get("log", {}).get("entries", [])
    cleaned_exchanges = []
    seen_signatures = set()

    for entry in entries:
        req = entry.get("request", {})
        res = entry.get("response", {})

        method = req.get("method", "GET")
        url = req.get("url", "")
        path_only = url.split("?")[0].lower()

        if any(path_only.endswith(ext) for ext in IGNORED_EXTENSIONS):
            continue

        query_keys = sorted([q.get("name", "") for q in req.get("queryString", [])])
        sig = f"{method}:{path_only}:{','.join(query_keys)}"
        if sig in seen_signatures:
            continue
        seen_signatures.add(sig)

        # 1. Przygotowanie żądania (Request)
        headers_lines = []
        for h in req.get("headers", []):
            name = h.get("name", "")
            val = h.get("value", "")
            if name.lower() in SENSITIVE_HEADERS:
                val = "<REDACTED>"
            if name.lower() in {
                "host",
                "authorization",
                "cookie",
                "content-type",
            } or name.lower().startswith("x-"):
                headers_lines.append(f"{name}: {val}")

        req_body = req.get("postData", {}).get("text", "")
        raw_req = (
            f"{method} {url} HTTP/1.1\n"
            + "\n".join(headers_lines)
            + (f"\n\n{req_body}" if req_body else "")
        )

        # 2. Przygotowanie faktycznej odpowiedzi serwera (Response)
        status = res.get("status", 0)
        status_text = res.get("statusText", "")
        res_content = res.get("content", {})
        mime_type = res_content.get("mimeType", "unknown")
        res_body = res_content.get("text", "")

        # Przycinamy odpowiedź do 1200 znaków, żeby nie zapchać kontekstu
        res_snippet = res_body[:1200] if res_body else "<EMPTY BODY>"
        raw_res = (
            f"HTTP/1.1 {status} {status_text}\n"
            f"Content-Type: {mime_type}\n\n"
            f"{res_snippet}"
        )

        full_exchange = (
            f"=== ACTUAL HTTP REQUEST ===\n{raw_req[:2200]}\n\n"
            f"=== ACTUAL HTTP RESPONSE ===\n{raw_res}"
        )
        cleaned_exchanges.append(full_exchange)

    return cleaned_exchanges
def analyze_request(raw_exchange, lang="en"):
    instruction = (
        "You are an elite Bug Bounty Hunter specializing in Access Control and IDOR vulnerabilities. "
        "Analyze the ACTUAL HTTP REQUEST and ACTUAL HTTP RESPONSE provided below. "
        "Base your assessment strictly on the provided evidence—do NOT invent or hallucinate fake responses. "
        "Identify suspect object identifiers, assess the IDOR risk level (HIGH, MEDIUM, or LOW), "
        "explain the vulnerability mechanism, and provide actionable PoC verification steps."
    )
    if lang == "pl":
        instruction += " Provide your final technical report in Polish, keeping the risk tag (HIGH, MEDIUM, or LOW) in English."

    prompt = f"### Instruction:\n{instruction}\n\n### Input:\n{raw_exchange}\n\n### Response:\n"

    payload = {
        "model": MODEL_NAME,
        "prompt": prompt,
        "stream": False,
        "options": {"temperature": 0.1},
    }

    try:
        resp = requests.post(OLLAMA_URL, json=payload, timeout=120)
        resp.raise_for_status()
        return resp.json().get("response", "").strip()
    except Exception as e:
        return f"[ERROR] Ollama connection failed: {e}"

def main():
    parser = argparse.ArgumentParser(
        description="AI-IDOR-Hunter: Passive HAR Traffic Analyzer"
    )
    parser.add_argument(
        "--har", required=True, help="Path to exported .har file"
    )
    parser.add_argument(
        "--lang",
        choices=["en", "pl"],
        default="en",
        help="Report language (en/pl)",
    )
    parser.add_argument(
        "--out", default="report.md", help="Output markdown report path"
    )
    args = parser.parse_args()

    print(f"[*] Parsing HAR file: {args.har}")
    exchanges = parse_har_file(args.har)
    print(f"[+] Found {len(exchanges)} unique API/HTTP endpoints to analyze.")

    findings = []
    risk_keywords = ["HIGH", "MEDIUM", "WYSOK", "ŚREDNI", "SREDNI"]

    for idx, exchange in enumerate(exchanges, 1):
        # Wyciągamy pierwszą linię samego żądania HTTP do wyświetlenia w konsoli
        first_line = exchange.splitlines()[1]
        print(f"[{idx}/{len(exchanges)}] Analyzing: {first_line[:80]}...")
        result = analyze_request(exchange, lang=args.lang)

        if any(word in result.upper() for word in risk_keywords):
            print("    -> [!] POTENTIAL IDOR DETECTED!")
            findings.append((first_line, exchange, result))
        else:
            print("    -> [OK] Low risk / safe.")

    with open(args.out, "w", encoding="utf-8") as f:
        f.write("# AI-IDOR-Hunter Security Audit Report\n\n")
        f.write(
            f"- **Analyzed Unique Endpoints:** {len(exchanges)}\n- **Suspect Findings (HIGH/MEDIUM):** {len(findings)}\n\n---\n\n"
        )
        for idx, (endpoint, exchange, res) in enumerate(findings, 1):
            f.write(f"## {idx}. `{endpoint}`\n\n### AI Analysis\n{res}\n\n")
            f.write(f"### Sanitized HTTP Exchange\n```http\n{exchange}\n```\n\n---\n\n")

    print(
        f"\n[+] Scan complete! Saved {len(findings)} potential IDOR findings to: {args.out}"
    )

if __name__ == "__main__":
    main()
