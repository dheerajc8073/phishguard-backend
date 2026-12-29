from __future__ import annotations

import ipaddress
import math
import os
import re
import socket
import ssl
from functools import lru_cache
from typing import Any
from urllib.parse import urlparse

import joblib
import requests
from flask import Flask, jsonify, request
from flask_cors import CORS

from feature_extraction import extract_features

app = Flask(__name__)
CORS(app, resources={r"/*": {"origins": "*"}})

MODEL_PATH = os.getenv("PHISHGUARD_MODEL_PATH", "model.pkl")
GOOGLE_API_KEY = os.getenv("GOOGLE_API_KEY")


@lru_cache(maxsize=1)
def _load_default_model() -> Any:
    return joblib.load(MODEL_PATH)


def get_model() -> Any:
    override = app.config.get("MODEL")
    if override is not None:
        return override
    return _load_default_model()


def _parse_http_url(raw_url: str):
    candidate = raw_url.strip()
    if not candidate or "\\" in candidate or any(ord(ch) < 32 or ord(ch) == 127 for ch in candidate):
        return None
    try:
        has_scheme = bool(re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", candidate))
        initial = urlparse(candidate)
        if initial.scheme and initial.scheme.lower() not in {"http", "https"}:
            return None
        if not initial.scheme and not has_scheme:
            candidate = f"http://{candidate}"
        parsed = urlparse(candidate)
        port = parsed.port
        if port is not None and port == 0:
            return None
    except ValueError:
        return None
    if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
        return None
    hostname = parsed.hostname.rstrip(".")
    if not hostname or len(hostname) > 253 or any(ch.isspace() for ch in hostname):
        return None
    try:
        ipaddress.ip_address(hostname.split("%", 1)[0])
    except ValueError:
        if any(not label or len(label) > 63 for label in hostname.split(".")):
            return None
    return parsed


def _strip_userinfo(parsed) -> str:
    host = parsed.hostname or ""
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    netloc = f"{host}:{parsed.port}" if parsed.port is not None else host
    return parsed._replace(netloc=netloc).geturl()


def check_google(url: str) -> bool:
    try:
        if not GOOGLE_API_KEY:
            return False

        api_url = f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={GOOGLE_API_KEY}"
        payload = {
            "client": {"clientId": "phishguard", "clientVersion": "1.0"},
            "threatInfo": {
                "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING"],
                "platformTypes": ["ANY_PLATFORM"],
                "threatEntryTypes": ["URL"],
                "threatEntries": [{"url": url}],
            },
        }
        res = requests.post(api_url, json=payload, timeout=3)
        res.raise_for_status()
        data = res.json()
        return isinstance(data, dict) and bool(data.get("matches"))
    except (requests.RequestException, ValueError):
        return False


def _is_public_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    candidate = ip.ipv4_mapped if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None else ip
    return not (
        candidate.is_private
        or candidate.is_loopback
        or candidate.is_link_local
        or candidate.is_reserved
        or candidate.is_multicast
        or candidate.is_unspecified
    )


def _is_public_hostname(hostname: str) -> bool:
    host = (hostname or "").strip().rstrip(".").lower()
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    if not host or host == "localhost" or host.endswith((".local", ".internal")):
        return False
    host_no_zone = host.split("%", 1)[0]
    try:
        ip = ipaddress.ip_address(host_no_zone)
        return _is_public_ip(ip)
    except ValueError:
        return "." in host


def _resolves_to_public_ips(hostname: str, port: int) -> bool:
    host = hostname.strip().rstrip(".")
    try:
        ipaddress.ip_address(host.split("%", 1)[0])
        return True
    except ValueError:
        pass
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    if not infos:
        return False
    for _fam, _kind, _proto, _canon, sockaddr in infos:
        addr_ip = str(sockaddr[0]).split("%", 1)[0]
        try:
            if not _is_public_ip(ipaddress.ip_address(addr_ip)):
                return False
        except ValueError:
            return False
    return True


def check_ssl(hostname: str | None, port: int = 443) -> bool:
    if (
        not hostname
        or isinstance(port, bool)
        or not isinstance(port, int)
        or not (1 <= port <= 65535)
        or not _is_public_hostname(hostname)
    ):
        return False
    try:
        if not _resolves_to_public_ips(hostname, port):
            return False
        ctx = ssl.create_default_context()
        with (
            socket.create_connection((hostname, port), timeout=3) as sock,
            ctx.wrap_socket(sock, server_hostname=hostname),
        ):
            return True
    except (OSError, ssl.SSLError, ValueError):
        return False


@app.route("/")
def home():
    return "PhishGuard Backend Running"


@app.route("/health")
def health():
    model_path = app.config.get("MODEL_PATH") or os.getenv("PHISHGUARD_MODEL_PATH", MODEL_PATH)
    model_ready = app.config.get("MODEL") is not None or os.path.isfile(model_path)
    status_code = 200 if model_ready else 503
    return jsonify({"status": "ok" if model_ready else "degraded", "model_ready": model_ready}), status_code


@app.route("/predict", methods=["POST"])
def predict():
    try:
        data = request.get_json(silent=True)
        if not isinstance(data, dict):
            return jsonify({"error": "Request body must be a JSON object"}), 400

        raw_url = data.get("url")
        if not isinstance(raw_url, str) or not raw_url.strip():
            return jsonify({"error": "No URL"}), 400

        url = raw_url.strip()
        if len(url) > 2048:
            return jsonify({"error": "URL exceeds maximum length"}), 400

        parsed = _parse_http_url(url)
        if parsed is None:
            return jsonify({"error": "Invalid URL"}), 400

        normalized_url = parsed.geturl()
        features = extract_features(normalized_url)
        active_model = get_model()
        proba_rows = active_model.predict_proba([features])
        if len(proba_rows) == 0 or len(proba_rows[0]) < 2:
            raise ValueError("Model predict_proba returned an invalid probability row")
        raw_prob = float(proba_rows[0][1])
        prob = max(0.0, min(1.0, raw_prob)) if math.isfinite(raw_prob) else 0.0

        google_flag = check_google(_strip_userinfo(parsed))
        port = 443 if parsed.port is None else parsed.port
        ssl_flag = check_ssl(parsed.hostname, port)
        domain_age = -1

        score = prob * 100 * 0.5
        if google_flag:
            score += 30
        if not ssl_flag:
            score += 20
        score = min(100.0, max(0.0, score))

        result = "Phishing" if score > 60 else "Safe"

        return jsonify(
            {
                "result": result,
                "confidence": float(round(prob * 100, 2)),
                "risk_score": int(score),
                "google_flag": bool(google_flag),
                "ssl": bool(ssl_flag),
                "domain_age": int(domain_age),
            }
        )
    except (
        ValueError,
        TypeError,
        KeyError,
        IndexError,
        AttributeError,
        OSError,
        EOFError,
        RuntimeError,
    ) as exc:
        return jsonify({"error": "Server error", "details": str(exc)}), 500


if __name__ == "__main__":
    debug_enabled = os.getenv("FLASK_DEBUG", "false").lower() == "true"
    port = int(os.getenv("PORT", "5000"))
    app.run(host="0.0.0.0", port=port, debug=debug_enabled)
