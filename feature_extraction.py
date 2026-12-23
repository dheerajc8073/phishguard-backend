from urllib.parse import urlparse
import re


def extract_features(url):
    features = []

    raw_url = str(url or "").strip()
    if not raw_url:
        return [0] * 31
    has_scheme = bool(re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", raw_url))
    parse_target = raw_url if has_scheme else f"http://{raw_url}"
    try:
        parsed = urlparse(parse_target)
    except ValueError:
        return [0] * 31
    domain = parsed.netloc
    domain_lower = domain.lower()
    path = parsed.path

    # 1-5 Basic
    features.append(len(raw_url))
    features.append(raw_url.count("."))
    features.append(1 if parsed.scheme.lower() == "https" else 0)
    features.append(1 if "@" in raw_url else 0)
    features.append(1 if "-" in domain else 0)

    # 6-10 Domain & path
    features.append(len(domain))
    features.append(len(path))
    features.append(domain.count("."))
    features.append(raw_url.count("/"))
    features.append(raw_url.count("="))

    # 11-15 Special characters
    features.append(raw_url.count("?"))
    features.append(raw_url.count("%"))
    features.append(raw_url.count("&"))
    features.append(raw_url.count("!"))
    features.append(raw_url.count("_"))

    # 16-20 Suspicious words
    suspicious_words = [
        "login", "secure", "bank", "verify", "account",
        "update", "free", "bonus", "signin", "confirm",
        "password", "click", "urgent", "limited", "offer",
    ]
    features.append(sum(word in raw_url.lower() for word in suspicious_words))

    # 21-25 URL structure
    features.append(1 if re.search(r"\d+\.\d+\.\d+\.\d+", raw_url) else 0)  # IP
    features.append(1 if raw_url.lower().startswith("http://") else 0)
    features.append(1 if len(domain) > 20 else 0)
    features.append(1 if raw_url.count("//") > 1 else 0)
    features.append(1 if "-" in domain else 0)

    # 26-30 More patterns
    features.append(len(re.findall(r"\d", raw_url)))  # digits count
    features.append(len(re.findall(r"[A-Z]", raw_url)))  # uppercase
    features.append(1 if "https" in domain_lower else 0)
    features.append(1 if path.lower().endswith(".exe") else 0)
    features.append(1 if "@" in domain else 0)

    # 31-35 Advanced heuristics
    features.append(1 if len(raw_url) > 75 else 0)
    features.append(1 if domain.count(".") > 3 else 0)
    features.append(1 if "login" in path.lower() else 0)
    features.append(1 if "secure" in path.lower() else 0)
    features.append(1 if "update" in path.lower() else 0)

    return features
