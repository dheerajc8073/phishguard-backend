from unittest.mock import MagicMock, patch

import app as pg_app


class _FakeModel:
    def __init__(self, phish_prob: float):
        self._prob = phish_prob

    def predict_proba(self, rows):
        return [[1.0 - self._prob, self._prob] for _ in rows]


def _client(phish_prob: float = 0.1):
    pg_app.app.config["TESTING"] = True
    pg_app.app.config["MODEL"] = _FakeModel(phish_prob)
    return pg_app.app.test_client()


def test_home_and_health():
    client = _client()
    assert client.get("/").status_code == 200
    health = client.get("/health")
    assert health.status_code == 200
    assert health.get_json()["model_ready"] is True


def test_predict_rejects_malformed_and_invalid_inputs():
    client = _client()

    no_json = client.post("/predict", data="not json", content_type="text/plain")
    assert no_json.status_code == 400

    list_json = client.post("/predict", json=["https://example.com"])
    assert list_json.status_code == 400

    non_str = client.post("/predict", json={"url": 12345})
    assert non_str.status_code == 400

    blank = client.post("/predict", json={"url": "   "})
    assert blank.status_code == 400

    bad_scheme = client.post("/predict", json={"url": "javascript:alert(1)"})
    assert bad_scheme.status_code == 400

    bad_port = client.post("/predict", json={"url": "https://example.com:notaport/login"})
    assert bad_port.status_code == 400


def test_predict_parses_host_and_port_for_ssl_check():
    client = _client(phish_prob=0.1)
    with patch.object(pg_app, "check_google", return_value=False), patch.object(
        pg_app, "check_ssl", return_value=True
    ) as ssl_mock:
        resp = client.post("/predict", json={"url": "https://example.com:8443/login"})
    assert resp.status_code == 200
    ssl_mock.assert_called_once_with("example.com", 8443)
    body = resp.get_json()
    assert body["result"] == "Safe"
    assert body["ssl"] is True


def test_predict_flags_high_risk_phishing_url():
    client = _client(phish_prob=0.9)
    with patch.object(pg_app, "check_google", return_value=True), patch.object(
        pg_app, "check_ssl", return_value=False
    ):
        resp = client.post("/predict", json={"url": "http://192.168.1.10/login/verify"})
    assert resp.status_code == 200
    body = resp.get_json()
    assert body["result"] == "Phishing"
    assert body["risk_score"] == 95
    assert body["google_flag"] is True


def test_check_ssl_blocks_localhost_and_private_ips():
    assert pg_app.check_ssl("localhost", 443) is False
    assert pg_app.check_ssl("127.0.0.1", 443) is False
    assert pg_app.check_ssl("192.168.0.1", 443) is False
    assert pg_app.check_ssl(None, 443) is False


def test_check_google_ignores_empty_matches_list():
    fake_resp = MagicMock()
    fake_resp.raise_for_status.return_value = None
    fake_resp.json.return_value = {"matches": []}
    with patch.object(pg_app, "GOOGLE_API_KEY", "test-key"), patch(
        "app.requests.post", return_value=fake_resp
    ):
        assert pg_app.check_google("https://example.com") is False


def test_predict_clamps_scores_and_rejects_excessive_urls():
    client = _client(phish_prob=1.5)
    with patch.object(pg_app, "check_google", return_value=True), patch.object(
        pg_app, "check_ssl", return_value=False
    ):
        resp = client.post("/predict", json={"url": "https://example.com"})
    assert resp.status_code == 200
    body = resp.get_json()
    assert body["confidence"] == 100.0
    assert body["risk_score"] == 100

    too_long = client.post("/predict", json={"url": "https://example.com/" + ("a" * 2040)})
    assert too_long.status_code == 400

    ctrl_char = client.post("/predict", json={"url": "https://example.com/\r\nSet-Cookie: a=b"})
    assert ctrl_char.status_code == 400
    assert pg_app.check_ssl("example.com", 0) is False
    assert pg_app.check_ssl("example.com", 70000) is False
    assert pg_app.check_ssl("example.com", True) is False


def test_predict_guards_nan_probability_and_internal_hostnames():
    client = _client(phish_prob=float("nan"))
    with patch.object(pg_app, "check_google", return_value=False), patch.object(
        pg_app, "check_ssl", return_value=True
    ):
        resp = client.post("/predict", json={"url": "https://example.com"})
    assert resp.status_code == 200
    body = resp.get_json()
    assert body["confidence"] == 0.0
    assert body["risk_score"] == 0

    assert pg_app.check_ssl("localhost.", 443) is False
    assert pg_app.check_ssl("service.local", 443) is False
    assert pg_app.check_ssl("db.internal", 443) is False


def test_check_ssl_blocks_ipv4_mapped_ipv6_and_private_dns_targets():
    assert pg_app.check_ssl("::ffff:127.0.0.1", 443) is False
    assert pg_app.check_ssl("fe80::1%eth0", 443) is False

    private_dns = [(2, 1, 6, "", ("169.254.169.254", 443))]
    with patch("app.socket.getaddrinfo", return_value=private_dns), patch(
        "app.socket.create_connection"
    ) as dial_mock:
        assert pg_app.check_ssl("rebind.example.com", 443) is False
    dial_mock.assert_not_called()


def test_predict_rejects_backslash_urls_and_strips_userinfo_for_google():
    client = _client(phish_prob=0.1)
    bslash = client.post("/predict", json={"url": "https://evil.com\\@example.com/login"})
    assert bslash.status_code == 400

    with patch.object(pg_app, "check_google", return_value=False) as google_mock, patch.object(
        pg_app, "check_ssl", return_value=True
    ):
        resp = client.post("/predict", json={"url": "https://alice:secret@example.com:8443/login"})
    assert resp.status_code == 200
    google_mock.assert_called_once_with("https://example.com:8443/login")


def test_predict_rejects_zero_port():
    client = _client(phish_prob=0.1)
    zero_port = client.post("/predict", json={"url": "https://example.com:0/login"})
    assert zero_port.status_code == 400


def test_predict_rejects_empty_dns_labels_and_guards_malformed_proba():
    client = _client(phish_prob=0.1)
    assert client.post("/predict", json={"url": "https://..example.com/login"}).status_code == 400
    assert client.post("/predict", json={"url": "https://.example.com/login"}).status_code == 400
    assert client.post("/predict", json={"url": "https://" + ("a" * 64) + ".com"}).status_code == 400

    class _BadProbaModel:
        def predict_proba(self, rows):
            return [[0.5]]

    pg_app.app.config["MODEL"] = _BadProbaModel()
    resp = client.post("/predict", json={"url": "https://example.com"})
    assert resp.status_code == 500
    assert resp.get_json()["error"] == "Server error"


def test_predict_and_ssl_handle_query_schemes_and_bracketed_ipv6():
    client = _client(phish_prob=0.1)
    with patch.object(pg_app, "check_google", return_value=False), patch.object(
        pg_app, "check_ssl", return_value=True
    ) as ssl_mock:
        resp = client.post("/predict", json={"url": "example.com/redirect?next=https://login.example.org"})
    assert resp.status_code == 200
    ssl_mock.assert_called_once_with("example.com", 443)

    assert pg_app.check_ssl("[::1]", 443) is False
    assert pg_app.check_ssl("[127.0.0.1]", 443) is False


def test_health_returns_503_when_model_path_is_directory_or_missing(tmp_path):
    pg_app.app.config["TESTING"] = True
    pg_app.app.config.pop("MODEL", None)
    try:
        pg_app.app.config["MODEL_PATH"] = str(tmp_path)
        client = pg_app.app.test_client()
        dir_resp = client.get("/health")
        assert dir_resp.status_code == 503
        assert dir_resp.get_json()["model_ready"] is False

        pg_app.app.config["MODEL_PATH"] = str(tmp_path / "missing.pkl")
        miss_resp = client.get("/health")
        assert miss_resp.status_code == 503
        assert miss_resp.get_json()["model_ready"] is False
    finally:
        pg_app.app.config.pop("MODEL_PATH", None)


def test_predict_rejects_whitespace_in_hostname():
    client = _client(0.1)
    assert client.post("/predict", json={"url": "https://evil .com/login"}).status_code == 400
    assert client.post("/predict", json={"url": "https://sub.\texample.com/login"}).status_code == 400

