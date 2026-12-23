import joblib

from feature_extraction import extract_features


def test_extract_features_length_and_https_signals():
    feats = extract_features("https://example.com/dashboard")
    assert len(feats) == 31
    assert feats[2] == 1  # https scheme
    assert feats[5] == len("example.com")  # domain length
    assert feats[6] == len("/dashboard")  # path length
    assert feats[17] == 0  # not http://


def test_extract_features_handles_schemeless_urls_and_case():
    feats = extract_features("secure-bank.example.com/Login/Update/payload.EXE")
    assert len(feats) == 31
    assert feats[2] == 0  # not https
    assert feats[4] == 1  # hyphen in domain
    assert feats[5] == len("secure-bank.example.com")
    assert feats[18] == 1  # domain > 20 chars
    assert feats[24] == 1  # .exe path
    assert feats[28] == 1  # login in path
    assert feats[30] == 1  # update in path


def test_extract_features_detects_ip_and_at_symbol():
    feats = extract_features("http://user@192.168.1.1/verify?token=123")
    assert len(feats) == 31
    assert feats[3] == 1  # @ in url
    assert feats[16] == 1  # IP pattern
    assert feats[17] == 1  # starts with http://
    assert feats[25] == 1  # @ in domain


def test_extract_features_compatible_with_trained_model():
    model = joblib.load("model.pkl")
    feats = extract_features("https://example.com")
    probs = model.predict_proba([feats])
    assert len(probs) == 1
    assert len(probs[0]) == 2


def test_extract_features_handles_blank_and_malformed_ipv6_urls():
    blank_feats = extract_features("   ")
    assert blank_feats == [0] * 31

    bad_ipv6 = extract_features("http://[invalid-ipv6")
    assert bad_ipv6 == [0] * 31


def test_extract_features_normalizes_uppercase_scheme_and_domain_tokens():
    upper_http = extract_features("HTTP://HTTPS-LOGIN.EXAMPLE.COM/login")
    lower_http = extract_features("http://https-login.example.com/login")

    assert len(upper_http) == 31
    assert upper_http[2] == 0  # not https scheme
    assert upper_http[17] == 1  # starts with http:// case-insensitively
    assert upper_http[23] == 1  # "https" token in domain case-insensitively
    # All structural features except uppercase character count (index 22) match
    for idx in range(31):
        if idx != 22:
            assert upper_http[idx] == lower_http[idx]


def test_extract_features_handles_schemeless_url_with_query_scheme():
    feats = extract_features("example.com/redirect?to=https://other.example.org")
    assert feats[2] == 0  # prepended http, not https
    assert feats[5] == len("example.com")  # domain extracted properly despite :// in query
    assert feats[6] == len("/redirect")
