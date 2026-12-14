from main import assess

def test_obvious_phishing_sms_is_high_risk():
    r = assess("SMS", "Your bank account will be blocked immediately. Share OTP and verify your account at http://secure-bank-login.example.test")
    assert r["risk_score"] >= 50
    assert r["risk_level"] in ("High", "Critical")
    assert r["findings"]

def test_safe_example_is_not_guaranteed_safe():
    r = assess("URL", "https://example.com")
    assert r["risk_level"] in ("Low", "Medium")
    assert "not a guarantee" in r["disclaimer"]

def test_url_is_only_parsed_not_opened():
    r = assess("URL", "http://paypaI-security.example.test/login")
    assert r["urls_found"]
    assert any("imitating" in f.lower() or "https" in f.lower() for f in r["findings"])

def test_identity_claim_is_flagged_as_a_clue():
    r = assess("SMS", "Police support team: act now and verify your account")
    assert any("identity" in f.lower() or "authority" in f.lower() for f in r["findings"])
