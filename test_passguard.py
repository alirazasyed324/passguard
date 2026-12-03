from passguard import estimate_entropy, evaluate_password

COMMON = {"password", "123456", "qwerty", "admin"}


def test_short_weak_password():
    rating, score, tips, entropy = evaluate_password("abc", COMMON)
    assert rating == "Weak"
    assert entropy > 0


def test_common_password_flagged():
    rating, score, tips, _ = evaluate_password("password", COMMON)
    assert rating == "Weak"
    assert any("common password" in t.lower() for t in tips)


def test_password2024_flagged():
    rating, score, tips, _ = evaluate_password("Password2024!", COMMON)
    joined = " ".join(tips).lower()
    assert "common password" in joined
    assert "year pattern" in joined


def test_keyboard_sequence_detected():
    _, _, tips, _ = evaluate_password("MyQwertyPass!", COMMON)
    assert any("keyboard sequence" in t.lower() for t in tips)


def test_repeated_characters_detected():
    _, _, tips, _ = evaluate_password("SafePass111!", COMMON)
    assert any("repeated characters" in t.lower() for t in tips)


def test_year_pattern_detected():
    _, _, tips, _ = evaluate_password("MyVault2004#", COMMON)
    assert any("year pattern" in t.lower() for t in tips)


def test_medium_password():
    rating, score, _, entropy = evaluate_password("BlueRiver9", COMMON)
    assert rating == "Medium"
    assert entropy > 40


def test_strong_password():
    rating, score, tips, entropy = evaluate_password("Tr9#mL4$xQ8!zP2", COMMON)
    assert rating == "Strong"
    assert tips == []
    assert entropy > 80


from unittest.mock import patch
import requests
from passguard import check_pwned_password, sha1_upper


def test_breached_password_uses_only_5_char_prefix():
    pw = "password"
    full_hash = sha1_upper(pw)
    prefix, suffix = full_hash[:5], full_hash[5:]

    sample_body = f"{suffix}:12345\r\nOTHERHASH1234567890ABCDEF1234567890A:9\r\n"

    with patch("passguard.requests.get") as mock_get:
        mock_resp = mock_get.return_value
        mock_resp.text = sample_body
        mock_resp.raise_for_status.return_value = None

        count, err = check_pwned_password(pw)

        assert err is None
        assert count == 12345
        called_url = mock_get.call_args[0][0]
        assert called_url.endswith(f"/range/{prefix}")
        assert full_hash not in called_url


def test_offline_or_timeout_returns_friendly_error():
    with patch("passguard.requests.get", side_effect=requests.Timeout("timed out")):
        count, err = check_pwned_password("SafePass123!")
        assert count is None
        assert err is not None
        assert "offline" in err.lower() or "timed out" in err.lower()


from unittest.mock import patch
from passguard import analyze_password_and_breach, generate_passphrase


def test_generate_passphrase_respects_word_count_and_separator():
    phrase = generate_passphrase(num_words=4, separator="-", capitalize=True, add_number=False)
    parts = phrase.split("-")
    assert len(parts) == 4
    assert all(p.istitle() for p in parts)


def test_analyze_password_and_breach_mocked():
    with patch("passguard.requests.get") as mock_get:
        mock_resp = mock_get.return_value
        mock_resp.text = ""
        mock_resp.raise_for_status.return_value = None

        res = analyze_password_and_breach("Correct-Horse-Battery-Staple99")
        assert res["breach_error"] is None
        assert res["breach_count"] == 0
