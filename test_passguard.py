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
