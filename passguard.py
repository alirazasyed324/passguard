import getpass
import math
import re
from pathlib import Path

KEYBOARD_ROWS = (
    "qwertyuiop",
    "asdfghjkl",
    "zxcvbnm",
    "0123456789",
)


def check_length(pw):
  if len(pw) >= 12:
    return 2, None
  elif len(pw) >= 8:
    return 1, "Use at least 12 characters for stronger security."
  else:
    return 0, "Password is too short. Use at least 8 characters."


def has_lowercase(pw):
  return any(c.islower() for c in pw)


def has_uppercase(pw):
  return any(c.isupper() for c in pw)


def has_digit(pw):
  return any(c.isdigit() for c in pw)


def has_symbol(pw):
  return any(not c.isalnum() for c in pw)


def estimate_entropy(pw):
  if not pw:
    return 0.0

  pool_size = 0
  if has_lowercase(pw):
    pool_size += 26
  if has_uppercase(pw):
    pool_size += 26
  if has_digit(pw):
    pool_size += 10
  if has_symbol(pw):
    pool_size += 32

  if pool_size == 0:
    return 0.0

  return round(len(pw) * math.log2(pool_size), 1)


def load_common_passwords(filepath="common.txt"):
  path = Path(filepath)
  if not path.exists():
    return set()
  return {
      line.strip().lower()
      for line in path.read_text(encoding="utf-8").splitlines()
      if line.strip()
  }


def has_common_password(pw, common_words=None):
  if not pw:
    return False
  words = load_common_passwords() if common_words is None else common_words
  lowered = pw.lower()
  if lowered in words:
    return True
  return any(word in lowered for word in words if len(word) >= 4)


def has_keyboard_sequence(pw, seq_len=3):
  lowered = pw.lower()
  for row in KEYBOARD_ROWS:
    for seq in (row, row[::-1]):
      for i in range(len(seq) - seq_len + 1):
        chunk = seq[i : i + seq_len]
        if chunk in lowered:
          return True
  return False


def has_repeated_chars(pw, repeat_len=3):
  pattern = rf"(.)\1{{{repeat_len - 1},}}"
  return bool(re.search(pattern, pw))


def has_year_pattern(pw):
  return bool(re.search(r"(?:19|20)\d{2}", pw))


def detect_patterns(pw, common_words=None):
  findings = []
  penalty = 0

  if has_common_password(pw, common_words):
    findings.append("Contains a common password or dictionary word.")
    penalty += 2

  if has_keyboard_sequence(pw):
    findings.append("Contains a keyboard sequence (e.g., qwerty or 1234).")
    penalty += 1

  if has_repeated_chars(pw):
    findings.append("Contains repeated characters.")
    penalty += 1

  if has_year_pattern(pw):
    findings.append("Contains a year pattern (e.g., 2004 or 2024).")
    penalty += 1

  return penalty, findings


def evaluate_password(pw, common_words=None):
  score = 0
  tips = []

  length_score, length_tip = check_length(pw)
  score += length_score
  if length_tip:
    tips.append(length_tip)

  if has_lowercase(pw):
    score += 1
  else:
    tips.append("Add at least one lowercase letter (a-z).")

  if has_uppercase(pw):
    score += 1
  else:
    tips.append("Add at least one uppercase letter (A-Z).")

  if has_digit(pw):
    score += 1
  else:
    tips.append("Add at least one digit (0-9).")

  if has_symbol(pw):
    score += 1
  else:
    tips.append("Add at least one symbol (e.g., !, @, #, $).")

  penalty, findings = detect_patterns(pw, common_words)
  score = max(0, score - penalty)
  tips.extend(findings)

  if score <= 2:
    rating = "Weak"
  elif score <= 4:
    rating = "Medium"
  else:
    rating = "Strong"

  entropy = estimate_entropy(pw)
  return rating, score, tips, entropy


def main():
  pw = getpass.getpass("Enter a password to test (hidden): ")
  rating, score, tips, entropy = evaluate_password(pw)

  print(f"\nRating: {rating} ({score}/6)")
  print(f"Estimated Entropy: {entropy} bits")
  if tips:
    print("Tips to improve:")
    for tip in tips:
      print(f"- {tip}")
  else:
    print("Great job! Your password meets all strength rules.")


if __name__ == "__main__":
  main()

import hashlib
import requests

HIBP_RANGE_URL = "https://api.pwnedpasswords.com/range/{}"


def sha1_upper(pw: str) -> str:
    return hashlib.sha1(pw.encode("utf-8")).hexdigest().upper()


def fetch_pwned_range(prefix: str, timeout: float = 5.0) -> str:
    url = HIBP_RANGE_URL.format(prefix.upper())
    response = requests.get(
        url,
        headers={"Add-Padding": "true", "User-Agent": "PassGuard-CLI"},
        timeout=timeout,
    )
    response.raise_for_status()
    return response.text


def parse_breach_count(response_text: str, suffix: str) -> int:
    target = suffix.upper()
    for line in response_text.splitlines():
        if ":" not in line:
            continue
        hash_suffix, count_str = line.strip().split(":", 1)
        if hash_suffix.strip().upper() == target:
            try:
                return int(count_str.strip())
            except ValueError:
                return 0
    return 0


def check_pwned_password(pw: str, fetcher=fetch_pwned_range, timeout: float = 5.0):
    """Returns (breach_count, error_message)."""
    if not pw:
        return 0, None

    digest = sha1_upper(pw)
    prefix, suffix = digest[:5], digest[5:]

    try:
        body = fetcher(prefix, timeout=timeout)
    except requests.RequestException:
        return None, "Could not check breach database (offline or request timed out)."

    count = parse_breach_count(body, suffix)
    return count, None
