import getpass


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


def evaluate_password(pw):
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

    if score <= 2:
        rating = "Weak"
    elif score <= 4:
        rating = "Medium"
    else:
        rating = "Strong"

    return rating, score, tips


def main():
    pw = getpass.getpass("Enter a password to test (hidden): ")
    rating, score, tips = evaluate_password(pw)

    print(f"\nRating: {rating} ({score}/6)")
    if tips:
        print("Tips to improve:")
        for tip in tips:
            print(f"- {tip}")
    else:
        print("Great job! Your password meets all strength rules.")


if __name__ == "__main__":
    main()
