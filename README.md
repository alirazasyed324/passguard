# PassGuard

PassGuard is a simple command-line password strength checker written in Python.

## Features
- Hides password input in the terminal using `getpass`.
- Evaluates password length, lowercase letters, uppercase letters, digits, and symbols.
- Gives a score out of 6, a rating (`Weak`, `Medium`, or `Strong`), and improvement tips.

## Setup and Usage
1. Activate the virtual environment:
   ```powershell
   .venv\Scripts\Activate.ps1
python passguard.py
Get-Content README.md
Get-Content README.md
@'
# PassGuard

PassGuard is a command-line password strength checker written in Python that evaluates password strength and suggests how to make it stronger.

## Features
- Hides password input in the terminal using `getpass.getpass()` without printing or saving the password.
- Scores password length, lowercase letters, uppercase letters, digits, and symbols.
- Outputs a score out of 6, a rating (`Weak`, `Medium`, or `Strong`), and tips for missing rules.

## Usage
1. Activate the virtual environment:
   `.venv\Scripts\Activate.ps1`
2. Run the program:
   `python passguard.py`
3. Enter a sample password at the hidden prompt and press **Enter**.

## Legal and Ethical Notice
Scanning, testing, or attacking systems or accounts you do not own or do not have explicit written permission to test is illegal. This project runs locally on your own machine and is intended strictly for educational use and testing sample passwords.
