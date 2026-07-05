# Password Strength Checker

A Python CLI tool that evaluates password strength using rule-based checks,
Shannon entropy calculation, and common-password detection. Also includes a
cryptographically secure password generator.

## Overview

Weak or reused passwords remain one of the most common root causes of
account compromise. This tool provides a practical way to evaluate password
strength using measurable criteria — character composition, entropy, and
known-weak patterns — rather than relying on a vague "strength meter" bar.
It also includes a generator for producing cryptographically secure
passwords using Python's `secrets` module.

## Features

- **Rule-based scoring**: length, character variety (upper/lower/digit/special)
- **Shannon entropy calculation**: estimates bits of randomness / brute-force resistance
- **Common password detection**: flags passwords found in known leaked-password lists
- **Pattern detection**: flags sequential characters (`abc`, `123`) and repeated characters (`aaa`)
- **Secure password generator**: uses `secrets` (CSPRNG), not `random`, for generating passwords safe for real use
- **CLI interface**: check a password interactively (hidden input) or via flag, or generate one

## Demo

```
$ python password_checker.py --generate

Generated password: xK9$mQp2@Lz7Yt#R

Password: x**************R
Score:    100/100
Rating:   Very Strong
Entropy:  98.13 bits

No issues found. Great password!
```

```
$ python password_checker.py -p "password123"

Password: p*********3
Score:    10/100
Rating:   Very Weak
Entropy:  36.02 bits

Issues found:
  - No uppercase letters
  - No special characters
  - This is a commonly used / leaked password
  - Contains sequential characters (e.g. 'abc', '123')

Suggestions:
  - Add uppercase letters
  - Add special characters (e.g. !@#$%^&*)
  - Avoid common passwords - use a unique passphrase
  - Avoid predictable sequences
```

## Installation

```bash
git clone https://github.com/<your-username>/password-strength-checker.git
cd password-strength-checker
pip install -r requirements.txt   # only needed for running tests
```

Requires Python 3.8+. No external dependencies for the core tool itself
(only `pytest` for running the test suite).

## Usage

**Check a password interactively (recommended — input is hidden):**
```bash
python password_checker.py
```

**Check a password via flag** (not recommended on shared machines — it may be
saved in your shell history):
```bash
python password_checker.py --password "MyP@ssw0rd123"
```

**Generate a strong password:**
```bash
python password_checker.py --generate --length 20
```

## Running tests

```bash
python -m pytest tests/ -v
```

## How the entropy calculation works

Entropy is calculated as:

```
entropy_bits = password_length × log2(character_pool_size)
```

Where `character_pool_size` is the sum of the character sets actually used
(26 for lowercase, 26 for uppercase, 10 for digits, ~32 for special
characters). This estimates how many guesses an attacker would need in a
brute-force attack — higher entropy means exponentially more guesses required.

| Entropy (bits) | Rough crack-time resistance         |
|----------------|--------------------------------------|
| < 28            | Very weak — seconds to minutes       |
| 28–59           | Weak/Moderate — hours to weeks       |
| 60–79           | Strong — years                       |
| 80+             | Very strong — centuries+             |

*(Crack-time estimates are illustrative — actual time depends on attacker hardware and attack method.)*

## Project structure

```
password-strength-checker/
├── password_checker.py       # Main CLI tool and PasswordChecker class
├── tests/
│   └── test_password_checker.py
├── requirements.txt
├── LICENSE
└── README.md
```

## Limitations / what this doesn't do

- Common-password list is a small demo sample, not a full leaked-password
  database (e.g. RockYou). A production tool would check against a much
  larger, regularly updated list.
- Entropy calculation is a simplified estimate (character-pool method), not
  a full statistical/zxcvbn-style pattern analysis.
- This is an educational project, not a hardened enterprise credential
  policy tool.

## Key concepts demonstrated

- **Secure randomness**: why `secrets` is used instead of `random` for any
  security-sensitive generation (standard PRNGs are predictable if the
  internal state is known or guessed).
- **Entropy vs. brute-force resistance**: how password length and character
  variety directly affect the size of the search space an attacker must
  cover.
- **Length vs. complexity trade-off**: a longer passphrase can have higher
  entropy than a shorter, more "complex-looking" password.

## License

MIT — see [LICENSE](LICENSE)
