# Password Security Lab: Cracking vs. Hashing

A beginner-friendly Python project for understanding password strength, password hashing, and the importance of protecting stored passwords.

## Project objectives

- Check password strength using basic rules.
- Generate example password hashes using MD5, SHA-256, and bcrypt.
- Demonstrate password-guessing concepts only with small, locally generated test data.
- Compare the security properties of different hashing approaches.

## Project structure

```text
password-security-lab/
├── README.md
├── .gitignore
├── requirements.txt
├── src/
│   ├── password_strength.py
│   ├── password_hashing.py
│   └── brute_force_demo.py
├── results/
│   └── comparison_template.md
└── screenshots/
    └── .gitkeep
```

## Requirements

- Python 3
- bcrypt Python package
- Kali Linux tools such as John the Ripper or Hashcat, only if completing the optional practical comparison in an isolated lab

Install the Python dependency:

```bash
python -m pip install -r requirements.txt
```

## Run the Python programs

From the project root, run:

```bash
python src/password_strength.py
python src/password_hashing.py
python src/brute_force_demo.py
```

Follow the prompts shown by each program.

## Safety and lab scope

Use only temporary sample passwords and hashes created for this project. The demonstration is intended for a small, local test case. Do not use real account credentials, third-party hashes, or systems you do not own or have explicit permission to test. Do not upload passwords, secret values, or personal data to this repository.

## Results

Use `results/comparison_template.md` to record observations from your own runs. Add screenshots of your program outputs to the `screenshots/` folder, ensuring they do not reveal real passwords or personal information.

## Key learning points

- MD5 and SHA-256 are general-purpose hash functions, not recommended for storing passwords.
- bcrypt is designed for password hashing and supports a configurable work factor.
- A unique salt helps prevent identical passwords from producing identical stored hashes.
- Password length and unpredictability are important parts of password strength.

## Disclaimer

This repository is for educational use in a controlled environment only.
