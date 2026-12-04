# Honeypot Project – CS 331

## Overview

This project is a Java-based honeypot that simulates an administrator login page, records login attempts, and analyzes simulated attacker behavior. It runs locally and denies all login attempts without performing actual authentication.

## Team Members

- Dawson Toone
- Ruari Green
- Flovia Lee

## Project Files

- `Honeypot.java` – Runs the server and records login attempts.
- `AttackSimulator.java` – Simulates different login attacks.
- `Analyzer.java` – Analyzes and displays collected data.
- `login.html` – Fake administrator login page.
- `attempts.csv` – Automatically generated login records.
- `secret.key` – Automatically generated key for password protection.

## How to Run

### 1. Clone the repository

```bash
git clone https://github.com/FloviaLee/HoneypotProject.git
cd HoneypotProject
```

### 2. Compile the program

```bash
javac Honeypot.java AttackSimulator.java Analyzer.java
```

### 3. Start the honeypot

In the first terminal:

```bash
umask 077
java Honeypot
```

Open http://127.0.0.1:8080 in a browser to manually test the login page. Use fake credentials only.

### 4. Run the attack simulator

Open a second terminal in the same project directory:

```bash
java AttackSimulator
```

The simulator generates 20 login attempts using four attack patterns:

- Brute-force
- Dictionary
- Password spraying
- Repeated login

### 5. View the collected data

```bash
cat attempts.csv
```

### 6. Analyze the results

```bash
java Analyzer
```

The analyzer displays login attempt totals, username frequencies, password hash frequencies, IP addresses, and attempts per minute.

## Expected Results

One simulation with an empty log produces:

- 20 login attempts
- 20 denied attempts
- 5 unique usernames
- 12 unique passwords
- 1 unique IP address
- 100% denial rate

Note: If you manually test the login page before running the simulator, the total will increase to 21 attempts. The number of unique usernames and passwords may also increase depending on the credentials entered.

Additional simulations will append 20 new login attempts to the existing log file.

## Security Features

- Password protection using HMAC-SHA-256.
- Restricted file permissions.
- Localhost network isolation.
- Persistent logging.
- No actual authentication or system access.

## Stop and Reset

Press `Ctrl+C` in the server terminal to stop the honeypot.

To clear previous login records:

```bash
rm -f attempts.csv
```

To remove all generated files:

```bash
rm -f *.class attempts.csv secret.key
```

Always stop the server before deleting generated files.

## AI Disclosure
AI was used to assist with project development, code generation, and debugging. The implementation was compiled and tested locally to verify its functionality and security features.
