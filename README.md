# Authentication Security Experiment Project

## Overview

This project implements a password based authentication server and evaluates different attack techniques and defense mechanisms against it.  
The goal is to **measure the effectiveness of password hashing algorithms and security protections** against common attacks such as **brute force** and **password spraying**.

The project is implemented in **Python** using **Flask**, with a focus on experimental evaluation rather than production deployment.

---

## Project Identification

- **Group Seed:** 29527996

## Project Goals

- Implement a basic authentication server
- Store passwords securely using multiple hashing algorithms
- Simulate common password attacks
- Log all authentication attempts
- Measure performance and attack success rates
- Evaluate security mechanisms individually and in combination

---

## System Architecture

### Server
- Flask-based REST API
- SQLite database
- JSON-based configuration

### Clients (Attack Scripts)
- Brute force attack
- Password spraying attack

---

## Password Hashing Algorithms

The system supports multiple hashing methods:

- **SHA-256** (with salt, with optional use of pepper)
- **bcrypt** (with optional use of pepper)
- **Argon2** (with optional use of pepper)

Each user is associated with the hashing method used at registration time.

The pepper value, when enabled, is **not stored in the database**.
Instead, it is loaded from an **environment variable**, ensuring that it is not exposed even if the database is compromised.

---

## Security Mechanisms

All security mechanisms (except totp) are configurable and can be enabled or disabled via `config.json`.

### Rate Limiting
Limits the number of login attempts within a configurable time window.

### Account Lockout
Locks an account after a specified number of failed login attempts for a fixed duration.

### CAPTCHA (Logical Simulation)
Requires CAPTCHA verification after repeated failed attempts (no UI implementation).

### TOTP (Two-Factor Authentication)
- Enabled only for a configurable subset of users
- Password verification and TOTP verification are performed in two separate steps
- Implemented using RFC-compliant TOTP via `pyotp`

---

## Authentication Flow

### `/login`
1. Verify username and password
2. If TOTP is enabled and required for the user:
   - Return `totp_required`
   - Log the event
3. If CAPTCHA is enabled:
   - Return `captcha_required`
   - Log the event
4. Otherwise:
   - Return authentication success or failure

### `/login_totp`
1. Verify TOTP code
2. Return success or failure
3. Log the result

---

## Attack Simulations

### Brute Force Attack
Attempts multiple passwords against a single target user.

### Password Spraying
Attempts a small set of common passwords across many users.

Both attacks:
- Interact only via the API
- Measure latency and success rate
- Generate structured log data for analysis

---

## Logging

Every login attempt is logged with the following information:

- Timestamp
- Username
- Attack type
- Hashing algorithm
- Result (success, failure, TOTP required, etc.)
- Latency
- Active security mechanisms

Logs are used to generate tables and analysis for the final report.

---

## Configuration

All behavior is controlled through `config.json`, including:

- Hashing algorithm selection
- Rate limit parameters
- Lockout thresholds
- CAPTCHA thresholds
- User ratio


---

## Running the Project

### Install dependencies:
   pip install -r requirements.txt

### Running the server 

- python ./Server/app.py

### Run attack simulations

- python ./Attacks/brute_force.py
- python ./Attacks/password_spraying.py
