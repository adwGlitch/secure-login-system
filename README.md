# Secure Login System (Node.js & Express & MongoDB)

A complete, secure user authentication system built with Node.js, Express.js, and MongoDB. The project incorporates modern security principles to prevent common web vulnerability exploits, paired with a high-fidelity glassmorphic Light/Dark user interface.

## Project Overview

This system serves as a model implementation for modern session-based authentication. It goes beyond the basic login template by adding structural protection against credential-stuffing, cross-site scripting (XSS), cross-site request forgery (CSRF), brute-force, database enumeration, and injection attacks. It also offers a fully functional Two-Factor Authentication (2FA) flow via email OTP (with dev terminal logging fallback).

---

## Technical Architecture

### 📂 Directory Structure
```
secure-login-system/
│
├── server.js                   # Main application bootstrap & middleware pipeline
├── package.json                # Project manifest and dependencies
├── .env                        # Environment configurations
│
├── models/
│   └── User.js                 # User database schema & instance methods
│
├── routes/
│   └── auth.js                 # Authentication & 2FA routes
│
├── middleware/
│   └── authMiddleware.js       # Route guards, CSRF, and session validators
│
├── views/
│   ├── partials/
│   │   ├── header.ejs          # Global layout header & alert templates
│   │   └── footer.ejs          # Global layout footer & script imports
│   ├── login.ejs               # Modern authentication entrance
│   ├── register.ejs            # Secure registration portal
│   ├── otp.ejs                 # Multi-factor OTP entry screen
│   ├── dashboard.ejs           # Protected user statistics page
│   └── error.ejs               # Styled system error viewer
│
└── public/
    ├── css/
    │   └── style.css           # Glassmorphic custom theme system
    └── js/
        └── main.js             # Interactive client-side dynamics
```

---

## Major Features

1. **Secure Registration:** Validates names, emails, and enforces a strict password complexity policy.
2. **Brute Force Defense & Locked Accounts:** Locks accounts for 15 minutes after 5 consecutive failed login attempts.
3. **Session-based Authentication:** Integrates express-session with MongoDB-backed session persistence.
4. **Interactive Dashboard:** Displays user details, session metrics, active 2FA states, and an interactive log history.
5. **Two-Factor Authentication (2FA):** Features email OTP validation. Generates a secure 6-digit numeric OTP, setting expiration thresholds.
6. **Detailed Security Logs:** Tracks user event footprints (failed logins, successful logins, 2FA changes, logouts) with IP addresses and user agents.
7. **Premium Glassmorphic UI:** Features customizable dark/light modes, animations, and a password strength & entropy calculator.

---

## Security Countermeasures Implemented

| Threat Vector | Mitigation Strategy | Implementation |
| :--- | :--- | :--- |
| **Weak Credentials** | Complexity Policy & Real-time Entropy | `express-validator` regex + client-side entropy calculator. |
| **Credential Storage** | Costly Password Hashing | `bcrypt` auto-salting with a work factor of `12`. |
| **NoSQL Injection** | Input Sanitization & Schema Casting | Mongoose schema casting + `express-validator` schema string validation. |
| **Account Brute-Forcing** | Account Lockouts & Route Throttling | `express-rate-limit` (10 requests/15m) + Mongoose User-lockout hook. |
| **User Enumeration** | Obscured Login Responses | Uniform error messages on logins ("Invalid email or password"). |
| **Cross-Site Request Forgery** | Anti-CSRF Session Tokens | `csurf` middleware validating hidden inputs. |
| **XSS & Session Hijacking** | Secure Session Cookies | `httpOnly`, `sameSite: 'lax'`, and dynamic `secure` flags on session cookies. |
| **Security Headers** | Custom Helmet Security Headers | `helmet` configured to enforce CSP, frameguard, HSTS, and XSS filters. |
| **Session Bloat / Leaks** | MongoDB-backed Session Store | `connect-mongo` for database-managed session lifecycle. |

---

## Installation Guide

### Prerequisites
* [Node.js](https://nodejs.org/) (version 16.x or higher recommended)
* [MongoDB](https://www.mongodb.com/) (running locally on port 27017 or a remote Atlas Connection URI)

### Setup Steps
1. **Clone or Extract the Project**
   Make sure all files are extracted into your workspace directory.

2. **Install Dependencies**
   Run the following command to install required modules:
   ```bash
   npm install
   ```

3. **Configure Environment Variables**
   Rename or open the `.env` file in the root folder and configure:
   * `PORT`: Port the server runs on (default: `3000`)
   * `MONGO_URI`: MongoDB connection string (default: `mongodb://127.0.0.1:27017/secure_auth`)
   * `SESSION_SECRET`: A long secure string for session encryption
   * *(Optional)* `SMTP_*`: Credentials for your SMTP server if sending real 2FA emails.

4. **Start the Application**
   * Start in standard production-ready mode:
     ```bash
     npm start
     ```
   * Start in development mode (auto-reload via nodemon):
     ```bash
     npm run dev
     ```

5. **Interact with the App**
   Open your browser and navigate to `http://localhost:3000`.

> [!TIP]
> **Testing 2FA without SMTP server:**
> In development mode, the system will **log the generated 2FA OTP codes directly to the server terminal console** in a prominent box. Copy the code from the terminal to complete your login.
> Additionally, it outputs an **Ethereal Mail** simulation link in the console. You can click this link to preview the formatted email in your browser.

---

## Future Improvements

1. **Hardware-based MFA:** Support for WebAuthn (Yubikey, FaceID/TouchID).
2. **IP Whitelisting & Geo-Fencing:** Send alerts when logins occur from unrecognized locations.
3. **Password History Policies:** Prevent users from reusing their previous 3 passwords.
4. **Active Session Terminations:** Allow users to view and revoke other active login sessions.

---

## Educational Security Disclaimer

This project is developed for educational purposes and demonstrates secure authentication practices including password hashing, session management, and protection against common web attacks. It is meant to serve as a baseline model for learning security configurations. Do not use default credentials or insecure keys in public deployments.
