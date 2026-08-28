# Secure-Login-System
A Flask-based web application implementing secure user authentication, including hashed password storage, input validation, session management, and optional Two-Factor Authentication (2FA). This project was completed as part of the **Thiranex Cybersecurity Internship** (Task-04).
 
## About
 
Weak authentication is one of the most common causes of account compromise. This project implements a secure login system covering the core building blocks of modern authentication: password hashing with bcrypt, protection against SQL injection through parameterized queries, secure session handling, and optional TOTP-based two-factor authentication.
 
## Features
 
- User registration and login using bcrypt-hashed passwords (salted, one-way hashing)
- Input validation on username and password fields
- SQL injection protection via parameterized queries (SQLite)
- Session-based login state with a logout feature
- Optional Two-Factor Authentication (TOTP) using `pyotp`, compatible with apps like Google Authenticator
## How It Works
 
1. **Registration:** Usernames and passwords are validated, then passwords are hashed with bcrypt before being stored — plaintext passwords are never saved.
2. **Login:** Submitted credentials are checked against the stored hash using `bcrypt.checkpw()`. All database queries use parameterized statements (`?` placeholders) to prevent SQL injection.
3. **Session Management:** On successful login, a session is created using Flask's signed session cookies. Protected routes are wrapped with a `login_required` decorator.
4. **Two-Factor Authentication (optional):** Users can enable 2FA from their dashboard. A TOTP secret is generated and confirmed with a 6-digit code; from then on, login requires both the password and a valid time-based code.
5. **Logout:** Clears the session, ending the authenticated state.
## Requirements
 
- Python 3.x
- `flask`
- `bcrypt`
- `pyotp`
Install dependencies:
 
```bash
pip install flask bcrypt pyotp
```
 
## Usage
 
1. Clone this repository or download the script.
```bash
git clone https://github.com/herusprady/secure-login-system.git
cd secure-login-system
```
 
2. Run the script:
```bash
python secure_login_system.py
```
 
3. Open your browser to:
```
http://127.0.0.1:5000
```
 
4. Register a new account, log in, and optionally enable Two-Factor Authentication from the dashboard.
## Example
 
| Action | Result |
|--------|--------|
| Register with password `weak` | Rejected — must be 8+ characters with a letter and digit |
| Login with `' OR '1'='1` as username | Rejected — parameterized queries prevent SQL injection |
| Login with correct credentials | Redirected to dashboard, session created |
| Enable 2FA, then log in again | Prompted for a 6-digit authenticator code before access is granted |
| Logout | Session cleared, dashboard access blocked until re-login |
 
## File Structure
 
```
secure-login-system/
│
├── secure_login_system.py   # Main Flask application
├── users.db                 # Auto-generated SQLite database
└── README.md                # Project documentation
```
 
## Learning Outcomes
 
- Secure password storage using bcrypt hashing and salting
- Preventing SQL injection through parameterized queries
- Implementing session-based authentication in Flask
- Adding Two-Factor Authentication using TOTP (time-based one-time passwords)
- Structuring a full authentication flow: register → login → protected routes → logout
## Acknowledgements
 
This project was completed as part of the Cybersecurity Internship offered by **Thiranex**.
 
## License
 
This project is open source and available for educational purposes.
 
