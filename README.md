A simple SSH honeypot built with Paramiko that detects brute-force logins, provides a fake interactive shell, emulates a tiny in-memory filesystem, and logs attacker sessions.

**Features**:

Starts with:
    -  python honeypot.py -p [port]  (works on any port; default SSH port is 22)
    -  Brute-force detection: if a username has more than 5 failed login attempts, the honeypot grants a shell session.
    -  Valid usernames: victim55, bob, garth22 (password is ignored).
    
  Interactive shell
    - Prompt format: username@honeypot:/$
    - Handles backspace + Enter correctly
    - Disconnects after 60 seconds of inactivity

**Supported Commands**
  pwd — prints current directory (starts at /)
  ls — lists files (each session includes a pre-made secrets.txt)
  echo "content" > file.txt — creates/overwrites .txt files
  if not .txt: Unknown file extension
  cat file.txt — prints file contents
  if missing: File X not found
  if not .txt: Unknown file extension
  cp source.txt destination.txt — copies file contents
  if missing: File X not found
  if either not .txt: Unknown file extension
  
**Logging** 
    All authenticated sessions are written to logs.csv (one row per session):
      - session id
      - client IP
      - username
      - session start time
      - session end time
      - commands typed (semicolon-separated)

**Quick Test**
    1. Run server:
          python honeypot.py -p 2222
    2. Connect:
          ssh -p 2222 bob@localhost
