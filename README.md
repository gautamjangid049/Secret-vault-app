# Secret Vault App

A secure web app for storing **private photos and videos** in an encrypted vault.

## Features

- Master-password protected vault
- One-time setup flow (create vault on first run)
- Login/logout vault lock
- Upload images and videos
- View media gallery
- Delete media items
- Encrypted media files at rest (AES-256-GCM)

## Tech Stack

- Node.js + Express
- Session-based authentication (`express-session`)
- Password hashing with `bcryptjs`
- Encrypted storage using Node `crypto`
- Plain HTML/CSS/JavaScript frontend

## Run Locally

```bash
npm install
npm start
```

Open: `http://localhost:3000`

## Security Notes

- Uploaded media is encrypted on disk in `data/media/`.
- The vault encryption key is wrapped using a key derived from the master password (`scrypt`) and never stored in plaintext.
- The master password is stored as a bcrypt hash.
- Session cookies are `httpOnly` and `sameSite=strict`.

## Environment Variables

- `PORT` (default: `3000`)
- `SESSION_SECRET` (recommended in production)