# PixelForge backend

Express API for the PixelForge portfolio: server-side register/login, JWT sessions, account profile/password updates, email verification codes, and contact-form email notifications.

## 1. Run locally

Requirements: Node.js 20+.

```bash
npm install
cp .env.example .env
```

Edit `.env`:
- Set `JWT_SECRET` to a long random secret (32+ characters).
- Set `FRONTEND_ORIGIN` to the origin serving your HTML (for example `http://127.0.0.1:5500` or your deployed frontend URL).
- Set `SMTP_USER` and `SMTP_PASS` to a Gmail address and its Google App Password. Do not use your normal Gmail password.
- Set `CONTACT_TO` to the inbox that should receive portfolio messages.

Start:

```bash
npm start
```

Check `http://localhost:3000/health` — it should return `{ "ok": true }`.

## 2. Connect the HTML

Open the portfolio HTML and set the `SERVER_URL` constant near the top of its main script to your deployed API URL, for example:

```js
const SERVER_URL = 'https://YOUR-API.onrender.com';
```

Do not add a trailing slash. Keep `GOOGLE_CLIENT_ID` empty unless Google sign-in is separately configured.

## 3. Deploy on Render

Create a **Web Service** from this folder/repository.
- Build command: `npm install`
- Start command: `npm start`
- Runtime: Node

Add all variables from `.env.example` in Render's Environment settings. Set `FRONTEND_ORIGIN` to the exact public origin of your frontend. Add a persistent disk mounted at `/var/data`, then set `DB_FILE=/var/data/pixelforge.sqlite`. Without a persistent disk, SQLite user accounts can be lost on service redeploy/restart.

After deployment, test `https://YOUR-API.onrender.com/health`, then put that URL in `SERVER_URL` in the HTML and redeploy the frontend.

## 4. Gmail App Password

Enable 2-Step Verification on the Google account, then create an App Password in Google Account > Security > 2-Step Verification > App passwords. Put that generated password in `SMTP_PASS`. Never publish `.env` or commit it to Git.

## API

- `POST /auth/register` — `{ name, email, password }` (owner role is granted only to `OWNER_EMAIL`)
- `POST /auth/login` — `{ email, password }`
- `GET /auth/me` — Bearer token required
- `POST /auth/logout`
- `PATCH /auth/profile` — Bearer token required
- `PATCH /auth/password` — Bearer token required, `{ current, next }`
- `DELETE /auth/account` — Bearer token required
- `POST /contact` — `{ name, email, message }`
- `POST /send-code` and `POST /verify-code` — Bearer token required

Only the address configured in `OWNER_EMAIL` can become `owner`; all other accounts are `member`. Set this before deploying to prevent a stranger from claiming the owner account. Passwords are stored as bcrypt hashes. SQLite database is created automatically under `data/` unless `DB_FILE` is set.
