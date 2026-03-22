# SecureAuth — JWT Authentication API

A production-ready auth backend built with Node.js, Express, and MongoDB.
I built this to go deep on security fundamentals — dual-token auth, account lockout,
bcrypt hashing, and defense-in-depth middleware all working together.

---

## What's inside
```
src/
├── config/
│   └── database.js          # MongoDB connection
├── controllers/
│   └── authController.js    # register, login, logout, refresh, profile
├── middleware/
│   ├── authenticate.js      # JWT verification
│   ├── errorHandler.js      # global error handler
│   └── validation.js        # Joi schema validation
├── models/
│   └── User.js              # Mongoose schema + bcrypt hooks
├── routes/
│   └── auth.routes.js       # routes wired to controllers
├── utils/
│   ├── apiResponse.js       # sendSuccess / sendError helpers
│   ├── jwt.js               # token generation and verification
│   └── logger.js            # Winston logger
├── app.js                   # middleware stack
└── server.js                # startup and graceful shutdown
```

---

## Endpoints

Base URL: `http://localhost:5000/api/auth`

| Method | Route | Auth | Description |
|--------|-------|------|-------------|
| POST | `/register` | — | Create account |
| POST | `/login` | — | Login → get tokens |
| GET | `/profile` | 🔒 | Get current user |
| POST | `/refresh` | — | Rotate tokens via cookie |
| POST | `/logout` | 🔒 | Invalidate refresh token |
| GET | `/health` | — | Health check |

---

## How the tokens work

Two tokens, two jobs:

- **Access token** — lives in the `Authorization` header, expires in 15 minutes
- **Refresh token** — lives in an `httpOnly` cookie, expires in 7 days

The access token is short-lived so if it leaks, the blast radius is small.
The refresh token is in a cookie JavaScript can't read, so XSS can't steal it.
Every `/refresh` call rotates both tokens — if a stolen token gets reused, everything gets invalidated.
```
POST /login       → access token (15m) + refresh cookie (7d)
GET  /profile     → Authorization: Bearer <accessToken>
POST /refresh     → new access token + new refresh cookie
POST /logout      → clears DB hash + expires cookie
```

---

## Security decisions

**bcrypt at 12 rounds** — slow by design, makes bulk brute-force expensive (~250ms per hash)

**Account lockout** — 5 failed attempts locks the account for 30 minutes

**No user enumeration** — login always returns `Invalid email or password`, whether
the email exists or not. bcrypt runs either way to prevent timing attacks.

**NoSQL injection** — `express-mongo-sanitize` strips `$` and `.` from all input

**Rate limiting** — 100 req/15min globally, 10 req/15min on auth routes

**Sensitive fields excluded** — `password`, `refreshTokenHash`, and `failedLoginAttempts`
have `select: false` and are stripped from `toJSON()`. They never show up in a response.

---

## Setup

Node.js 18+ and MongoDB 6+ required.
```bash
git clone https://github.com/Meet-hybrid/secureauth.git
cd secureauth

npm install
cp .env.example .env
```

Generate a secure JWT secret:
```bash
node -e "require('crypto').randomBytes(64).toString('hex')"
```

Then start it:
```bash
npm run dev        # development with hot reload
npm start          # production
npm test           # run tests
npm test -- --coverage   # with coverage report
```

---

## Environment variables

| Variable | Description | Default |
|----------|-------------|---------|
| `NODE_ENV` | `development` or `production` | `development` |
| `PORT` | Server port | `5000` |
| `MONGO_URI` | MongoDB connection string | `mongodb://localhost:27017/secureauth` |
| `JWT_SECRET` | Access token secret | **Required** |
| `JWT_EXPIRES_IN` | Access token TTL | `15m` |
| `JWT_REFRESH_SECRET` | Refresh token secret | **Required** |
| `JWT_REFRESH_EXPIRES_IN` | Refresh token TTL | `7d` |
| `BCRYPT_SALT_ROUNDS` | bcrypt cost factor | `12` |
| `ALLOWED_ORIGINS` | Comma-separated CORS origins | `http://localhost:3000` |

Don't commit your `.env`. Use a secrets manager in production.

---

## Error format

Every error comes back the same way:
```json
{
  "success": false,
  "message": "Human-readable description",
  "errors": ["field-level detail if any"]
}
```

---

## License
MIT
