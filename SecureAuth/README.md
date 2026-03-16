# 🔐 SecureAuth – JWT Authentication API

> A production-ready authentication backend built with **Node.js**, **Express**, and **MongoDB**, demonstrating industry-standard security practices including JWT dual-token authentication, bcrypt password hashing, account lockout, and defense-in-depth middleware.

[![Node.js](https://img.shields.io/badge/Node.js-18%2B-green?logo=node.js)](https://nodejs.org)
[![Express](https://img.shields.io/badge/Express-4.18-lightgrey?logo=express)](https://expressjs.com)
[![MongoDB](https://img.shields.io/badge/MongoDB-8.0-green?logo=mongodb)](https://mongodb.com)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

---

## 📋 Table of Contents

- [System Architecture](#-system-architecture)
- [Features](#-features)
- [Folder Structure](#-folder-structure)
- [API Endpoints](#-api-endpoints)
- [Security Practices](#-security-practices)
- [Installation](#-installation)
- [Environment Variables](#-environment-variables)
- [Running the Project](#-running-the-project)
- [Running Tests](#-running-tests)
- [Token Flow](#-token-flow)
- [Error Handling](#-error-handling)

---

## 🏗 System Architecture

```
┌─────────────┐    HTTPS     ┌──────────────────────────────────────────────┐
│   Client    │ ──────────▶ │                Express App                    │
│  (Browser / │             │                                                │
│   Mobile)   │             │  ┌──────────┐  ┌────────────┐  ┌──────────┐  │
└─────────────┘             │  │ Helmet   │  │    CORS    │  │  Rate    │  │
                             │  │(headers) │  │  (origin)  │  │ Limiter  │  │
       ▲                     │  └──────────┘  └────────────┘  └──────────┘  │
       │ Access Token        │       ↓               ↓               ↓       │
       │ (Bearer / 15 min)   │  ┌────────────────────────────────────────┐  │
       │                     │  │          Route Layer                   │  │
       │ Refresh Token       │  │  /api/auth/register  /api/auth/login   │  │
       │ (httpOnly Cookie    │  │  /api/auth/profile   /api/auth/logout  │  │
       │  / 7 days)          │  └────────────────────────────────────────┘  │
                             │       ↓                                        │
                             │  ┌────────────────────────────────────────┐  │
                             │  │         Middleware Stack                │  │
                             │  │  Validation → Auth → Controller        │  │
                             │  └────────────────────────────────────────┘  │
                             │       ↓                                        │
                             │  ┌────────────────────────────────────────┐  │
                             │  │           Controller Layer              │  │
                             │  │  authController.js                      │  │
                             │  └────────────────────────────────────────┘  │
                             └──────────────────────────────────────────────┘
                                          │
                                          ▼
                             ┌────────────────────────┐
                             │   MongoDB (Mongoose)    │
                             │   users collection      │
                             └────────────────────────┘
```

### Request Lifecycle

```
Request
  │
  ├─▶ Helmet (security headers)
  ├─▶ CORS check
  ├─▶ Rate limiter
  ├─▶ Body parser + size limit
  ├─▶ MongoDB sanitise (NoSQL injection)
  ├─▶ Joi validation (schema check)
  ├─▶ JWT authenticate middleware (protected routes only)
  ├─▶ Controller handler
  └─▶ Error handler (catches anything thrown above)
```

---

## ✨ Features

| Feature | Implementation |
|---|---|
| **User Registration** | Joi validation → bcrypt hash → MongoDB |
| **Secure Login** | Timing-safe comparison, account lockout after 5 failures |
| **Password Hashing** | bcrypt with configurable salt rounds (default: 12) |
| **Access Token** | JWT, 15-minute expiry, signed with HS256 |
| **Refresh Token** | JWT in httpOnly cookie, 7-day expiry, DB-stored hash |
| **Token Rotation** | New refresh token issued on every `/refresh` call |
| **Protected Routes** | `authenticate` middleware verifies every request |
| **Role-Based Access** | `authorise('admin')` guard (extensible) |
| **Logout** | Clears DB token hash + expires cookie |
| **Account Lockout** | 5 failed attempts → 30-minute lock |
| **Input Validation** | Joi schemas with detailed error messages |
| **NoSQL Injection** | `express-mongo-sanitize` strips `$` and `.` |
| **XSS Protection** | `xss-clean` sanitises body/query/params |
| **Security Headers** | `helmet` sets HSTS, X-Frame-Options, CSP, etc. |
| **Rate Limiting** | Global + per-auth-route limits |
| **Structured Logging** | Winston (JSON in prod, coloured in dev) |
| **Graceful Shutdown** | SIGTERM/SIGINT handled; DB closed cleanly |

---

## 📁 Folder Structure

```
SecureAuth/
├── src/
│   ├── config/
│   │   └── database.js          # MongoDB connection & lifecycle events
│   ├── controllers/
│   │   └── authController.js    # register, login, logout, refresh, profile
│   ├── middleware/
│   │   ├── authenticate.js      # JWT verification + user attachment
│   │   ├── errorHandler.js      # Global error handler + 404
│   │   └── validation.js        # Joi schema validation factory
│   ├── models/
│   │   └── User.js              # Mongoose schema, bcrypt hooks, instance methods
│   ├── routes/
│   │   └── auth.routes.js       # Route → middleware → controller wiring
│   ├── utils/
│   │   ├── apiResponse.js       # Standardised sendSuccess / sendError helpers
│   │   ├── jwt.js               # Token generation & verification
│   │   └── logger.js            # Winston logger configuration
│   ├── app.js                   # Express app (middleware stack + routes)
│   └── server.js                # HTTP server startup & graceful shutdown
├── tests/
│   └── auth.test.js             # Integration tests (supertest + jest)
├── .env.example                 # Template – copy to .env and fill in values
├── .gitignore
├── jest.config.js
├── package.json
└── README.md
```

---

## 📡 API Endpoints

### Base URL: `http://localhost:5000/api/auth`

---

#### `POST /register`

Create a new user account.

**Request Body:**
```json
{
  "name": "Jane Doe",
  "email": "jane@example.com",
  "password": "StrongPass1!",
  "confirmPassword": "StrongPass1!"
}
```

**Success `201`:**
```json
{
  "success": true,
  "message": "Account created successfully.",
  "data": {
    "user": { "_id": "...", "name": "Jane Doe", "email": "jane@example.com", "role": "user" },
    "accessToken": "eyJhbGci..."
  }
}
```

---

#### `POST /login`

Authenticate and receive tokens.

**Request Body:**
```json
{ "email": "jane@example.com", "password": "StrongPass1!" }
```

**Success `200`:**
```json
{
  "success": true,
  "message": "Login successful.",
  "data": {
    "user": { ... },
    "accessToken": "eyJhbGci..."
  }
}
```
> A `refreshToken` httpOnly cookie is also set automatically.

---

#### `GET /profile` 🔒

Returns the authenticated user's profile.

**Headers:**
```
Authorization: Bearer <accessToken>
```

**Success `200`:**
```json
{
  "success": true,
  "message": "Profile retrieved successfully.",
  "data": { "user": { ... } }
}
```

---

#### `POST /logout` 🔒

Invalidates the refresh token.

**Headers:** `Authorization: Bearer <accessToken>`

**Success `200`:**
```json
{ "success": true, "message": "Logged out successfully." }
```

---

#### `POST /refresh`

Exchange a valid refresh token (from cookie) for a new access token.

**Success `200`:**
```json
{ "success": true, "data": { "accessToken": "eyJhbGci..." } }
```

---

#### `GET /health`

```json
{ "success": true, "status": "healthy", "timestamp": "...", "environment": "development" }
```

---

## 🔒 Security Practices

### 1. Password Hashing (bcrypt)
Passwords are **never stored in plain text**. bcrypt's adaptive cost factor (default: 12 rounds) means hashing takes ~250ms, making bulk brute-force attacks computationally expensive.

### 2. Dual-Token Strategy
| Token | Location | Lifetime | Purpose |
|---|---|---|---|
| Access Token | `Authorization` header | 15 minutes | API authentication |
| Refresh Token | httpOnly cookie | 7 days | Silent re-authentication |

The access token is short-lived to limit blast radius if stolen. The refresh token is in a `httpOnly; Secure; SameSite=Strict` cookie — JavaScript running in the browser **cannot** read it, preventing XSS-based token theft.

### 3. Refresh Token Rotation
Every `/refresh` call issues a **new** refresh token and invalidates the old one. If a stolen token is reused, the system detects it and invalidates all tokens for the user.

### 4. User Enumeration Prevention
Login always returns the same generic error (`Invalid email or password`) whether the email doesn't exist or the password is wrong. bcrypt is always called (even for non-existent users) to prevent timing-based enumeration.

### 5. Account Lockout
After 5 failed login attempts the account is locked for 30 minutes. Counters reset on successful authentication.

### 6. NoSQL Injection Prevention
`express-mongo-sanitize` strips `$` and `.` characters from user input, preventing operators from being injected into MongoDB queries.

### 7. Security Headers (Helmet)
Helmet automatically sets HTTP headers that instruct browsers to:
- Only load resources over HTTPS (HSTS)
- Refuse to be embedded in frames (Clickjacking)
- Not sniff MIME types (Content-Type sniffing)

### 8. Rate Limiting
Two layers of rate limiting:
- **Global**: 100 requests / 15 minutes per IP
- **Auth routes**: 10 requests / 15 minutes per IP (login, register)

### 9. Input Validation
All input is validated and sanitised by Joi **before** it reaches the database layer. Unknown fields are stripped automatically.

### 10. Sensitive Field Exclusion
`password`, `refreshTokenHash`, and `failedLoginAttempts` have `select: false` in the Mongoose schema and are excluded from `toJSON()`. They are **never** accidentally returned in an API response.

---

## 🚀 Installation

### Prerequisites

- **Node.js** ≥ 18.0.0
- **MongoDB** ≥ 6.0 (local install or [MongoDB Atlas](https://www.mongodb.com/atlas))
- **npm** ≥ 9.0.0

### Steps

```bash
# 1. Clone the repository
git clone https://github.com/your-username/secureauth.git
cd secureauth

# 2. Install dependencies
npm install

# 3. Configure environment
cp .env.example .env
# Edit .env with your values (see below)

# 4. Generate a strong JWT secret
node -e "require('crypto').randomBytes(64).toString('hex')" | pbcopy

# 5. Start the development server
npm run dev

# 6. Verify it's running
curl http://localhost:5000/health
```

---

## ⚙️ Environment Variables

Copy `.env.example` to `.env` and configure:

| Variable | Description | Default |
|---|---|---|
| `NODE_ENV` | `development` or `production` | `development` |
| `PORT` | HTTP server port | `5000` |
| `MONGO_URI` | MongoDB connection string | `mongodb://localhost:27017/secureauth` |
| `JWT_SECRET` | Access token signing secret | **Required** |
| `JWT_EXPIRES_IN` | Access token TTL | `15m` |
| `JWT_REFRESH_SECRET` | Refresh token signing secret | **Required** |
| `JWT_REFRESH_EXPIRES_IN` | Refresh token TTL | `7d` |
| `BCRYPT_SALT_ROUNDS` | bcrypt cost factor | `12` |
| `RATE_LIMIT_WINDOW_MS` | Rate limit window | `900000` (15 min) |
| `RATE_LIMIT_MAX_REQUESTS` | Max requests per window | `100` |
| `AUTH_RATE_LIMIT_MAX` | Max auth attempts per window | `10` |
| `ALLOWED_ORIGINS` | Comma-separated CORS origins | `http://localhost:3000` |

> ⚠️ **Never commit your `.env` file.** Use a secrets manager (AWS Secrets Manager, HashiCorp Vault) in production.

---

## ▶️ Running the Project

```bash
# Development (hot-reload with nodemon)
npm run dev

# Production
npm start

# Lint
npm run lint
```

---

## 🧪 Running Tests

```bash
# Run all tests
npm test

# Run with coverage report
npm test -- --coverage

# Watch mode
npm test -- --watch
```

Test output includes coverage for controllers, middleware, models, and utils.

---

## 🔄 Token Flow Diagram

```
  Client                          Server
    │                               │
    │── POST /register ────────────▶│
    │                               │ Hash password (bcrypt)
    │                               │ Save user to DB
    │                               │ Generate access + refresh tokens
    │◀── 201 + { accessToken } ─────│ + Set refreshToken cookie
    │                               │
    │── GET /profile ──────────────▶│
    │   Authorization: Bearer ...   │ Verify access token signature
    │                               │ Check expiry, user exists, isActive
    │◀── 200 + { user } ────────────│
    │                               │
    │   [15 minutes later – token expires]
    │                               │
    │── POST /refresh ─────────────▶│ (cookie sent automatically)
    │                               │ Verify refresh token
    │                               │ Compare hash in DB
    │                               │ Issue new access + refresh tokens
    │◀── 200 + { accessToken } ─────│ + Rotate refresh cookie
    │                               │
    │── POST /logout ──────────────▶│
    │   Authorization: Bearer ...   │ Clear refreshTokenHash in DB
    │                               │ Clear cookie
    │◀── 200 ────────────────────── │
```

---

## 🗃 Error Response Format

All errors follow the same envelope:

```json
{
  "success": false,
  "message": "Human-readable description",
  "errors": ["Field-level error 1", "Field-level error 2"]
}
```

| Status | Meaning |
|---|---|
| `400` | Bad request / invalid input |
| `401` | Unauthenticated (missing/invalid token) |
| `403` | Forbidden (insufficient role) |
| `409` | Conflict (duplicate email) |
| `422` | Validation failed |
| `423` | Account locked |
| `429` | Rate limit exceeded |
| `500` | Internal server error |

---

## 📄 License

MIT © SecureAuth
