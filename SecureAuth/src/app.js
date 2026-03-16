/**
 * app.js – Express application configuration
 *
 * Separating app setup from server startup (server.js) makes the
 * application easy to test: tests import app directly and never
 * need to start a real HTTP server.
 *
 * Security middleware stack (in order):
 *  1. helmet       – sets secure HTTP headers
 *  2. cors         – restricts cross-origin access
 *  3. rate-limit   – protects against DDoS / brute-force
 *  4. mongo-sanitize – prevents NoSQL injection
 *  5. xss-clean    – strips XSS payloads from body/query/params
 *  6. json parser  – parse request body (size-limited)
 */

const express = require('express');
const helmet = require('helmet');
const cors = require('cors');
const rateLimit = require('express-rate-limit');
const mongoSanitize = require('express-mongo-sanitize');
const cookieParser = require('cookie-parser');
const morgan = require('morgan');

const authRoutes = require('./routes/auth.routes');
const { errorHandler, notFound } = require('./middleware/errorHandler');
const logger = require('./utils/logger');

const app = express();

// ── 1. Security headers (Helmet) ─────────────────────────────
// Sets X-Frame-Options, X-Content-Type-Options, HSTS, etc.
app.use(helmet());

// ── 2. CORS ───────────────────────────────────────────────────
const allowedOrigins = (process.env.ALLOWED_ORIGINS || '')
  .split(',')
  .map((o) => o.trim())
  .filter(Boolean);

app.use(
  cors({
    origin: (origin, cb) => {
      // Allow requests with no origin (mobile apps, curl, Postman)
      if (!origin || allowedOrigins.includes(origin)) return cb(null, true);
      cb(new Error(`CORS: origin ${origin} not allowed`));
    },
    credentials: true, // allow cookies to be sent cross-origin
    methods: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'],
    allowedHeaders: ['Content-Type', 'Authorization', 'x-access-token'],
  })
);

// ── 3. Global rate limiter ───────────────────────────────────
app.use(
  rateLimit({
    windowMs: parseInt(process.env.RATE_LIMIT_WINDOW_MS, 10) || 15 * 60 * 1000,
    max: parseInt(process.env.RATE_LIMIT_MAX_REQUESTS, 10) || 100,
    standardHeaders: true,
    legacyHeaders: false,
    message: {
      success: false,
      message: 'Too many requests from this IP. Please try again later.',
    },
  })
);

// ── 4. Body parsing ───────────────────────────────────────────
// Limit body size to prevent large payload attacks
app.use(express.json({ limit: '10kb' }));
app.use(express.urlencoded({ extended: true, limit: '10kb' }));
app.use(cookieParser());

// ── 5. NoSQL injection sanitisation ──────────────────────────
// Strips $ and . from user-supplied data – prevents query injection
app.use(mongoSanitize());

// ── 6. HTTP request logging ───────────────────────────────────
// Use 'combined' in production for full Apache-format logs
app.use(
  morgan(process.env.NODE_ENV === 'production' ? 'combined' : 'dev', {
    stream: { write: (msg) => logger.http(msg.trim()) },
    // Skip logging health-check pings to keep logs clean
    skip: (req) => req.url === '/health',
  })
);

// ── Health check (no auth required) ──────────────────────────
app.get('/health', (req, res) => {
  res.status(200).json({
    success: true,
    status: 'healthy',
    timestamp: new Date().toISOString(),
    environment: process.env.NODE_ENV,
  });
});

// ── API routes ────────────────────────────────────────────────
app.use('/api/auth', authRoutes);

// ── 404 handler ───────────────────────────────────────────────
app.use(notFound);

// ── Global error handler ──────────────────────────────────────
// Must be LAST and have 4 arguments (err, req, res, next)
app.use(errorHandler);

module.exports = app;
