/**
 * auth.routes.js – Authentication route definitions
 *
 * Each route wires together:
 *   rate limiter → validation middleware → [auth middleware] → controller
 *
 * Keeping route definitions separate from controller logic makes
 * the middleware chain explicit and easy to audit.
 */

const express = require('express');
const rateLimit = require('express-rate-limit');
const { register, login, logout, refresh, profile } = require('../controllers/authController');
const { validate } = require('../middleware/validation');
const { authenticate } = require('../middleware/authenticate');

const router = express.Router();

// ── Auth-specific rate limiter (stricter than global) ─────────
// Applies to login and register to slow down brute-force attacks
const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000, // 15 minutes
  max: parseInt(process.env.AUTH_RATE_LIMIT_MAX, 10) || 10,
  standardHeaders: true,
  legacyHeaders: false,
  message: {
    success: false,
    message: 'Too many attempts from this IP. Please try again after 15 minutes.',
  },
  skipSuccessfulRequests: true, // only count failed attempts toward the limit
});

// ── Route definitions ─────────────────────────────────────────

/**
 * @route   POST /api/auth/register
 * @desc    Create a new user account
 * @access  Public
 */
router.post('/register', authLimiter, validate('register'), register);

/**
 * @route   POST /api/auth/login
 * @desc    Authenticate user and issue tokens
 * @access  Public
 */
router.post('/login', authLimiter, validate('login'), login);

/**
 * @route   POST /api/auth/logout
 * @desc    Invalidate refresh token and clear cookie
 * @access  Private (requires valid access token)
 */
router.post('/logout', authenticate, logout);

/**
 * @route   POST /api/auth/refresh
 * @desc    Issue a new access token using the refresh token cookie
 * @access  Semi-public (requires valid refresh token cookie)
 */
router.post('/refresh', refresh);

/**
 * @route   GET /api/auth/profile
 * @desc    Return the authenticated user's profile
 * @access  Private (requires valid access token)
 */
router.get('/profile', authenticate, profile);

module.exports = router;
