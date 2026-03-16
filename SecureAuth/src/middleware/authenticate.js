/**
 * authenticate.js – JWT authentication middleware
 *
 * Protects routes by verifying the access token attached to
 * each request. On success it populates req.user with the
 * authenticated user document so downstream handlers don't
 * need to re-query the database.
 *
 * Token extraction order:
 *  1. Authorization: Bearer <token> header  (standard REST)
 *  2. x-access-token header                 (legacy fallback)
 *
 * Refresh tokens are intentionally NOT checked here –
 * they are handled exclusively on the /refresh route.
 */

const jwt = require('jsonwebtoken');
const User = require('../models/User');
const { verifyAccessToken } = require('../utils/jwt');
const { sendError } = require('../utils/apiResponse');
const logger = require('../utils/logger');

/**
 * authenticate – verifies the JWT access token and attaches the
 * user to req.user. Returns 401 on any failure.
 *
 * @type {import('express').RequestHandler}
 */
const authenticate = async (req, res, next) => {
  try {
    // ── 1. Extract token ──────────────────────────────────────
    let token;

    const authHeader = req.headers.authorization;
    if (authHeader && authHeader.startsWith('Bearer ')) {
      token = authHeader.split(' ')[1];
    } else if (req.headers['x-access-token']) {
      token = req.headers['x-access-token'];
    }

    if (!token) {
      return sendError(res, {
        statusCode: 401,
        message: 'Access denied. No token provided.',
      });
    }

    // ── 2. Verify signature & expiry ─────────────────────────
    let decoded;
    try {
      decoded = verifyAccessToken(token);
    } catch (err) {
      if (err instanceof jwt.TokenExpiredError) {
        return sendError(res, {
          statusCode: 401,
          message: 'Token has expired. Please log in again.',
        });
      }
      if (err instanceof jwt.JsonWebTokenError) {
        return sendError(res, {
          statusCode: 401,
          message: 'Invalid token. Please log in again.',
        });
      }
      throw err; // unexpected error – let error handler deal with it
    }

    // Ensure this is an access token (not a refresh token being misused)
    if (decoded.type !== 'access') {
      return sendError(res, { statusCode: 401, message: 'Invalid token type.' });
    }

    // ── 3. Load user from DB ──────────────────────────────────
    // We always hit the DB to ensure deactivated accounts can't
    // use still-valid tokens.
    const user = await User.findById(decoded.sub).select('+passwordChangedAt');

    if (!user) {
      return sendError(res, {
        statusCode: 401,
        message: 'The user belonging to this token no longer exists.',
      });
    }

    if (!user.isActive) {
      return sendError(res, {
        statusCode: 401,
        message: 'This account has been deactivated.',
      });
    }

    // ── 4. Check if password changed after token was issued ───
    // Invalidates tokens from before a password reset.
    if (user.passwordChangedAt) {
      const changedAt = Math.floor(user.passwordChangedAt.getTime() / 1000);
      if (decoded.iat < changedAt) {
        return sendError(res, {
          statusCode: 401,
          message: 'Password was recently changed. Please log in again.',
        });
      }
    }

    // ── 5. Attach user to request ─────────────────────────────
    req.user = user;
    next();
  } catch (err) {
    logger.error(`Authentication middleware error: ${err.message}`);
    next(err);
  }
};

/**
 * authorise – role-based access control guard.
 * Must be used AFTER authenticate.
 *
 * Usage: router.delete('/admin/users/:id', authenticate, authorise('admin'), handler)
 *
 * @param {...string} roles – allowed roles
 * @returns {import('express').RequestHandler}
 */
const authorise = (...roles) => (req, res, next) => {
  if (!req.user) {
    return sendError(res, { statusCode: 401, message: 'Not authenticated.' });
  }

  if (!roles.includes(req.user.role)) {
    return sendError(res, {
      statusCode: 403,
      message: 'You do not have permission to perform this action.',
    });
  }

  next();
};

module.exports = { authenticate, authorise };
