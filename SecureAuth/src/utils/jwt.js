/**
 * jwt.js – JWT token generation and verification helpers
 *
 * Implements a dual-token strategy:
 *  • Access token  – short-lived (default 15 min), sent in Authorization header
 *  • Refresh token – long-lived (default 7 days), stored in httpOnly cookie
 *
 * This pattern limits the blast radius of a stolen access token and
 * provides a secure path to silently re-authenticate.
 */

const jwt = require('jsonwebtoken');
const logger = require('./logger');

/**
 * Generate a signed access token containing a minimal payload (userId only).
 * Never include sensitive data (password, PII) in a JWT payload –
 * the payload is only base64-encoded, NOT encrypted.
 *
 * @param {string} userId – MongoDB ObjectId as string
 * @returns {string} signed JWT
 */
const generateAccessToken = (userId) => {
  return jwt.sign(
    { sub: userId, type: 'access' },
    process.env.JWT_SECRET,
    {
      expiresIn: process.env.JWT_EXPIRES_IN || '15m',
      issuer: 'secureauth-api',
      audience: 'secureauth-client',
    }
  );
};

/**
 * Generate a signed refresh token.
 * Stored as an httpOnly, Secure, SameSite=Strict cookie –
 * inaccessible to JavaScript running in the browser (XSS protection).
 *
 * @param {string} userId
 * @returns {string} signed JWT
 */
const generateRefreshToken = (userId) => {
  return jwt.sign(
    { sub: userId, type: 'refresh' },
    process.env.JWT_REFRESH_SECRET,
    {
      expiresIn: process.env.JWT_REFRESH_EXPIRES_IN || '7d',
      issuer: 'secureauth-api',
      audience: 'secureauth-client',
    }
  );
};

/**
 * Verify an access token and return the decoded payload.
 * Throws a jwt error on invalid / expired tokens.
 *
 * @param {string} token
 * @returns {object} decoded payload
 */
const verifyAccessToken = (token) => {
  try {
    return jwt.verify(token, process.env.JWT_SECRET, {
      issuer: 'secureauth-api',
      audience: 'secureauth-client',
    });
  } catch (err) {
    logger.warn(`Access token verification failed: ${err.message}`);
    throw err;
  }
};

/**
 * Verify a refresh token and return the decoded payload.
 *
 * @param {string} token
 * @returns {object} decoded payload
 */
const verifyRefreshToken = (token) => {
  try {
    return jwt.verify(token, process.env.JWT_REFRESH_SECRET, {
      issuer: 'secureauth-api',
      audience: 'secureauth-client',
    });
  } catch (err) {
    logger.warn(`Refresh token verification failed: ${err.message}`);
    throw err;
  }
};

/**
 * Build cookie options for the refresh token.
 * httpOnly prevents JS access; Secure ensures HTTPS-only in production.
 *
 * @returns {import('express').CookieOptions}
 */
const refreshCookieOptions = () => ({
  httpOnly: true,
  secure: process.env.NODE_ENV === 'production',
  sameSite: 'strict',
  maxAge: 7 * 24 * 60 * 60 * 1000, // 7 days in ms
  path: '/',
});

module.exports = {
  generateAccessToken,
  generateRefreshToken,
  verifyAccessToken,
  verifyRefreshToken,
  refreshCookieOptions,
};
