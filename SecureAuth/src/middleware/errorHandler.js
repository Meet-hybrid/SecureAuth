/**
 * errorHandler.js – Centralised Express error handler
 *
 * All errors thrown anywhere in the application flow reach here
 * through next(err). This ensures:
 *  • Consistent response format for every error type
 *  • Sensitive error details never leak to clients in production
 *  • Every error is logged for observability
 *
 * Registered LAST in app.js (after all routes) as a 4-argument middleware.
 */

const mongoose = require('mongoose');
const { sendError } = require('../utils/apiResponse');
const logger = require('../utils/logger');

/**
 * Map well-known error types to user-friendly HTTP responses.
 *
 * @param {Error} err
 * @returns {{ statusCode: number, message: string, errors?: string[] }}
 */
const classifyError = (err) => {
  // ── Mongoose: duplicate key (e.g. unique email) ───────────
  if (err.code === 11000) {
    const field = Object.keys(err.keyValue || {})[0] || 'field';
    return {
      statusCode: 409,
      message: `${field.charAt(0).toUpperCase() + field.slice(1)} already in use.`,
    };
  }

  // ── Mongoose: validation error ────────────────────────────
  if (err instanceof mongoose.Error.ValidationError) {
    const errors = Object.values(err.errors).map((e) => e.message);
    return { statusCode: 422, message: 'Validation failed', errors };
  }

  // ── Mongoose: invalid ObjectId ────────────────────────────
  if (err instanceof mongoose.Error.CastError) {
    return { statusCode: 400, message: `Invalid ${err.path}: ${err.value}` };
  }

  // ── JWT errors (shouldn't reach here normally – caught in middleware) ──
  if (err.name === 'JsonWebTokenError') {
    return { statusCode: 401, message: 'Invalid token.' };
  }
  if (err.name === 'TokenExpiredError') {
    return { statusCode: 401, message: 'Token has expired.' };
  }

  // ── Custom operational error with a statusCode set ────────
  if (err.statusCode) {
    return { statusCode: err.statusCode, message: err.message };
  }

  // ── Unknown / programmer error ────────────────────────────
  return { statusCode: 500, message: 'An unexpected error occurred.' };
};

/**
 * Global error handler middleware.
 *
 * @type {import('express').ErrorRequestHandler}
 */
// eslint-disable-next-line no-unused-vars
const errorHandler = (err, req, res, next) => {
  // Always log the full error server-side
  logger.error({
    message: err.message,
    stack: err.stack,
    method: req.method,
    url: req.originalUrl,
    ip: req.ip,
    userId: req.user?._id,
  });

  const { statusCode, message, errors } = classifyError(err);

  // In production, mask 500-level details from clients
  const clientMessage =
    statusCode >= 500 && process.env.NODE_ENV === 'production'
      ? 'An unexpected error occurred.'
      : message;

  return sendError(res, { statusCode, message: clientMessage, errors });
};

/**
 * 404 handler – catches requests that didn't match any route.
 *
 * @type {import('express').RequestHandler}
 */
const notFound = (req, res) => {
  sendError(res, {
    statusCode: 404,
    message: `Route ${req.method} ${req.originalUrl} not found.`,
  });
};

module.exports = { errorHandler, notFound };
