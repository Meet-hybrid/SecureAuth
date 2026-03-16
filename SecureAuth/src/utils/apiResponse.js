/**
 * apiResponse.js – Standardised HTTP response helpers
 *
 * Enforces a consistent response envelope across every endpoint:
 *   { success, message, data?, errors?, meta? }
 *
 * Consuming clients can always rely on `success` to branch logic
 * and `message` for a human-readable status.
 */

/**
 * Send a successful response.
 * @param {import('express').Response} res
 * @param {object} options
 * @param {number}  [options.statusCode=200]
 * @param {string}  [options.message='Success']
 * @param {*}       [options.data]
 * @param {object}  [options.meta]   – pagination, counts, etc.
 */
const sendSuccess = (res, { statusCode = 200, message = 'Success', data, meta } = {}) => {
  const body = { success: true, message };
  if (data !== undefined) body.data = data;
  if (meta !== undefined) body.meta = meta;
  return res.status(statusCode).json(body);
};

/**
 * Send an error response.
 * @param {import('express').Response} res
 * @param {object} options
 * @param {number}   [options.statusCode=500]
 * @param {string}   [options.message='Internal Server Error']
 * @param {string[]} [options.errors]  – field-level validation errors
 */
const sendError = (res, { statusCode = 500, message = 'Internal Server Error', errors } = {}) => {
  const body = { success: false, message };
  if (errors !== undefined) body.errors = errors;
  return res.status(statusCode).json(body);
};

module.exports = { sendSuccess, sendError };
