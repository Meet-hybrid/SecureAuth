/**
 * validation.js – Request body validation using Joi
 *
 * Centralising validation here keeps controllers clean and
 * ensures consistent error messages across all endpoints.
 *
 * Joi validates input BEFORE it reaches the controller, so the
 * controller can trust its inputs are well-formed.
 */

const Joi = require('joi');
const { sendError } = require('../utils/apiResponse');

// ── Shared field definitions ─────────────────────────────────
const passwordSchema = Joi.string()
  .min(8)
  .max(128)
  .pattern(
    /^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[@$!%*?&])/,
    'strong password'
  )
  .required()
  .messages({
    'string.pattern.name':
      'Password must contain at least one uppercase letter, one lowercase letter, one number, and one special character (@$!%*?&)',
    'string.min': 'Password must be at least 8 characters',
    'string.max': 'Password cannot exceed 128 characters',
    'any.required': 'Password is required',
  });

// ── Schema definitions ───────────────────────────────────────
const schemas = {
  register: Joi.object({
    name: Joi.string().trim().min(2).max(50).required().messages({
      'string.min': 'Name must be at least 2 characters',
      'string.max': 'Name cannot exceed 50 characters',
      'any.required': 'Name is required',
    }),
    email: Joi.string().email({ tlds: { allow: false } }).lowercase().required().messages({
      'string.email': 'Please provide a valid email address',
      'any.required': 'Email is required',
    }),
    password: passwordSchema,
    confirmPassword: Joi.string().valid(Joi.ref('password')).required().messages({
      'any.only': 'Passwords do not match',
      'any.required': 'Please confirm your password',
    }),
  }),

  login: Joi.object({
    email: Joi.string().email({ tlds: { allow: false } }).lowercase().required().messages({
      'string.email': 'Please provide a valid email address',
      'any.required': 'Email is required',
    }),
    password: Joi.string().required().messages({
      'any.required': 'Password is required',
    }),
  }),
};

/**
 * Factory function – returns an Express middleware that validates
 * req.body against the named schema.
 *
 * Usage: router.post('/register', validate('register'), authController.register)
 *
 * @param {string} schemaName – key in the schemas map above
 * @returns {import('express').RequestHandler}
 */
const validate = (schemaName) => (req, res, next) => {
  const schema = schemas[schemaName];

  if (!schema) {
    // Developer error – fail loudly in dev, silently pass in prod
    if (process.env.NODE_ENV !== 'production') {
      return sendError(res, { statusCode: 500, message: `No validation schema: "${schemaName}"` });
    }
    return next();
  }

  const { error, value } = schema.validate(req.body, {
    abortEarly: false,   // collect ALL errors, not just the first
    stripUnknown: true,  // remove fields not in the schema (security)
  });

  if (error) {
    const errors = error.details.map((d) => d.message);
    return sendError(res, { statusCode: 422, message: 'Validation failed', errors });
  }

  // Replace req.body with the sanitised & coerced value
  req.body = value;
  next();
};

module.exports = { validate };
