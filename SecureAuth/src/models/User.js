/**
 * User.js – Mongoose schema and model for application users
 *
 * Security considerations baked into the schema:
 *  • Password is never returned by default (select: false)
 *  • Passwords are hashed with bcrypt before every save
 *  • Email is indexed and forced to lowercase for consistency
 *  • Failed login tracking enables account lockout (brute-force protection)
 *  • Refresh token is stored hashed, not in plain text
 */

const mongoose = require('mongoose');
const bcrypt = require('bcryptjs');
const logger = require('../utils/logger');

// ── Schema definition ────────────────────────────────────────
const userSchema = new mongoose.Schema(
  {
    // ── Identity ─────────────────────────────────────────────
    name: {
      type: String,
      required: [true, 'Name is required'],
      trim: true,
      minlength: [2, 'Name must be at least 2 characters'],
      maxlength: [50, 'Name cannot exceed 50 characters'],
    },

    email: {
      type: String,
      required: [true, 'Email is required'],
      unique: true,
      lowercase: true,    // normalise before storing
      trim: true,
      match: [
        /^[^\s@]+@[^\s@]+\.[^\s@]+$/,
        'Please provide a valid email address',
      ],
      index: true,
    },

    // ── Authentication ────────────────────────────────────────
    password: {
      type: String,
      required: [true, 'Password is required'],
      minlength: [8, 'Password must be at least 8 characters'],
      select: false, // NEVER returned in queries by default
    },

    // Stored hash of the refresh token – we compare hashes, not plaintext
    refreshTokenHash: {
      type: String,
      select: false,
    },

    // ── Brute-force protection ────────────────────────────────
    failedLoginAttempts: {
      type: Number,
      default: 0,
      select: false,
    },

    lockUntil: {
      type: Date,
      select: false,
    },

    // ── Account state ─────────────────────────────────────────
    isActive: {
      type: Boolean,
      default: true,
    },

    role: {
      type: String,
      enum: ['user', 'admin'],
      default: 'user',
    },

    lastLoginAt: {
      type: Date,
    },

    passwordChangedAt: {
      type: Date,
    },
  },
  {
    timestamps: true, // adds createdAt and updatedAt automatically
    // Exclude sensitive fields from toJSON output
    toJSON: {
      transform(doc, ret) {
        delete ret.password;
        delete ret.refreshTokenHash;
        delete ret.failedLoginAttempts;
        delete ret.lockUntil;
        delete ret.__v;
        return ret;
      },
    },
  }
);

// ── Indexes ──────────────────────────────────────────────────
// Compound index to support "find active users by email" queries
userSchema.index({ email: 1, isActive: 1 });

// ── Middleware: hash password before save ────────────────────
userSchema.pre('save', async function (next) {
  // Only re-hash if the password field was actually modified
  if (!this.isModified('password')) return next();

  try {
    const saltRounds = parseInt(process.env.BCRYPT_SALT_ROUNDS, 10) || 12;
    this.password = await bcrypt.hash(this.password, saltRounds);

    // Track when the password was changed so we can invalidate old JWTs
    if (!this.isNew) {
      this.passwordChangedAt = new Date();
    }

    next();
  } catch (err) {
    logger.error(`Password hashing error: ${err.message}`);
    next(err);
  }
});

// ── Instance methods ─────────────────────────────────────────

/**
 * Compare a plain-text password against the stored hash.
 * Using bcrypt.compare protects against timing attacks.
 *
 * @param {string} candidatePassword – plain text from login request
 * @returns {Promise<boolean>}
 */
userSchema.methods.comparePassword = async function (candidatePassword) {
  return bcrypt.compare(candidatePassword, this.password);
};

/**
 * Check whether the account is currently locked due to too many
 * failed login attempts.
 *
 * @returns {boolean}
 */
userSchema.methods.isLocked = function () {
  return !!(this.lockUntil && this.lockUntil > Date.now());
};

/**
 * Increment failed login counter. Lock account after 5 consecutive
 * failures for 30 minutes.
 */
userSchema.methods.incrementFailedAttempts = async function () {
  const MAX_ATTEMPTS = 5;
  const LOCK_DURATION_MS = 30 * 60 * 1000; // 30 minutes

  this.failedLoginAttempts += 1;

  if (this.failedLoginAttempts >= MAX_ATTEMPTS) {
    this.lockUntil = new Date(Date.now() + LOCK_DURATION_MS);
    logger.warn(`Account locked for user ${this.email} after ${MAX_ATTEMPTS} failed attempts`);
  }

  await this.save({ validateBeforeSave: false });
};

/**
 * Reset login tracking after a successful authentication.
 */
userSchema.methods.resetFailedAttempts = async function () {
  if (this.failedLoginAttempts > 0 || this.lockUntil) {
    this.failedLoginAttempts = 0;
    this.lockUntil = undefined;
    await this.save({ validateBeforeSave: false });
  }
};

/**
 * Store a hashed version of the refresh token.
 * If the token is null (logout), clear the stored hash.
 *
 * @param {string|null} token
 */
userSchema.methods.setRefreshToken = async function (token) {
  if (token) {
    // Hash with a lower cost factor – this is not a password,
    // just a secondary defence layer if the DB is compromised.
    this.refreshTokenHash = await bcrypt.hash(token, 8);
  } else {
    this.refreshTokenHash = undefined;
  }
  await this.save({ validateBeforeSave: false });
};

/**
 * Verify that a supplied refresh token matches the stored hash.
 *
 * @param {string} token
 * @returns {Promise<boolean>}
 */
userSchema.methods.verifyRefreshToken = async function (token) {
  if (!this.refreshTokenHash) return false;
  return bcrypt.compare(token, this.refreshTokenHash);
};

const User = mongoose.model('User', userSchema);

module.exports = User;
