/**
 * authController.js – Handlers for authentication endpoints
 *
 * register  POST /api/auth/register
 * login     POST /api/auth/login
 * logout    POST /api/auth/logout
 * refresh   POST /api/auth/refresh
 * profile   GET  /api/auth/profile  (protected)
 *
 * Each handler is intentionally thin – heavy lifting lives in
 * the model (hashing, token storage) and utility modules.
 *
 * Timing-safe patterns are used throughout to resist
 * user-enumeration and timing attacks.
 */

const User = require('../models/User');
const {
  generateAccessToken,
  generateRefreshToken,
  verifyRefreshToken,
  refreshCookieOptions,
} = require('../utils/jwt');
const { sendSuccess, sendError } = require('../utils/apiResponse');
const logger = require('../utils/logger');

// ── Register ─────────────────────────────────────────────────

/**
 * POST /api/auth/register
 *
 * Creates a new user account. The password is hashed by the
 * Mongoose pre-save hook before hitting the database.
 */
const register = async (req, res, next) => {
  try {
    const { name, email, password } = req.body;
    // confirmPassword is validated by Joi but not stored

    // Check for duplicate email (also enforced by DB unique index,
    // but checking here gives a nicer error message faster)
    const existing = await User.findOne({ email });
    if (existing) {
      return sendError(res, {
        statusCode: 409,
        message: 'An account with this email already exists.',
      });
    }

    const user = await User.create({ name, email, password });

    // Generate tokens immediately so the user is logged in post-registration
    const accessToken = generateAccessToken(user._id.toString());
    const refreshToken = generateRefreshToken(user._id.toString());

    // Store a hash of the refresh token in the DB
    await user.setRefreshToken(refreshToken);

    // Set refresh token as httpOnly cookie
    res.cookie('refreshToken', refreshToken, refreshCookieOptions());

    logger.info(`New user registered: ${user.email} (${user._id})`);

    return sendSuccess(res, {
      statusCode: 201,
      message: 'Account created successfully.',
      data: {
        user: user.toJSON(),
        accessToken,
      },
    });
  } catch (err) {
    next(err);
  }
};

// ── Login ────────────────────────────────────────────────────

/**
 * POST /api/auth/login
 *
 * Validates credentials, handles account lockout, issues tokens.
 *
 * SECURITY NOTE: We use the same generic error message whether the
 * email doesn't exist OR the password is wrong. This prevents
 * user enumeration (an attacker can't learn which emails are registered).
 */
const login = async (req, res, next) => {
  try {
    const { email, password } = req.body;

    // Select password and lockout fields (they're excluded by default)
    const user = await User.findOne({ email }).select(
      '+password +failedLoginAttempts +lockUntil'
    );

    // ── Timing-safe: always run bcrypt even for unknown emails ─
    // If we returned early when user is not found, an attacker could
    // distinguish valid emails by response time (timing attack).
    const dummyHash =
      '$2a$12$invalidhashusedtopaddingresptimexxxxxxxxxxxxxxxxxxxxxxxxx';

    // Account doesn't exist → still run bcrypt, then return generic error
    if (!user) {
      await require('bcryptjs').compare(password, dummyHash);
      return sendError(res, {
        statusCode: 401,
        message: 'Invalid email or password.',
      });
    }

    // ── Account lockout check ─────────────────────────────────
    if (user.isLocked()) {
      const minutesLeft = Math.ceil((user.lockUntil - Date.now()) / 60000);
      return sendError(res, {
        statusCode: 423,
        message: `Account temporarily locked. Try again in ${minutesLeft} minute(s).`,
      });
    }

    // ── Password verification ─────────────────────────────────
    const isMatch = await user.comparePassword(password);

    if (!isMatch) {
      await user.incrementFailedAttempts();
      return sendError(res, {
        statusCode: 401,
        message: 'Invalid email or password.',
      });
    }

    // ── Inactive account ──────────────────────────────────────
    if (!user.isActive) {
      return sendError(res, {
        statusCode: 401,
        message: 'This account has been deactivated. Please contact support.',
      });
    }

    // ── Success path ──────────────────────────────────────────
    await user.resetFailedAttempts();

    user.lastLoginAt = new Date();
    await user.save({ validateBeforeSave: false });

    const accessToken = generateAccessToken(user._id.toString());
    const refreshToken = generateRefreshToken(user._id.toString());

    await user.setRefreshToken(refreshToken);
    res.cookie('refreshToken', refreshToken, refreshCookieOptions());

    logger.info(`User logged in: ${user.email} (${user._id}) from ${req.ip}`);

    return sendSuccess(res, {
      message: 'Login successful.',
      data: {
        user: user.toJSON(),
        accessToken,
      },
    });
  } catch (err) {
    next(err);
  }
};

// ── Logout ───────────────────────────────────────────────────

/**
 * POST /api/auth/logout
 *
 * Invalidates the refresh token both server-side (DB) and client-side
 * (clears the cookie). The access token will naturally expire.
 *
 * This route is protected – the user must be authenticated.
 */
const logout = async (req, res, next) => {
  try {
    // Clear the stored refresh token hash in the database
    await req.user.setRefreshToken(null);

    // Clear the cookie on the client side
    res.clearCookie('refreshToken', { httpOnly: true, sameSite: 'strict' });

    logger.info(`User logged out: ${req.user.email} (${req.user._id})`);

    return sendSuccess(res, { message: 'Logged out successfully.' });
  } catch (err) {
    next(err);
  }
};

// ── Refresh ──────────────────────────────────────────────────

/**
 * POST /api/auth/refresh
 *
 * Issues a new access token using the refresh token from the cookie.
 * Rotates the refresh token on every use (refresh token rotation)
 * to limit the window of abuse if a refresh token is stolen.
 */
const refresh = async (req, res, next) => {
  try {
    const token = req.cookies?.refreshToken;

    if (!token) {
      return sendError(res, {
        statusCode: 401,
        message: 'No refresh token provided.',
      });
    }

    // Verify JWT signature and expiry
    let decoded;
    try {
      decoded = verifyRefreshToken(token);
    } catch {
      return sendError(res, {
        statusCode: 401,
        message: 'Invalid or expired refresh token. Please log in again.',
      });
    }

    if (decoded.type !== 'refresh') {
      return sendError(res, { statusCode: 401, message: 'Invalid token type.' });
    }

    // Load user with stored token hash
    const user = await User.findById(decoded.sub).select('+refreshTokenHash');

    if (!user || !user.isActive) {
      return sendError(res, { statusCode: 401, message: 'Unauthorised.' });
    }

    // Verify the supplied token matches the stored hash
    const isValid = await user.verifyRefreshToken(token);
    if (!isValid) {
      // Possible token reuse attack – invalidate all tokens
      await user.setRefreshToken(null);
      logger.warn(`Refresh token reuse detected for user ${user.email}`);
      return sendError(res, {
        statusCode: 401,
        message: 'Token reuse detected. Please log in again.',
      });
    }

    // ── Token rotation ────────────────────────────────────────
    const newAccessToken = generateAccessToken(user._id.toString());
    const newRefreshToken = generateRefreshToken(user._id.toString());

    await user.setRefreshToken(newRefreshToken);
    res.cookie('refreshToken', newRefreshToken, refreshCookieOptions());

    return sendSuccess(res, {
      message: 'Token refreshed.',
      data: { accessToken: newAccessToken },
    });
  } catch (err) {
    next(err);
  }
};

// ── Profile ──────────────────────────────────────────────────

/**
 * GET /api/auth/profile  (protected)
 *
 * Returns the authenticated user's profile.
 * req.user is populated by the authenticate middleware.
 */
const profile = async (req, res, next) => {
  try {
    return sendSuccess(res, {
      message: 'Profile retrieved successfully.',
      data: { user: req.user.toJSON() },
    });
  } catch (err) {
    next(err);
  }
};

module.exports = { register, login, logout, refresh, profile };
