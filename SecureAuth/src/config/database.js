/**
 * database.js – MongoDB connection with Mongoose
 *
 * Uses a singleton pattern: the connection is established once
 * at startup and reused across the application.
 *
 * Connection events are logged so infrastructure issues surface
 * immediately in production dashboards.
 */

const mongoose = require('mongoose');
const logger = require('../utils/logger');

/**
 * Connect to MongoDB.
 * Exits the process on initial connection failure – there's no point
 * running an auth API without a database.
 */
const connectDB = async () => {
  try {
    const conn = await mongoose.connect(process.env.MONGO_URI, {
      // Mongoose 7+ has these options as defaults but we're explicit
      serverSelectionTimeoutMS: 5000, // fail fast if DB is unreachable
    });

    logger.info(`MongoDB connected: ${conn.connection.host}`);

    // ── Connection lifecycle events ──────────────────────────
    mongoose.connection.on('disconnected', () => {
      logger.warn('MongoDB disconnected. Attempting to reconnect...');
    });

    mongoose.connection.on('reconnected', () => {
      logger.info('MongoDB reconnected successfully');
    });

    mongoose.connection.on('error', (err) => {
      logger.error(`MongoDB connection error: ${err.message}`);
    });
  } catch (err) {
    logger.error(`Failed to connect to MongoDB: ${err.message}`);
    // Fatal – shut down so the process manager (PM2, k8s) restarts it
    process.exit(1);
  }
};

/**
 * Gracefully close the connection.
 * Called during SIGTERM / SIGINT handlers in server.js.
 */
const disconnectDB = async () => {
  await mongoose.connection.close();
  logger.info('MongoDB connection closed');
};

module.exports = { connectDB, disconnectDB };
