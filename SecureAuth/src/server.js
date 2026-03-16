/**
 * server.js – HTTP server entry point
 *
 * Responsibilities:
 *  • Load environment variables before anything else
 *  • Connect to the database
 *  • Start the HTTP server
 *  • Handle graceful shutdown on SIGTERM / SIGINT
 *
 * Graceful shutdown ensures:
 *  • In-flight requests finish before the process exits
 *  • The database connection is properly closed
 *  • No data corruption from abrupt termination
 */

'use strict';

// Load .env FIRST – before any other module that might read env vars
require('dotenv').config();

const http = require('http');
const app = require('./app');
const { connectDB, disconnectDB } = require('./config/database');
const logger = require('./utils/logger');

const PORT = parseInt(process.env.PORT, 10) || 5000;

// ── Startup ───────────────────────────────────────────────────
const start = async () => {
  // Connect to MongoDB before accepting HTTP traffic
  await connectDB();

  const server = http.createServer(app);

  server.listen(PORT, () => {
    logger.info(`SecureAuth API running on port ${PORT} [${process.env.NODE_ENV}]`);
    logger.info(`Health check: http://localhost:${PORT}/health`);
  });

  // ── Graceful shutdown ──────────────────────────────────────
  const shutdown = async (signal) => {
    logger.info(`${signal} received – shutting down gracefully...`);

    server.close(async () => {
      logger.info('HTTP server closed');
      await disconnectDB();
      logger.info('Shutdown complete');
      process.exit(0);
    });

    // Force exit if graceful shutdown takes too long
    setTimeout(() => {
      logger.error('Forced shutdown after timeout');
      process.exit(1);
    }, 10_000);
  };

  process.on('SIGTERM', () => shutdown('SIGTERM'));
  process.on('SIGINT', () => shutdown('SIGINT'));

  // ── Unhandled rejections / exceptions ─────────────────────
  process.on('unhandledRejection', (reason) => {
    logger.error(`Unhandled Promise Rejection: ${reason}`);
    shutdown('unhandledRejection');
  });

  process.on('uncaughtException', (err) => {
    logger.error(`Uncaught Exception: ${err.message}\n${err.stack}`);
    shutdown('uncaughtException');
  });
};

start();
