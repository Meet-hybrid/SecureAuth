/**
 * logger.js – Centralized logging with Winston
 *
 * Uses structured JSON logs in production for easy parsing by
 * log aggregation tools (Datadog, Splunk, CloudWatch, etc.)
 * and human-readable coloured output in development.
 */

const { createLogger, format, transports } = require('winston');
const path = require('path');

const { combine, timestamp, errors, json, colorize, printf } = format;

// ── Dev format ──────────────────────────────────────────────
const devFormat = printf(({ level, message, timestamp, stack }) => {
  return `${timestamp} [${level}]: ${stack || message}`;
});

// ── Production transport: JSON to file + console ─────────────
const productionTransports = [
  new transports.Console(),
  new transports.File({
    filename: path.join('logs', 'error.log'),
    level: 'error',
  }),
  new transports.File({
    filename: path.join('logs', 'combined.log'),
  }),
];

// ── Development transport: coloured console only ─────────────
const developmentTransports = [
  new transports.Console({
    format: combine(colorize(), timestamp({ format: 'HH:mm:ss' }), devFormat),
  }),
];

const logger = createLogger({
  level: process.env.NODE_ENV === 'production' ? 'info' : 'debug',
  format: combine(timestamp(), errors({ stack: true }), json()),
  transports:
    process.env.NODE_ENV === 'production'
      ? productionTransports
      : developmentTransports,
  // Don't crash the process on unhandled exceptions
  exitOnError: false,
});

module.exports = logger;
