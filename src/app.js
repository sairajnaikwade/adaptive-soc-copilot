'use strict';
/**
 * app.js — SOC CoPilot Express Server
 *
 * Start: npm run dev   (development with nodemon)
 *        npm start     (production)
 *
 * Prerequisites:
 *   1. Copy .env.example → .env and fill in credentials
 *   2. Run: node src/db/migrate.js   (create tables)
 *   3. Run: node src/db/seed.js      (create dev accounts)
 */
const path = require('path');
require('dotenv').config({ path: path.join(__dirname, '../.env') });

// Fail closed before any middleware is built or the server listens: a predictable OTP
// must never be served outside local development.
const { assertDemoModeSafe, isDemoOtpEnabled } = require('./services/otpService');
try {
  assertDemoModeSafe();
} catch (err) {
  console.error(`[Server] ${err.message}`);
  process.exit(1);
}

const express = require('express');
const cors = require('cors');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');

const authRoutes = require('./routes/auth');
const { pool } = require('./db/pool');

const app = express();
const PORT = parseInt(process.env.PORT || '3001', 10);

// ---------------------------------------------------------------------------
// Security headers
// ---------------------------------------------------------------------------
app.use(helmet({
  crossOriginResourcePolicy: { policy: 'cross-origin' },
}));

// ---------------------------------------------------------------------------
// CORS — only allow the configured frontend origin
// ---------------------------------------------------------------------------
const allowedOrigins = [
  process.env.FRONTEND_URL || 'http://localhost:5173',
  'http://localhost:5174', // fallback Vite port
];

app.use(cors({
  origin: (origin, callback) => {
    // Allow requests with no origin (curl, mobile apps, server-to-server)
    if (!origin) return callback(null, true);
    if (
      allowedOrigins.includes(origin) ||
      /^http:\/\/localhost(:\d+)?$/.test(origin) ||
      /^http:\/\/127\.0\.0\.1(:\d+)?$/.test(origin)
    ) {
      return callback(null, true);
    }
    return callback(new Error(`CORS: origin '${origin}' not allowed`));
  },
  credentials: true,
  methods: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'],
  allowedHeaders: [
    'Content-Type',
    'Authorization',
    'X-SOC-API-Key',
    'X-SOC-Timestamp',
    'X-SOC-Signature',
  ],
}));

// ---------------------------------------------------------------------------
// Body parsing
// ---------------------------------------------------------------------------
app.use(express.json({ limit: '10kb' })); // Limit body size to prevent abuse
app.use(express.urlencoded({ extended: true, limit: '10kb' }));

// ---------------------------------------------------------------------------
// Rate limiting middleware
// ---------------------------------------------------------------------------
const { healthLimiter, globalLimiter } = require('./middleware/rateLimiter');
app.use(globalLimiter);

// ---------------------------------------------------------------------------
// Health check — isolated from dashboard/client rate limiting
// ---------------------------------------------------------------------------
const { getRealtimeHealth } = require('./services/realtimeService');
const { initCriticalIncidentWorker, stopCriticalIncidentWorker } = require('./services/criticalIncidentService');
const { guardPort } = require('./utils/portGuard');

app.get('/api/health', async (req, res) => {
  try {
    await pool.query('SELECT 1');
    const realtimeStats = getRealtimeHealth();
    res.json({
      status: 'ok',
      timestamp: new Date().toISOString(),
      database: 'connected',
      service: 'SOC CoPilot API',
      realtime: realtimeStats,
      monitoring: '24/7 autonomous active',
    });
  } catch {
    res.status(503).json({
      status: 'error',
      database: 'disconnected',
    });
  }
});

// ---------------------------------------------------------------------------
// Routes
// ---------------------------------------------------------------------------
app.use('/api/auth', authRoutes);
app.use('/api/super-admin', require('./routes/super-admin'));
app.use('/api/security', require('./routes/security'));
app.use('/api/ingestion', require('./routes/ingestion'));

// ---------------------------------------------------------------------------
// 404 handler
// ---------------------------------------------------------------------------
app.use((req, res) => {
  res.status(404).json({ success: false, error: 'Endpoint not found.' });
});

// ---------------------------------------------------------------------------
// Global error handler
// ---------------------------------------------------------------------------
app.use((err, req, res, _next) => {
  // CORS errors
  if (err.message && err.message.startsWith('CORS:')) {
    return res.status(403).json({ success: false, error: err.message });
  }

  // Don't expose internal error details to the client
  console.error('[Server] Unhandled error:', err.message);
  res.status(500).json({
    success: false,
    error: 'An internal server error occurred.',
  });
});

// ---------------------------------------------------------------------------
// Server lifecycle management
// ---------------------------------------------------------------------------
let server = null;

function startServer(port = PORT) {
  server = app.listen(port, () => {
    if (isDemoOtpEnabled()) {
      console.warn('\n  ⚠  DEMO_MODE is ON — every OTP is the fixed demo code. Do not use with real users.');
    }
    // Initialize persistent critical incident 60-second countdown worker & recovery
    try {
      initCriticalIncidentWorker();
    } catch (err) {
      console.warn('[Server] Critical incident worker initialization warning:', err.message);
    }
    console.log('\n══════════════════════════════════════════════');
    console.log('  SOC CoPilot Authentication Server');
    console.log(`  Port    : ${port}`);
    console.log(`  Env     : ${process.env.NODE_ENV || 'development'}`);
    console.log(`  Frontend: ${process.env.FRONTEND_URL || 'http://localhost:5173'}`);
    console.log('══════════════════════════════════════════════\n');
    console.log('  Endpoints:');
    console.log('    GET  /api/health');
    console.log('    POST /api/auth/login');
    console.log('    POST /api/auth/verify-otp');
    console.log('    POST /api/auth/resend-otp');
    console.log('    POST /api/auth/logout');
    console.log('    POST /api/auth/forgot-password');
    console.log('    POST /api/auth/reset-password\n');
  });

  server.on('error', (err) => {
    if (err.code === 'EADDRINUSE') {
      console.error(`[Server] ❌ Port ${port} is already in use by another process. Please stop existing instances on port ${port} before starting.`);
    } else {
      console.error(`[Server] ❌ Server startup error: ${err.message}`);
    }
    process.exit(1);
  });

  return server;
}

function gracefulShutdown(signal) {
  console.log(`\n[Server] ${signal} signal received. Closing HTTP server and database pool...`);
  stopCriticalIncidentWorker();
  if (server) {
    server.close(async () => {
      console.log('[Server] HTTP server closed.');
      try {
        await pool.end();
        console.log('[Server] Database pool closed.');
      } catch (poolErr) {
        console.warn('[Server] Notice closing pool:', poolErr.message);
      }
      process.exit(0);
    });
  } else {
    process.exit(0);
  }
}

process.on('SIGTERM', () => gracefulShutdown('SIGTERM'));
process.on('SIGINT', () => gracefulShutdown('SIGINT'));

// Standalone execution entrypoint with portGuard protection
if (require.main === module) {
  (async () => {
    // 1. Fail closed in production only if DATABASE_URL configuration itself is missing
    if (process.env.NODE_ENV === 'production' && !process.env.DATABASE_URL) {
      console.error('[Server] ❌ FATAL: DATABASE_URL is required in production.');
      process.exit(1);
    }

    // Probe database connectivity on startup without blocking HTTP startup so /api/health
    // remains reachable and accurately reports HTTP 503 (database: disconnected) if DB is down.
    try {
      await pool.query('SELECT 1');
    } catch (dbErr) {
      console.error('[Server] ❌ Database connection unavailable during startup:', dbErr.message);
      console.error('[Server] /api/health will report HTTP 503 (database: disconnected) until PostgreSQL is reachable.');
    }

    // 2. Guard against port collision and duplicate instances
    const guardResult = await guardPort(PORT);
    if (!guardResult.available) {
      if (guardResult.isSelfHealthy) {
        console.log(`[Server] ${guardResult.message}`);
        process.exit(0);
      } else {
        console.error(`[Server] ❌ ${guardResult.message}`);
        process.exit(1);
      }
    }

    // 3. Start clean server listener
    startServer(PORT);
  })().catch((err) => {
    console.error('[Server] Fatal startup error:', err);
    process.exit(1);
  });
}

module.exports = { app, startServer };
