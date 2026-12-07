const test = require('node:test');
const assert = require('node:assert/strict');
const path = require('path');
const http = require('http');
const express = require('express');
const jwt = require('jsonwebtoken');

process.env.JWT_SECRET = 'test-secret-sse-auth-key-32-chars-long!';
process.env.NODE_ENV = 'test';

const src = path.join(__dirname, '..', 'src');

// In-memory user database
const db = {
  users: [
    {
      id: 'admin-1',
      client_id: 'client-alpha',
      name: 'Alpha Admin',
      email: 'admin@alpha.invalid',
      role: 'ADMIN',
      is_active: true,
      client_is_active: true,
    },
    {
      id: 'analyst-1',
      client_id: 'client-alpha',
      name: 'Alpha Analyst',
      email: 'analyst@alpha.invalid',
      role: 'ANALYST',
      is_active: true,
      client_is_active: true,
    },
    {
      id: 'admin-beta',
      client_id: 'client-beta',
      name: 'Beta Admin',
      email: 'admin@beta.invalid',
      role: 'ADMIN',
      is_active: true,
      client_is_active: true,
    },
    {
      id: 'super-1',
      client_id: null,
      name: 'Super Admin',
      email: 'super@platform.invalid',
      role: 'SUPER_ADMIN',
      is_active: true,
      client_is_active: null,
    },
    {
      id: 'deactivated-client-user',
      client_id: 'client-gamma',
      name: 'Gamma User',
      email: 'user@gamma.invalid',
      role: 'ADMIN',
      is_active: true,
      client_is_active: false,
    },
    {
      id: 'disabled-user',
      client_id: 'client-alpha',
      name: 'Disabled User',
      email: 'disabled@alpha.invalid',
      role: 'ADMIN',
      is_active: false,
      client_is_active: true,
    },
  ],
};

function fakeQuery(text, params = []) {
  const sql = text.replace(/\s+/g, ' ').trim();
  const rows = (r) => Promise.resolve({ rows: r, rowCount: r.length });

  if (/FROM users u LEFT JOIN clients c ON c\.id = u\.client_id WHERE u\.id = \$1/.test(sql)) {
    const user = db.users.find((u) => u.id === params[0]);
    return rows(user ? [user] : []);
  }

  return Promise.reject(new Error(`Unhandled SQL in fake db: ${sql}`));
}

function stubModule(relPath, exportsObj) {
  const file = require.resolve(path.join(src, relPath));
  require.cache[file] = { id: file, filename: file, loaded: true, exports: exportsObj };
}

stubModule('db/pool', { query: fakeQuery, pool: { query: fakeQuery } });

const realtimeService = require(path.join(src, 'services/realtimeService'));

// Express test app
const app = express();
app.get('/api/security/stream', realtimeService.handleSseConnection);

let server;
let serverPort;

function createToken(userId, expiresIn = '15m') {
  return jwt.sign({ userId }, process.env.JWT_SECRET, { expiresIn });
}

function requestStream({ headers = {}, query = '' }) {
  return new Promise((resolve, reject) => {
    const req = http.request(
      `http://127.0.0.1:${serverPort}/api/security/stream${query ? `?${query}` : ''}`,
      {
        method: 'GET',
        headers,
      },
      (res) => {
        resolve({ res, req });
      }
    );
    req.on('error', reject);
    req.end();
  });
}

function readJsonBody(res) {
  return new Promise((resolve, reject) => {
    let data = '';
    res.on('data', (chunk) => { data += chunk.toString(); });
    res.on('end', () => {
      try {
        resolve(JSON.parse(data));
      } catch {
        resolve({ raw: data });
      }
    });
    res.on('error', reject);
  });
}

test.before(async () => {
  await new Promise((resolve) => {
    server = app.listen(0, '127.0.0.1', () => {
      serverPort = server.address().port;
      resolve();
    });
  });
});

test.after(async () => {
  if (server) {
    await new Promise((resolve) => server.close(resolve));
  }
});

test('SSE Auth: rejects request with missing Authorization header (401)', async () => {
  const { res } = await requestStream({ headers: {} });
  assert.equal(res.statusCode, 401);
  const body = await readJsonBody(res);
  assert.equal(body.success, false);
  assert.match(body.error, /Authorization: Bearer/);
});

test('SSE Auth: rejects request with query-string token (?token=...) without Bearer header (401)', async () => {
  const token = createToken('admin-1');
  const { res } = await requestStream({ query: `token=${encodeURIComponent(token)}` });
  assert.equal(res.statusCode, 401);
  const body = await readJsonBody(res);
  assert.equal(body.success, false);
  assert.match(body.error, /Query-string token authentication is disabled/i);
});

test('SSE Auth: rejects request with malformed or invalid Bearer token (401)', async () => {
  const { res } = await requestStream({ headers: { authorization: 'Bearer invalid.jwt.payload' } });
  assert.equal(res.statusCode, 401);
  const body = await readJsonBody(res);
  assert.equal(body.success, false);
  assert.equal(body.error, 'Invalid authentication token.');
});

test('SSE Auth: rejects request with expired Bearer token (401)', async () => {
  const expiredToken = createToken('admin-1', '-5s');
  const { res } = await requestStream({ headers: { authorization: `Bearer ${expiredToken}` } });
  assert.equal(res.statusCode, 401);
  const body = await readJsonBody(res);
  assert.equal(body.success, false);
  assert.equal(body.error, 'Session expired.');
});

test('SSE Auth: rejects request for disabled user account (401)', async () => {
  const token = createToken('disabled-user');
  const { res } = await requestStream({ headers: { authorization: `Bearer ${token}` } });
  assert.equal(res.statusCode, 401);
  const body = await readJsonBody(res);
  assert.equal(body.success, false);
  assert.match(body.error, /User account disabled/);
});

test('SSE Auth: rejects request for SUPER_ADMIN role (403, reserved for Client Admin/Analyst)', async () => {
  const token = createToken('super-1');
  const { res } = await requestStream({ headers: { authorization: `Bearer ${token}` } });
  assert.equal(res.statusCode, 403);
  const body = await readJsonBody(res);
  assert.equal(body.success, false);
  assert.match(body.error, /reserved for Client Admins and SOC Analysts/);
});

test('SSE Auth: rejects request when client organization is deactivated (403)', async () => {
  const token = createToken('deactivated-client-user');
  const { res } = await requestStream({ headers: { authorization: `Bearer ${token}` } });
  assert.equal(res.statusCode, 403);
  const body = await readJsonBody(res);
  assert.equal(body.success, false);
  assert.match(body.error, /organization has been deactivated/);
});

test('SSE Auth: accepts valid Authorization Bearer token for ADMIN role and initiates SSE stream', async () => {
  const token = createToken('admin-1');
  const { res, req } = await requestStream({ headers: { authorization: `Bearer ${token}` } });

  assert.equal(res.statusCode, 200);
  assert.match(res.headers['content-type'], /text\/event-stream/);
  assert.equal(res.headers['cache-control'], 'no-cache, no-transform');

  // Verify initial SYSTEM_STATUS handshake packet
  const handshake = await new Promise((resolve) => {
    res.on('data', (chunk) => {
      const text = chunk.toString();
      if (text.includes('SYSTEM_STATUS')) {
        resolve(text);
      }
    });
  });

  assert.match(handshake, /event: SYSTEM_STATUS/);
  assert.match(handshake, /"status":"LIVE"/);
  assert.match(handshake, /"clientId":"client-alpha"/);

  req.destroy();
});

test('SSE Auth: accepts valid Authorization Bearer token for ANALYST role', async () => {
  const token = createToken('analyst-1');
  const { res, req } = await requestStream({ headers: { authorization: `Bearer ${token}` } });

  assert.equal(res.statusCode, 200);
  assert.match(res.headers['content-type'], /text\/event-stream/);

  req.destroy();
});

test('SSE Tenant Isolation: events broadcast to client-alpha are never received by client-beta', async () => {
  const tokenAlpha = createToken('admin-1');
  const tokenBeta = createToken('admin-beta');

  const { res: resAlpha, req: reqAlpha } = await requestStream({ headers: { authorization: `Bearer ${tokenAlpha}` } });
  const { res: resBeta, req: reqBeta } = await requestStream({ headers: { authorization: `Bearer ${tokenBeta}` } });

  assert.equal(resAlpha.statusCode, 200);
  assert.equal(resBeta.statusCode, 200);

  // Consume handshake for both
  await new Promise((r) => setTimeout(r, 50));

  let alphaReceived = [];
  let betaReceived = [];

  resAlpha.on('data', (chunk) => {
    const text = chunk.toString();
    if (text.includes('TEST_EVENT_FOR_ALPHA')) {
      alphaReceived.push(text);
    }
  });

  resBeta.on('data', (chunk) => {
    const text = chunk.toString();
    if (text.includes('TEST_EVENT_FOR_ALPHA')) {
      betaReceived.push(text);
    }
  });

  // Broadcast strictly to client-alpha
  realtimeService.broadcastToTenant('client-alpha', 'SECURITY_EVENT', {
    eventId: 'evt_alpha_123',
    marker: 'TEST_EVENT_FOR_ALPHA',
  });

  await new Promise((r) => setTimeout(r, 100));

  assert.equal(alphaReceived.length, 1, 'Client Alpha must receive the event');
  assert.equal(betaReceived.length, 0, 'Client Beta must NEVER receive Client Alpha events');

  reqAlpha.destroy();
  reqBeta.destroy();
  await new Promise((r) => setTimeout(r, 60));
});

test('SSE Cancellation & Cleanup: disconnecting client removes connection from pool', async () => {
  const token = createToken('admin-1');
  const { res, req } = await requestStream({ headers: { authorization: `Bearer ${token}` } });
  assert.equal(res.statusCode, 200);

  // Allow server to register connection
  await new Promise((r) => setTimeout(r, 60));
  const healthActive = realtimeService.getRealtimeHealth();
  assert.ok(healthActive.activeConnections >= 1, 'Connection pool must have active connection');

  const countBeforeClose = healthActive.activeConnections;

  // Client aborts/closes
  req.destroy();

  // Allow close event to flush
  await new Promise((r) => setTimeout(r, 100));
  const healthAfter = realtimeService.getRealtimeHealth();
  assert.equal(healthAfter.activeConnections, countBeforeClose - 1, 'Connection pool must clean up disconnected client');
});
