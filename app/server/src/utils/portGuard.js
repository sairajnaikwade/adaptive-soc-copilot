'use strict';
/**
 * portGuard.js — Safe port availability checker and duplicate process guard.
 *
 * Requirements:
 * 1. Checks whether the target port is occupied before attempting to bind.
 * 2. Identifies the PID using the port.
 * 3. Never kills any process automatically.
 * 4. Accommodates brief socket release latency during Nodemon restarts.
 * 5. Probes /api/health to distinguish an existing healthy SOC CoPilot instance
 *    from an unrelated conflicting application.
 * 6. If an existing healthy SOC CoPilot backend persists, reports status and prevents duplicate instance.
 * 7. If an unrelated/unresponsive process occupies the port, reports PID and halts startup.
 */
const net = require('net');
const { execSync } = require('child_process');

/**
 * Resolve the PID currently listening on the specified port.
 * @param {number} port
 * @returns {number|null}
 */
function findPidForPort(port) {
  try {
    if (process.platform === 'win32') {
      const output = execSync(`netstat -ano | findstr :${port}`, { encoding: 'utf8', timeout: 3000 });
      const lines = output.trim().split('\n');
      for (const line of lines) {
        if (line.includes('LISTENING')) {
          const parts = line.trim().split(/\s+/);
          const pid = parseInt(parts[parts.length - 1], 10);
          if (!isNaN(pid) && pid > 0) return pid;
        }
      }
    } else {
      const output = execSync(`lsof -ti :${port}`, { encoding: 'utf8', timeout: 3000 });
      const pid = parseInt(output.trim().split('\n')[0], 10);
      if (!isNaN(pid) && pid > 0) return pid;
    }
  } catch {
    // Port lookup failed or no process found
  }
  return null;
}

/**
 * Probe whether a port is currently open and accepting TCP connections.
 * @param {number} port
 * @param {string} [host='127.0.0.1']
 * @returns {Promise<boolean>}
 */
function isPortListening(port, host = '127.0.0.1') {
  return new Promise((resolve) => {
    const socket = new net.Socket();
    socket.setTimeout(800);

    socket.on('connect', () => {
      socket.destroy();
      resolve(true);
    });

    socket.on('timeout', () => {
      socket.destroy();
      resolve(true); // Occupied/unresponsive
    });

    socket.on('error', () => {
      resolve(false); // Refused → port is free
    });

    socket.connect(port, host);
  });
}

/**
 * Probe whether an existing process on port is a healthy SOC CoPilot instance.
 * @param {number} port
 * @returns {Promise<boolean>}
 */
async function isHealthySocInstance(port) {
  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 1200);

    const res = await fetch(`http://127.0.0.1:${port}/api/health`, {
      signal: controller.signal,
    });
    clearTimeout(timer);

    if (res.ok) {
      const data = await res.json();
      return data?.service === 'SOC CoPilot API' && data?.status === 'ok';
    }
  } catch {
    // Not an active HTTP server or not SOC CoPilot
  }
  return false;
}

/**
 * Comprehensive port safety verification.
 *
 * @param {number} port
 * @param {object} [options]
 * @param {number} [options.maxWaitMs=1600] - Max time to wait for a shutting-down process to release socket
 * @param {number} [options.checkIntervalMs=250] - Interval between checks
 * @returns {Promise<{ available: boolean, isSelfHealthy: boolean, pid: number|null, message: string }>}
 */
async function guardPort(port, options = {}) {
  const { maxWaitMs = 1600, checkIntervalMs = 250 } = options;
  const startTime = Date.now();

  while (true) {
    const listening = await isPortListening(port);
    if (!listening) {
      return {
        available: true,
        isSelfHealthy: false,
        pid: null,
        message: `Port ${port} is free and ready.`,
      };
    }

    const currentPid = findPidForPort(port);
    if (currentPid && currentPid === process.pid) {
      return {
        available: true,
        isSelfHealthy: true,
        pid: currentPid,
        message: `Port ${port} is owned by current process.`,
      };
    }

    // If time remains, sleep briefly to allow any terminating process (e.g. during Nodemon restart) to release socket
    const elapsed = Date.now() - startTime;
    if (elapsed + checkIntervalMs < maxWaitMs) {
      await new Promise((r) => setTimeout(r, checkIntervalMs));
    } else {
      break;
    }
  }

  // Socket remains occupied after release grace window
  const finalPid = findPidForPort(port);
  const isHealthy = await isHealthySocInstance(port);

  if (isHealthy) {
    return {
      available: false,
      isSelfHealthy: true,
      pid: finalPid,
      message: `An active healthy SOC CoPilot backend is already running on port ${port} (PID ${finalPid || 'unknown'}). Avoiding duplicate process startup.`,
    };
  }

  return {
    available: false,
    isSelfHealthy: false,
    pid: finalPid,
    message: `Port ${port} is occupied by an external or unresponsive process (PID ${finalPid || 'unknown'}). Aborting startup to prevent EADDRINUSE conflict.`,
  };
}

module.exports = {
  findPidForPort,
  isPortListening,
  isHealthySocInstance,
  guardPort,
};
