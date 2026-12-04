import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'

// https://vite.dev/config/
export default defineConfig({
  plugins: [react()],
  server: {
    proxy: {
      '/api': {
        target: 'http://127.0.0.1:3001',
        changeOrigin: true,
        secure: false,
        ws: true,
        configure: (proxy, _options) => {
          proxy.on('error', (err, req, res) => {
            // Suppress connection reset noise when client disconnects or backend is restarting
            if (err.code === 'ECONNRESET' || err.code === 'ECONNREFUSED') {
              if (res && !res.headersSent && typeof res.writeHead === 'function') {
                res.writeHead(503, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({ success: false, error: 'Backend temporarily unavailable or restarting.' }));
              }
              return;
            }
            console.warn(`[Vite Proxy] Error on ${req.url}:`, err.message);
          });
        },
      },
    },
  },
})

