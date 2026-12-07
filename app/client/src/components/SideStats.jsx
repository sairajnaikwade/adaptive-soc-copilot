import React from 'react';
import { Shield, Activity, Lock } from 'lucide-react';

/* ============================================================
   SideStats — Outer decorative telemetry panels
   ============================================================ */

/* ---- Radar Widget ---- */
function RadarWidget({ size = 100 }) {
  const cx = size / 2;
  const cy = size / 2;
  const r = size / 2;

  return (
    <div style={{
      position: 'relative', width: size, height: size, flexShrink: 0,
      boxShadow: '0 0 20px rgba(0,255,102,0.15)',
      borderRadius: '50%',
    }}>
      <svg width={size} height={size} viewBox={`0 0 ${size} ${size}`}>
        <defs>
          <radialGradient id="radarBg" cx="50%" cy="50%" r="50%">
            <stop offset="0%" stopColor="rgba(0,80,35,0.8)" />
            <stop offset="100%" stopColor="rgba(0,30,15,0.5)" />
          </radialGradient>
          <filter id="radarNodeGlow">
            <feGaussianBlur stdDeviation="1.5" result="blur" />
            <feMerge><feMergeNode in="blur" /><feMergeNode in="SourceGraphic" /></feMerge>
          </filter>
          {/* Sweep conic gradient fade */}
          <linearGradient id="sweepFade" x1="0" y1="0" x2="1" y2="0">
            <stop offset="0%" stopColor="rgba(0,255,102,0.7)" />
            <stop offset="100%" stopColor="rgba(0,255,102,0)" />
          </linearGradient>
        </defs>

        {/* Background circle fill */}
        <circle cx={cx} cy={cy} r={r * 0.97} fill="url(#radarBg)" />

        {/* Concentric circles */}
        {[1, 0.67, 0.38, 0.15].map((scale, i) => (
          <circle key={i} cx={cx} cy={cy} r={r * scale * 0.97}
            fill="none"
            stroke={`rgba(0,255,102,${0.20 + i * 0.10})`}
            strokeWidth="0.7"
          />
        ))}

        {/* Cross-hairs */}
        <line x1={cx} y1={2} x2={cx} y2={size - 2} stroke="rgba(0,255,102,0.18)" strokeWidth="0.5" />
        <line x1={2} y1={cy} x2={size - 2} y2={cy} stroke="rgba(0,255,102,0.18)" strokeWidth="0.5" />
        <line x1={cx - r * 0.7} y1={cy - r * 0.7} x2={cx + r * 0.7} y2={cy + r * 0.7} stroke="rgba(0,255,102,0.10)" strokeWidth="0.4" />
        <line x1={cx + r * 0.7} y1={cy - r * 0.7} x2={cx - r * 0.7} y2={cy + r * 0.7} stroke="rgba(0,255,102,0.10)" strokeWidth="0.4" />

        {/* Radar blips (static) */}
        {[
          { cx: cx + r * 0.35, cy: cy - r * 0.28, r: 2.5, delay: '0.3s' },
          { cx: cx - r * 0.45, cy: cy + r * 0.20, r: 2, delay: '1.1s' },
          { cx: cx + r * 0.15, cy: cy + r * 0.52, r: 2.5, delay: '0.7s' },
          { cx: cx - r * 0.22, cy: cy - r * 0.48, r: 1.8, delay: '1.8s' },
          { cx: cx + r * 0.58, cy: cy + r * 0.35, r: 2, delay: '2.2s' },
        ].map((dot, i) => (
          <circle key={i} cx={dot.cx} cy={dot.cy} r={dot.r}
            fill="rgba(0,255,102,0.9)" filter="url(#radarNodeGlow)"
            style={{ animation: `nodeFlicker 2.5s ease-in-out infinite`, animationDelay: dot.delay }}
          />
        ))}

        {/* Center dot */}
        <circle cx={cx} cy={cy} r="2" fill="rgba(0,255,102,0.9)" />
      </svg>

      {/* Rotating sweep line (CSS animation) */}
      <div style={{
        position: 'absolute', inset: 0,
        borderRadius: '50%',
        overflow: 'hidden',
      }}>
        <div style={{
          position: 'absolute',
          top: '50%', left: '50%',
          width: '50%', height: '1.5px',
          background: 'linear-gradient(90deg, rgba(0,255,102,0.9) 0%, rgba(0,255,102,0.3) 60%, transparent 100%)',
          transformOrigin: 'left center',
          animation: 'radarSweep 4s linear infinite',
          boxShadow: '0 0 8px rgba(0,255,102,0.5)',
        }} />
      </div>
    </div>
  );
}

/* ---- Mini Bar Chart ---- */
function MiniBarChart({ bars, align = 'left' }) {
  return (
    <div style={{
      display: 'flex',
      alignItems: 'flex-end',
      gap: '3px',
      height: '28px',
      marginTop: '6px',
      justifyContent: align === 'right' ? 'flex-end' : 'flex-start',
    }}>
      {bars.map((h, i) => (
        <div
          key={i}
          style={{
            width: '5px',
            height: h,
            borderRadius: '2px 2px 0 0',
            background: `linear-gradient(to top, #064e2b, #00ff66)`,
            boxShadow: '0 0 4px rgba(0,255,102,0.3)',
            animation: `barGrow 1s ease-out forwards`,
            animationDelay: `${i * 0.08}s`,
          }}
        />
      ))}
    </div>
  );
}

/* ---- Telemetry Card ---- */
function DecoCard({ title, value, sub, bars, align = 'left' }) {
  return (
    <div style={{
      background: 'rgba(1, 8, 5, 0.75)',
      border: '1px solid rgba(0,200,80,0.18)',
      borderRadius: '10px',
      padding: '10px 14px',
      minWidth: '130px',
      backdropFilter: 'blur(4px)',
      boxShadow: '0 0 20px rgba(0,0,0,0.4), inset 0 1px 0 rgba(0,255,102,0.05)',
    }}>
      <div style={{
        fontSize: '8px', letterSpacing: '0.18em',
        color: 'var(--text-muted)', textTransform: 'uppercase', marginBottom: '3px',
      }}>{title}</div>
      <div style={{
        fontSize: '19px', fontWeight: '800',
        color: 'var(--green-primary)',
        textShadow: '0 0 12px rgba(0,255,102,0.5)',
        lineHeight: 1.1, marginBottom: '2px',
      }}>{value}</div>
      <div style={{ fontSize: '8px', color: 'var(--text-muted)' }}>{sub}</div>
      {bars && <MiniBarChart bars={bars} align={align} />}
    </div>
  );
}

/* ============================================================
   LEFT SIDE DECORATION
   ============================================================ */
export function LeftSideDeco() {
  return (
    <div className="login-side-deco" aria-hidden="true" style={{
      position: 'absolute',
      left: '1.2%',
      top: '50%',
      transform: 'translateY(-50%)',
      display: 'flex',
      flexDirection: 'column',
      gap: '12px',
      alignItems: 'flex-start',
      zIndex: 3,
      pointerEvents: 'none',
      opacity: 0.82,
    }}>
      {/* Threat Intelligence header */}
      <div>
        <div style={{ display: 'flex', alignItems: 'center', gap: '6px', marginBottom: '4px' }}>
          <Shield size={11} color="rgba(0,255,102,0.7)" strokeWidth={1.8} />
          <span style={{
            fontSize: '9px', fontWeight: '700', letterSpacing: '0.18em',
            color: 'rgba(156,163,175,0.8)', textTransform: 'uppercase',
          }}>Threat Intelligence</span>
        </div>
        <div style={{ fontSize: '9px', color: 'rgba(156,163,175,0.55)', marginLeft: '17px' }}>
          Proactive. Predictive. Preemptive.
        </div>
      </div>

      {/* Active Nodes card */}
      <DecoCard
        title="Active Nodes"
        value="18,642"
        sub="Online now"
        bars={['10px','14px','9px','18px','12px','16px','11px','20px','13px','17px']}
      />

      {/* Live telemetry */}
      <div style={{ display: 'flex', alignItems: 'center', gap: '6px' }}>
        <Activity size={10} color="rgba(0,255,102,0.6)" strokeWidth={1.8} />
        <span style={{ fontSize: '9px', color: 'rgba(156,163,175,0.55)' }}>Live telemetry active</span>
      </div>

      {/* Green pulse indicator */}
      <div style={{ display: 'flex', alignItems: 'center', gap: '6px' }}>
        <div style={{
          width: '6px', height: '6px', borderRadius: '50%',
          background: '#00ff66',
          boxShadow: '0 0 8px rgba(0,255,102,0.8)',
          animation: 'nodeFlicker 2s ease-in-out infinite',
        }} />
        <span style={{ fontSize: '8px', color: 'rgba(0,255,102,0.5)', letterSpacing: '0.1em' }}>
          SYSTEMS ONLINE
        </span>
      </div>
    </div>
  );
}

/* ============================================================
   RIGHT SIDE DECORATION
   ============================================================ */
export function RightSideDeco() {
  return (
    <div className="login-side-deco" aria-hidden="true" style={{
      position: 'absolute',
      right: '2.5%',
      top: '50%',
      transform: 'translateY(-50%)',
      display: 'flex',
      flexDirection: 'column',
      gap: '10px',
      alignItems: 'flex-end',
      zIndex: 3,
      pointerEvents: 'none',
      opacity: 0.82,
      maxWidth: '145px',
      overflow: 'visible',
    }}>
      {/* 24/7 Monitoring */}
      <div style={{ textAlign: 'right' }}>
        <div style={{
          fontSize: '28px', fontWeight: '900', lineHeight: 1,
          color: 'var(--green-primary)',
          textShadow: '0 0 16px rgba(0,255,102,0.6), 0 0 32px rgba(0,255,102,0.25)',
          letterSpacing: '-0.02em',
        }}>24/7</div>
        <div style={{
          fontSize: '9px', fontWeight: '700', letterSpacing: '0.2em',
          color: 'rgba(156,163,175,0.75)', textTransform: 'uppercase', marginTop: '2px',
        }}>MONITORING</div>
        <div style={{ fontSize: '9px', color: 'rgba(156,163,175,0.5)', marginTop: '2px' }}>
          Always protecting what matters.
        </div>
      </div>

      {/* Radar */}
      <div style={{ display: 'flex', justifyContent: 'flex-end' }}>
        <RadarWidget size={90} />
      </div>

      {/* Secure Operations */}
      <div style={{ textAlign: 'right' }}>
        <div style={{
          display: 'flex', alignItems: 'center', gap: '5px',
          justifyContent: 'flex-end', marginBottom: '3px',
        }}>
          <Lock size={10} color="rgba(0,255,102,0.6)" strokeWidth={1.8} />
          <span style={{
            fontSize: '9px', fontWeight: '700', letterSpacing: '0.18em',
            color: 'rgba(156,163,175,0.75)', textTransform: 'uppercase',
          }}>SECURE OPERATIONS</span>
        </div>
        <div style={{ fontSize: '9px', color: 'rgba(156,163,175,0.5)' }}>
          Protected. Monitored. Responding.
        </div>
      </div>

      {/* Incidents Blocked card */}
      <DecoCard
        title="Incidents Blocked"
        value="2,341,892"
        sub="This Month"
        bars={['8px','13px','7px','17px','11px','19px','14px','21px','13px','18px']}
        align="right"
      />
    </div>
  );
}
