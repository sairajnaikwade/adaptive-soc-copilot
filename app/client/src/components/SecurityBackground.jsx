import React, { useMemo } from 'react';

/* ============================================================
   SECURITY BACKGROUND — Rich layered SOC environment
   ============================================================ */

/* Seeded pseudo-random so renders are deterministic */
function seededRand(seed) {
  let s = seed;
  return function () {
    s = (s * 16807 + 0) % 2147483647;
    return (s - 1) / 2147483646;
  };
}

/* ---- Circuit Board Network (SVG) ---- */
function CircuitNetwork() {
  const rand = seededRand(42);

  /* Generate structured horizontal + vertical traces */
  const traces = [];
  /* Left quadrant traces */
  const leftPaths = [
    'M 50 120 L 120 120 L 120 180 L 200 180',
    'M 80 240 L 160 240 L 160 200 L 240 200',
    'M 30 320 L 100 320 L 100 280 L 180 280 L 180 340 L 250 340',
    'M 60 420 L 130 420 L 130 380 L 200 380',
    'M 20 500 L 90 500 L 90 460 L 170 460 L 170 520 L 240 520',
    'M 100 580 L 160 580 L 160 540',
    'M 40 160 L 100 160 L 100 130 L 160 130',
    'M 70 360 L 140 360',
    'M 110 440 L 180 440 L 180 480 L 230 480',
  ];
  /* Right quadrant traces */
  const rightPaths = [
    'M 1470 100 L 1400 100 L 1400 160 L 1320 160',
    'M 1490 200 L 1410 200 L 1410 240 L 1350 240 L 1350 200 L 1290 200',
    'M 1460 310 L 1390 310 L 1390 350 L 1320 350 L 1320 290 L 1250 290',
    'M 1500 430 L 1420 430 L 1420 480 L 1340 480',
    'M 1480 530 L 1400 530 L 1400 570 L 1320 570 L 1320 520 L 1240 520',
    'M 1440 620 L 1370 620 L 1370 580 L 1290 580',
    'M 1510 150 L 1450 150 L 1450 180 L 1380 180',
    'M 1470 370 L 1400 370 L 1400 410',
    'M 1455 460 L 1385 460 L 1385 490 L 1310 490',
  ];
  /* Top traces */
  const topPaths = [
    'M 400 30 L 400 80 L 460 80 L 460 50 L 540 50',
    'M 600 20 L 600 70 L 660 70 L 660 30 L 750 30',
    'M 800 40 L 800 90 L 860 90 L 860 50 L 940 50',
    'M 1000 25 L 1000 75 L 1060 75 L 1060 35 L 1140 35',
    'M 1200 35 L 1200 85 L 1250 85',
    'M 350 60 L 380 60 L 380 100',
    'M 680 45 L 720 45 L 720 80',
    'M 900 20 L 900 55 L 950 55',
  ];

  return (
    <svg
      style={{
        position: 'absolute', inset: 0,
        width: '100%', height: '100%',
        pointerEvents: 'none', zIndex: 0,
      }}
      preserveAspectRatio="none"
      viewBox="0 0 1536 768"
    >
      <defs>
        <filter id="nodeGlow">
          <feGaussianBlur stdDeviation="2" result="blur" />
          <feMerge><feMergeNode in="blur" /><feMergeNode in="SourceGraphic" /></feMerge>
        </filter>
        <filter id="traceGlow">
          <feGaussianBlur stdDeviation="1" result="blur" />
          <feMerge><feMergeNode in="blur" /><feMergeNode in="SourceGraphic" /></feMerge>
        </filter>
        {/* Radial mask to fade circuit toward center */}
        <radialGradient id="centerFade" cx="50%" cy="50%" r="50%">
          <stop offset="20%" stopColor="white" stopOpacity="0" />
          <stop offset="55%" stopColor="white" stopOpacity="0.5" />
          <stop offset="100%" stopColor="white" stopOpacity="1" />
        </radialGradient>
        <mask id="outerMask">
          <rect width="1536" height="768" fill="url(#centerFade)" />
        </mask>
      </defs>

      <g mask="url(#outerMask)">
        {/* Left circuit traces */}
        {leftPaths.map((d, i) => (
          <path key={`l${i}`} d={d}
            stroke="rgba(0,180,80,0.22)" strokeWidth="0.8" fill="none"
            filter="url(#traceGlow)"
          />
        ))}

        {/* Right circuit traces */}
        {rightPaths.map((d, i) => (
          <path key={`r${i}`} d={d}
            stroke="rgba(0,180,80,0.22)" strokeWidth="0.8" fill="none"
            filter="url(#traceGlow)"
          />
        ))}

        {/* Top circuit traces */}
        {topPaths.map((d, i) => (
          <path key={`t${i}`} d={d}
            stroke="rgba(0,180,80,0.18)" strokeWidth="0.7" fill="none"
            filter="url(#traceGlow)"
          />
        ))}

        {/* Left circuit nodes */}
        {[
          [120,120],[160,200],[180,280],[200,180],[250,340],[170,460],[240,520],
          [100,320],[130,380],[160,130],[140,360],[180,440],[230,480],
          [80,240],[30,320],[60,420],[20,500],[100,580],
        ].map(([cx,cy], i) => (
          <circle key={`ln${i}`} cx={cx} cy={cy} r="2.5"
            fill="rgba(0,255,102,0.8)" filter="url(#nodeGlow)"
            style={{ animation: `nodeFlicker ${3.5 + (i % 5) * 0.6}s ease-in-out infinite`, animationDelay: `${(i * 0.4) % 3}s` }}
          />
        ))}

        {/* Right circuit nodes */}
        {[
          [1400,100],[1320,160],[1410,200],[1350,240],[1390,310],[1320,350],[1250,290],
          [1420,430],[1400,530],[1320,520],[1370,580],[1380,180],[1400,410],[1310,490],
          [1290,200],[1340,480],[1290,580],[1385,460],
        ].map(([cx,cy], i) => (
          <circle key={`rn${i}`} cx={cx} cy={cy} r="2.5"
            fill="rgba(0,255,102,0.8)" filter="url(#nodeGlow)"
            style={{ animation: `nodeFlicker ${3.5 + (i % 5) * 0.6}s ease-in-out infinite`, animationDelay: `${(i * 0.35) % 3}s` }}
          />
        ))}

        {/* Top circuit nodes */}
        {[
          [400,80],[460,50],[540,50],[600,70],[660,30],[750,30],
          [800,90],[860,50],[940,50],[1000,75],[1060,35],[1140,35],
          [1200,85],[1250,85],[380,100],[720,80],[950,55],
        ].map(([cx,cy], i) => (
          <circle key={`tn${i}`} cx={cx} cy={cy} r="2"
            fill="rgba(0,255,102,0.7)" filter="url(#nodeGlow)"
            style={{ animation: `nodeFlicker ${3 + (i % 4) * 0.7}s ease-in-out infinite`, animationDelay: `${(i * 0.3) % 3}s` }}
          />
        ))}

        {/* Small filled dots at branch intersections */}
        {[
          [100,130],[160,580],[90,460],[130,420],[160,240],
          [1450,180],[1420,480],[1370,620],[1400,370],[1450,150],
          [460,80],[660,70],[860,90],[1060,75],[1200,35],
        ].map(([cx, cy], i) => (
          <circle key={`dot${i}`} cx={cx} cy={cy} r="1.2"
            fill="rgba(0,255,102,0.45)"
          />
        ))}
      </g>
    </svg>
  );
}

/* ---- Outer World Network Map (SVG globe outline behind card) ---- */
function OuterWorldNetwork() {
  /* Simplified globe outline as ellipses + network connections */
  return (
    <svg
      style={{
        position: 'absolute',
        left: '-8%',
        top: '8%',
        width: '58%',
        height: '88%',
        pointerEvents: 'none',
        zIndex: 0,
        opacity: 0.18,
      }}
      viewBox="0 0 600 500"
      preserveAspectRatio="xMidYMid meet"
    >
      <defs>
        <radialGradient id="globeFade" cx="50%" cy="50%" r="50%">
          <stop offset="0%" stopColor="rgba(0,255,102,0.9)" />
          <stop offset="60%" stopColor="rgba(0,255,102,0.4)" />
          <stop offset="100%" stopColor="transparent" />
        </radialGradient>
        <filter id="globeGlow">
          <feGaussianBlur stdDeviation="3" result="blur" />
          <feMerge><feMergeNode in="blur" /><feMergeNode in="SourceGraphic" /></feMerge>
        </filter>
      </defs>

      {/* Globe outer circle */}
      <ellipse cx="300" cy="250" rx="240" ry="210" fill="none" stroke="rgba(0,200,80,0.5)" strokeWidth="0.8" />
      {/* Latitude lines */}
      <ellipse cx="300" cy="180" rx="210" ry="35" fill="none" stroke="rgba(0,200,80,0.3)" strokeWidth="0.6" />
      <ellipse cx="300" cy="250" rx="240" ry="20" fill="none" stroke="rgba(0,200,80,0.3)" strokeWidth="0.6" />
      <ellipse cx="300" cy="320" rx="210" ry="35" fill="none" stroke="rgba(0,200,80,0.3)" strokeWidth="0.6" />
      {/* Longitude lines */}
      <ellipse cx="300" cy="250" rx="60" ry="210" fill="none" stroke="rgba(0,200,80,0.2)" strokeWidth="0.6" />
      <ellipse cx="300" cy="250" rx="130" ry="210" fill="none" stroke="rgba(0,200,80,0.2)" strokeWidth="0.6" />
      <ellipse cx="300" cy="250" rx="190" ry="210" fill="none" stroke="rgba(0,200,80,0.2)" strokeWidth="0.6" />
      {/* Network connections */}
      <line x1="130" y1="170" x2="280" y2="210" stroke="rgba(0,255,102,0.5)" strokeWidth="0.7" />
      <line x1="200" y1="140" x2="360" y2="190" stroke="rgba(0,255,102,0.5)" strokeWidth="0.7" />
      <line x1="280" y1="210" x2="390" y2="180" stroke="rgba(0,255,102,0.5)" strokeWidth="0.7" />
      <line x1="360" y1="190" x2="460" y2="220" stroke="rgba(0,255,102,0.5)" strokeWidth="0.7" />
      <line x1="200" y1="280" x2="350" y2="260" stroke="rgba(0,255,102,0.5)" strokeWidth="0.7" />
      <line x1="150" y1="320" x2="290" y2="300" stroke="rgba(0,255,102,0.4)" strokeWidth="0.7" />
      <line x1="290" y1="300" x2="430" y2="310" stroke="rgba(0,255,102,0.4)" strokeWidth="0.7" />
      <line x1="350" y1="260" x2="430" y2="310" stroke="rgba(0,255,102,0.4)" strokeWidth="0.7" />
      {/* Network nodes */}
      {[
        [130,170],[200,140],[280,210],[360,190],[460,220],
        [200,280],[350,260],[150,320],[290,300],[430,310],
        [240,350],[380,340],[300,240],[170,240],[420,250],
      ].map(([cx,cy],i) => (
        <circle key={i} cx={cx} cy={cy} r={i % 3 === 0 ? 3.5 : 2.5}
          fill="rgba(0,255,102,1)" filter="url(#globeGlow)"
        />
      ))}
    </svg>
  );
}

/* ---- Atmospheric Glow Layers ---- */
function AtmosphericGlows() {
  return (
    <div style={{ position: 'absolute', inset: 0, pointerEvents: 'none', zIndex: 0 }}>
      {/* Left side glow cluster */}
      <div style={{
        position: 'absolute',
        left: '-5%', top: '25%',
        width: '45%', height: '55%',
        background: `
          radial-gradient(ellipse 60% 50% at 25% 45%, rgba(0,200,80,0.10) 0%, transparent 70%),
          radial-gradient(ellipse 40% 40% at 15% 65%, rgba(0,160,60,0.07) 0%, transparent 65%)
        `,
        animation: 'pulseGlow 7s ease-in-out infinite',
      }} />
      {/* Right side glow */}
      <div style={{
        position: 'absolute',
        right: '-5%', top: '20%',
        width: '35%', height: '60%',
        background: `
          radial-gradient(ellipse 55% 50% at 75% 40%, rgba(0,180,70,0.08) 0%, transparent 70%),
          radial-gradient(ellipse 35% 40% at 85% 65%, rgba(0,140,55,0.06) 0%, transparent 65%)
        `,
        animation: 'pulseGlow 9s ease-in-out infinite',
        animationDelay: '2s',
      }} />
      {/* Top center subtle glow */}
      <div style={{
        position: 'absolute',
        left: '20%', top: '-5%',
        width: '60%', height: '30%',
        background: 'radial-gradient(ellipse 70% 70% at 50% 0%, rgba(0,160,60,0.06) 0%, transparent 80%)',
      }} />
      {/* Bottom ambient */}
      <div style={{
        position: 'absolute',
        left: '15%', bottom: '-5%',
        width: '70%', height: '35%',
        background: 'radial-gradient(ellipse 80% 60% at 50% 100%, rgba(0,180,70,0.09) 0%, transparent 70%)',
        animation: 'pulseGlow 8s ease-in-out infinite',
        animationDelay: '4s',
      }} />
      {/* Center card ambient under-glow */}
      <div style={{
        position: 'absolute',
        left: '50%', top: '50%',
        transform: 'translate(-50%,-50%)',
        width: '68%', height: '88%',
        background: 'radial-gradient(ellipse 100% 100% at 50% 50%, rgba(0,140,55,0.04) 0%, transparent 65%)',
        borderRadius: '50%',
        animation: 'pulseGlow 10s ease-in-out infinite',
        animationDelay: '1s',
      }} />
    </div>
  );
}

/* ---- Fine Dot Particles ---- */
function ParticleField() {
  const particles = useMemo(() => {
    const rand = seededRand(99);
    return Array.from({ length: 55 }, (_, i) => ({
      x: rand() * 100,
      y: rand() * 100,
      size: rand() * 1.5 + 0.8,
      dur: (rand() * 4 + 3).toFixed(1),
      delay: (rand() * 4).toFixed(1),
      opacity: (rand() * 0.5 + 0.3).toFixed(2),
    }));
  }, []);

  return (
    <div style={{ position: 'absolute', inset: 0, pointerEvents: 'none', zIndex: 1 }}>
      {particles.map((p, i) => (
        <div
          key={i}
          style={{
            position: 'absolute',
            left: `${p.x}%`,
            top: `${p.y}%`,
            width: p.size,
            height: p.size,
            borderRadius: '50%',
            background: '#00ff66',
            opacity: p.opacity,
            boxShadow: `0 0 ${p.size * 2.5}px rgba(0,255,102,0.7)`,
            animation: `nodeFlicker ${p.dur}s ease-in-out infinite`,
            animationDelay: `${p.delay}s`,
          }}
        />
      ))}
    </div>
  );
}

/* ---- Perspective Floor Grid ---- */
function PerspectiveGrid() {
  const W = 1536;
  const H = 768;
  const VP_X = W / 2; // vanishing point x
  const VP_Y = H * 0.62; // vanishing point y (above bottom)
  const FLOOR_Y = H; // floor starts at bottom
  const COLS = 22; // number of vertical perspective lines
  const ROWS = 18; // number of horizontal lines

  const vLines = [];
  for (let i = 0; i <= COLS; i++) {
    const t = i / COLS;
    const spreadX = W * 0.55; // half-spread at floor
    const x2 = VP_X - spreadX + t * spreadX * 2;
    const opacity = 0.06 + Math.sin(Math.PI * t) * 0.18; // brighter toward center
    vLines.push({ x1: VP_X, y1: VP_Y, x2, y2: FLOOR_Y, opacity });
  }

  const hLines = [];
  for (let i = 0; i <= ROWS; i++) {
    const t = i / ROWS; // 0 = near VP, 1 = floor edge
    const y = VP_Y + t * (FLOOR_Y - VP_Y);
    const spread = W * 0.55 * t;
    const x1 = VP_X - spread;
    const x2 = VP_X + spread;
    const opacity = t * 0.28 + 0.02; // fade near VP
    hLines.push({ x1, y1: y, x2, y2: y, opacity });
  }

  return (
    <svg
      style={{
        position: 'absolute', bottom: 0, left: 0,
        width: '100%', height: '45%',
        pointerEvents: 'none', zIndex: 1,
      }}
      viewBox={`0 ${H * 0.55} ${W} ${H * 0.45}`}
      preserveAspectRatio="none"
    >
      <defs>
        <linearGradient id="gridFadeTop" x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%" stopColor="rgba(0,255,102,0)" />
          <stop offset="100%" stopColor="rgba(0,255,102,1)" />
        </linearGradient>
        <mask id="gridMask">
          <rect x="0" y={H * 0.55} width={W} height={H * 0.45} fill="url(#gridFadeTop)" />
        </mask>
        <filter id="gridGlow">
          <feGaussianBlur stdDeviation="0.8" result="blur" />
          <feMerge><feMergeNode in="blur" /><feMergeNode in="SourceGraphic" /></feMerge>
        </filter>
      </defs>
      <g mask="url(#gridMask)" filter="url(#gridGlow)">
        {vLines.map((l, i) => (
          <line key={`v${i}`}
            x1={l.x1} y1={l.y1} x2={l.x2} y2={l.y2}
            stroke={`rgba(0,255,102,${l.opacity.toFixed(3)})`}
            strokeWidth="0.9"
          />
        ))}
        {hLines.map((l, i) => (
          <line key={`h${i}`}
            x1={l.x1} y1={l.y1} x2={l.x2} y2={l.y2}
            stroke={`rgba(0,255,102,${l.opacity.toFixed(3)})`}
            strokeWidth="0.8"
          />
        ))}
      </g>
      {/* Floor glow line */}
      <line x1={VP_X - W * 0.5} y1={H} x2={VP_X + W * 0.5} y2={H}
        stroke="rgba(0,255,102,0.15)" strokeWidth="1.5"
      />
    </svg>
  );
}

/* ---- Top Scan Line ---- */
function TopScanLine() {
  return (
    <div style={{
      position: 'absolute', top: 0, left: 0, right: 0, height: '1px',
      background: 'linear-gradient(90deg, transparent 5%, rgba(0,255,102,0.25) 30%, rgba(0,255,102,0.4) 50%, rgba(0,255,102,0.25) 70%, transparent 95%)',
      pointerEvents: 'none', zIndex: 2,
      boxShadow: '0 0 12px rgba(0,255,102,0.2)',
    }} />
  );
}

/* ---- Subtle Fine Grid Overlay ---- */
function FineGrid() {
  return (
    <div style={{
      position: 'absolute', inset: 0,
      backgroundImage: `
        linear-gradient(rgba(0,200,80,0.022) 1px, transparent 1px),
        linear-gradient(90deg, rgba(0,200,80,0.022) 1px, transparent 1px)
      `,
      backgroundSize: '50px 50px',
      maskImage: 'radial-gradient(ellipse 85% 85% at 50% 50%, rgba(0,0,0,0.25) 0%, transparent 75%)',
      WebkitMaskImage: 'radial-gradient(ellipse 85% 85% at 50% 50%, rgba(0,0,0,0.25) 0%, transparent 75%)',
      pointerEvents: 'none', zIndex: 0,
    }} />
  );
}

/* ---- Main export ---- */
export default function SecurityBackground() {
  return (
    <div
      style={{ position: 'absolute', inset: 0, pointerEvents: 'none', zIndex: 0 }}
      aria-hidden="true"
    >
      {/* Layer 1: Atmospheric green glows */}
      <AtmosphericGlows />

      {/* Layer 2: Fine dot grid overlay */}
      <FineGrid />

      {/* Layer 3: Outer world network (behind left side) */}
      <OuterWorldNetwork />

      {/* Layer 4: Circuit board network traces + nodes */}
      <CircuitNetwork />

      {/* Layer 5: Tiny particles */}
      <ParticleField />

      {/* Layer 6: Perspective floor grid */}
      <PerspectiveGrid />

      {/* Layer 7: Top accent line */}
      <TopScanLine />
    </div>
  );
}
