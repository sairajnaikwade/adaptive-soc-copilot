import React, { useState, useEffect } from 'react';
import { Clock, AlertTriangle } from 'lucide-react';

/**
 * CriticalCountdownTimer
 *
 * Real-time 60-second countdown clock for pending critical security incidents.
 * Automatically updates every second until deadline or acknowledgement.
 */
export default function CriticalCountdownTimer({ deadline, status, onExpire }) {
  const [timeLeft, setTimeLeft] = useState(calcTimeLeft());

  function calcTimeLeft() {
    if (!deadline) return 0;
    const diff = Math.floor((new Date(deadline).getTime() - Date.now()) / 1000);
    return Math.max(0, diff);
  }

  useEffect(() => {
    if (status !== 'PENDING_ACKNOWLEDGEMENT') return;

    const timer = setInterval(() => {
      const remaining = calcTimeLeft();
      setTimeLeft(remaining);
      if (remaining <= 0) {
        clearInterval(timer);
        if (onExpire) onExpire();
      }
    }, 1000);

    return () => clearInterval(timer);
  }, [deadline, status]);

  if (status !== 'PENDING_ACKNOWLEDGEMENT') {
    return null;
  }

  const minutes = Math.floor(timeLeft / 60);
  const seconds = timeLeft % 60;
  const formatted = `${String(minutes).padStart(2, '0')}:${String(seconds).padStart(2, '0')}`;

  const isUrgent = timeLeft < 20;
  const isWarning = timeLeft < 45;

  const color = isUrgent ? '#FF3D4F' : isWarning ? '#FFB020' : '#16B8FF';
  const bg = isUrgent
    ? 'rgba(255, 61, 79, 0.15)'
    : isWarning
    ? 'rgba(255, 176, 32, 0.15)'
    : 'rgba(22, 184, 255, 0.15)';
  const border = isUrgent ? 'rgba(255, 61, 79, 0.45)' : 'rgba(255, 176, 32, 0.35)';

  return (
    <div
      style={{
        display: 'inline-flex',
        alignItems: 'center',
        gap: 6,
        padding: '4px 10px',
        borderRadius: 6,
        background: bg,
        border: `1px solid ${border}`,
        color,
        fontWeight: 800,
        fontSize: '0.82rem',
        letterSpacing: '0.04em',
        fontFamily: "'JetBrains Mono', 'Fira Code', monospace",
        boxShadow: isUrgent ? '0 0 12px rgba(255, 61, 79, 0.35)' : 'none',
      }}
      title={`Acknowledgement Deadline: 60 seconds | Time Remaining: ${formatted} | Automatic Honeypot diversion will trigger in ${formatted} unless acknowledged`}
    >
      <Clock size={13} strokeWidth={2.4} className={isUrgent ? 'countdown-pulse-anim' : ''} />
      <span>{formatted}</span>
      <span style={{ fontSize: '0.68rem', fontWeight: 600, opacity: 0.85 }}>AUTO-DIVERT</span>
    </div>
  );
}
