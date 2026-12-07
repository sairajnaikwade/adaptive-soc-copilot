import React, { useRef } from 'react';

/**
 * OtpInput — 4-digit OTP field matching the existing login-input style.
 *
 * Props:
 *   value   : string  — current 4-char OTP string (e.g. '' | '0427')
 *   onChange: (string) => void  — called with the new 4-char string on every change
 *   disabled: boolean — disables all inputs (e.g. while loading)
 */
export default function OtpInput({ value = '', onChange, disabled = false }) {
  const slots = 4;
  const inputRefs = useRef([]);

  // Normalise value to an array of length 4
  const digits = Array.from({ length: slots }, (_, i) => value[i] ?? '');

  const updateDigit = (index, char) => {
    const arr = [...digits];
    arr[index] = char;
    onChange(arr.join(''));
  };

  const handleKeyDown = (e, index) => {
    if (e.key === 'Backspace') {
      e.preventDefault();
      if (digits[index] !== '') {
        updateDigit(index, '');
      } else if (index > 0) {
        updateDigit(index - 1, '');
        inputRefs.current[index - 1]?.focus();
      }
    } else if (e.key === 'ArrowLeft' && index > 0) {
      inputRefs.current[index - 1]?.focus();
    } else if (e.key === 'ArrowRight' && index < slots - 1) {
      inputRefs.current[index + 1]?.focus();
    }
  };

  const handleInput = (e, index) => {
    const raw  = e.target.value;
    const char = raw.replace(/\D/g, '').slice(-1);
    if (!char) return;
    updateDigit(index, char);
    if (index < slots - 1) {
      inputRefs.current[index + 1]?.focus();
    }
  };

  const handlePaste = (e) => {
    e.preventDefault();
    const pasted = e.clipboardData.getData('text').replace(/\D/g, '').slice(0, slots);
    if (!pasted) return;
    const arr = [...digits];
    for (let i = 0; i < pasted.length; i++) {
      arr[i] = pasted[i];
    }
    onChange(arr.join(''));
    const nextIndex = Math.min(pasted.length, slots - 1);
    inputRefs.current[nextIndex]?.focus();
  };

  const handleFocus = (e) => {
    e.target.select();
  };

  return (
    <div className="otp-field-group">
      <label className="field-label" id="otp-label">Verification Code</label>
      <div
        className="otp-slots"
        role="group"
        aria-labelledby="otp-label"
      >
        {digits.map((digit, i) => (
          <input
            key={i}
            ref={(el) => (inputRefs.current[i] = el)}
            id={`otp-slot-${i}`}
            type="text"
            inputMode="numeric"
            pattern="[0-9]*"
            maxLength={1}
            value={digit}
            disabled={disabled}
            className={`otp-slot${digit ? ' filled' : ''}`}
            placeholder="·"
            aria-label={`OTP digit ${i + 1} of ${slots}`}
            autoComplete="one-time-code"
            onKeyDown={(e) => handleKeyDown(e, i)}
            onInput={(e) => handleInput(e, i)}
            onChange={() => {}} // controlled — actual update via onInput
            onPaste={handlePaste}
            onFocus={handleFocus}
          />
        ))}
      </div>
    </div>
  );
}
