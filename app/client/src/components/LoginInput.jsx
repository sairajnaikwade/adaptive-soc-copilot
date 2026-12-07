import React from 'react';

export default function LoginInput({
  id,
  label,
  type = 'text',
  placeholder,
  value,
  onChange,
  iconLeft,
  iconRight,
  onIconRightClick,
}) {
  return (
    <div className="field-group">
      <label htmlFor={id} className="field-label">{label}</label>
      <div className="input-wrapper">
        {iconLeft && (
          <span className="input-icon" aria-hidden="true">
            {iconLeft}
          </span>
        )}
        <input
          id={id}
          type={type}
          placeholder={placeholder}
          value={value}
          onChange={onChange}
          className="login-input"
          autoComplete={type === 'password' ? 'current-password' : 'email'}
          spellCheck="false"
        />
        {iconRight && (
          <button
            type="button"
            className="input-icon-right"
            onClick={onIconRightClick}
            aria-label="Toggle password visibility"
            tabIndex={0}
          >
            {iconRight}
          </button>
        )}
      </div>
    </div>
  );
}
