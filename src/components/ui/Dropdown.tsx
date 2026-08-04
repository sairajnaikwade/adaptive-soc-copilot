import {
  type ReactNode,
  useState,
  useRef,
  useEffect,
  useCallback,
} from 'react';
import clsx from 'clsx';

/* ── Dropdown ──────────────────────────────────────── */

interface DropdownProps {
  trigger: ReactNode;
  children: ReactNode;
  align?: 'left' | 'right';
  className?: string;
}

export function Dropdown({
  trigger,
  children,
  align = 'right',
  className,
}: DropdownProps) {
  const [open, setOpen] = useState(false);
  const containerRef = useRef<HTMLDivElement>(null);

  const handleClickOutside = useCallback((e: MouseEvent) => {
    if (
      containerRef.current &&
      !containerRef.current.contains(e.target as Node)
    ) {
      setOpen(false);
    }
  }, []);

  const handleEscape = useCallback((e: KeyboardEvent) => {
    if (e.key === 'Escape') setOpen(false);
  }, []);

  useEffect(() => {
    if (open) {
      document.addEventListener('mousedown', handleClickOutside);
      document.addEventListener('keydown', handleEscape);
    }
    return () => {
      document.removeEventListener('mousedown', handleClickOutside);
      document.removeEventListener('keydown', handleEscape);
    };
  }, [open, handleClickOutside, handleEscape]);

  return (
    <div ref={containerRef} className={clsx('relative inline-block', className)}>
      <div onClick={() => setOpen((prev) => !prev)}>{trigger}</div>

      {open && (
        <div
          className={clsx(
            'absolute z-50 mt-2 min-w-[180px]',
            'rounded-md border border-border-default bg-bg-card',
            'py-1 shadow-lg',
            'animate-slide-down',
            align === 'right' ? 'right-0' : 'left-0'
          )}
          role="menu"
        >
          {children}
        </div>
      )}
    </div>
  );
}

/* ── DropdownItem ──────────────────────────────────── */

interface DropdownItemProps {
  children: ReactNode;
  onClick?: () => void;
  danger?: boolean;
  icon?: ReactNode;
  className?: string;
  disabled?: boolean;
}

export function DropdownItem({
  children,
  onClick,
  danger = false,
  icon,
  className,
  disabled = false,
}: DropdownItemProps) {
  return (
    <button
      role="menuitem"
      disabled={disabled}
      onClick={onClick}
      className={clsx(
        'w-full flex items-center gap-2 px-3 py-2 text-sm',
        'transition-colors duration-150 text-left cursor-pointer',
        danger
          ? 'text-status-danger hover:bg-red-500/10'
          : 'text-text-secondary hover:bg-bg-hover hover:text-text-primary',
        'disabled:opacity-50 disabled:cursor-not-allowed',
        className
      )}
    >
      {icon && <span className="shrink-0 h-4 w-4">{icon}</span>}
      {children}
    </button>
  );
}

/* ── DropdownSeparator ─────────────────────────────── */

export function DropdownSeparator() {
  return <div className="my-1 h-px bg-border-default" role="separator" />;
}
