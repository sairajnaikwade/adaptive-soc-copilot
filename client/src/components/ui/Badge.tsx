import { type ReactNode } from 'react';
import clsx from 'clsx';

type BadgeVariant = 'default' | 'success' | 'warning' | 'danger' | 'outline';

interface BadgeProps {
  variant?: BadgeVariant;
  children: ReactNode;
  className?: string;
}

const variantStyles: Record<BadgeVariant, string> = {
  default: 'bg-bg-hover text-text-secondary border border-border-default',
  success: 'bg-[#34b67c]/10 text-[#34b67c] border border-[#34b67c]/25',
  warning: 'bg-amber-500/10 text-amber-400 border border-amber-500/25',
  danger: 'bg-red-500/10 text-red-400 border border-red-500/25',
  outline: 'bg-transparent text-text-secondary border border-border-default',
};

export function Badge({
  variant = 'default',
  children,
  className,
}: BadgeProps) {
  return (
    <span
      className={clsx(
        'inline-flex items-center rounded-md px-2 py-0.5',
        'text-[11px] font-medium leading-none tracking-tight',
        variantStyles[variant],
        className
      )}
    >
      {children}
    </span>
  );
}
