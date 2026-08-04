import { type ReactNode, useState } from 'react';
import clsx from 'clsx';
import {
  Info,
  CheckCircle2,
  AlertTriangle,
  XCircle,
  X,
} from 'lucide-react';

type AlertVariant = 'info' | 'success' | 'warning' | 'error';

interface AlertProps {
  variant?: AlertVariant;
  title?: string;
  children: ReactNode;
  dismissible?: boolean;
  icon?: ReactNode;
  className?: string;
}

const variantConfig: Record<
  AlertVariant,
  { bg: string; border: string; icon: ReactNode }
> = {
  info: {
    bg: 'bg-blue-500/10',
    border: 'border-blue-500/20',
    icon: <Info className="h-4 w-4 text-accent-primary" />,
  },
  success: {
    bg: 'bg-emerald-500/10',
    border: 'border-emerald-500/20',
    icon: <CheckCircle2 className="h-4 w-4 text-status-success" />,
  },
  warning: {
    bg: 'bg-amber-500/10',
    border: 'border-amber-500/20',
    icon: <AlertTriangle className="h-4 w-4 text-status-warning" />,
  },
  error: {
    bg: 'bg-red-500/10',
    border: 'border-red-500/20',
    icon: <XCircle className="h-4 w-4 text-status-danger" />,
  },
};

export function Alert({
  variant = 'info',
  title,
  children,
  dismissible = false,
  icon,
  className,
}: AlertProps) {
  const [visible, setVisible] = useState(true);
  const config = variantConfig[variant];

  if (!visible) return null;

  return (
    <div
      role="alert"
      className={clsx(
        'flex gap-3 rounded-md border p-4 animate-fade-in',
        config.bg,
        config.border,
        className
      )}
    >
      <span className="shrink-0 mt-0.5">{icon || config.icon}</span>
      <div className="flex-1 min-w-0">
        {title && (
          <p className="text-sm font-medium text-text-primary mb-1">
            {title}
          </p>
        )}
        <p className="text-sm text-text-secondary">{children}</p>
      </div>
      {dismissible && (
        <button
          onClick={() => setVisible(false)}
          className="shrink-0 text-text-muted hover:text-text-primary transition-colors cursor-pointer"
          aria-label="Dismiss alert"
        >
          <X className="h-4 w-4" />
        </button>
      )}
    </div>
  );
}
