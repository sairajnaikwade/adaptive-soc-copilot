import { type ReactNode, type HTMLAttributes, forwardRef } from 'react';
import clsx from 'clsx';

/* ── Card ──────────────────────────────────────────── */

interface CardProps extends HTMLAttributes<HTMLDivElement> {
  children: ReactNode;
}

export const Card = forwardRef<HTMLDivElement, CardProps>(
  ({ className, children, ...props }, ref) => (
    <div
      ref={ref}
      className={clsx(
        'rounded-lg border border-border-default bg-bg-card',
        'transition-colors duration-150',
        className
      )}
      {...props}
    >
      {children}
    </div>
  )
);
Card.displayName = 'Card';

/* ── CardHeader ────────────────────────────────────── */

interface CardSectionProps extends HTMLAttributes<HTMLDivElement> {
  children: ReactNode;
}

export function CardHeader({ className, children, ...props }: CardSectionProps) {
  return (
    <div
      className={clsx('flex flex-col gap-1 px-4 pt-4 pb-1', className)}
      {...props}
    >
      {children}
    </div>
  );
}

/* ── CardTitle ─────────────────────────────────────── */

interface CardTitleProps extends HTMLAttributes<HTMLHeadingElement> {
  children: ReactNode;
}

export function CardTitle({ className, children, ...props }: CardTitleProps) {
  return (
    <h3
      className={clsx('text-sm font-semibold text-text-primary tracking-tight', className)}
      {...props}
    >
      {children}
    </h3>
  );
}

/* ── CardDescription ───────────────────────────────── */

export function CardDescription({
  className,
  children,
  ...props
}: CardSectionProps) {
  return (
    <p
      className={clsx('text-xs text-text-secondary leading-relaxed', className)}
      {...props}
    >
      {children}
    </p>
  );
}

/* ── CardContent ───────────────────────────────────── */

export function CardContent({
  className,
  children,
  ...props
}: CardSectionProps) {
  return (
    <div className={clsx('px-4 py-3', className)} {...props}>
      {children}
    </div>
  );
}

/* ── CardFooter ────────────────────────────────────── */

export function CardFooter({
  className,
  children,
  ...props
}: CardSectionProps) {
  return (
    <div
      className={clsx(
        'flex items-center px-4 pb-4 pt-0',
        className
      )}
      {...props}
    >
      {children}
    </div>
  );
}
