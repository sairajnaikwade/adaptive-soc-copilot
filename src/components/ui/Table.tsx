import {
  type HTMLAttributes,
  type TdHTMLAttributes,
  type ThHTMLAttributes,
  forwardRef,
} from 'react';
import clsx from 'clsx';

/* ── Table ─────────────────────────────────────────── */

export const Table = forwardRef<
  HTMLTableElement,
  HTMLAttributes<HTMLTableElement>
>(({ className, ...props }, ref) => (
  <div className="w-full overflow-auto">
    <table
      ref={ref}
      className={clsx('w-full caption-bottom text-xs', className)}
      {...props}
    />
  </div>
));
Table.displayName = 'Table';

/* ── TableHeader ───────────────────────────────────── */

export const TableHeader = forwardRef<
  HTMLTableSectionElement,
  HTMLAttributes<HTMLTableSectionElement>
>(({ className, ...props }, ref) => (
  <thead
    ref={ref}
    className={clsx('border-b border-border-default bg-bg-secondary/40', className)}
    {...props}
  />
));
TableHeader.displayName = 'TableHeader';

/* ── TableBody ─────────────────────────────────────── */

export const TableBody = forwardRef<
  HTMLTableSectionElement,
  HTMLAttributes<HTMLTableSectionElement>
>(({ className, ...props }, ref) => (
  <tbody ref={ref} className={clsx('[&_tr:last-child]:border-0', className)} {...props} />
));
TableBody.displayName = 'TableBody';

/* ── TableRow ──────────────────────────────────────── */

export const TableRow = forwardRef<
  HTMLTableRowElement,
  HTMLAttributes<HTMLTableRowElement>
>(({ className, ...props }, ref) => (
  <tr
    ref={ref}
    className={clsx(
      'border-b border-border-default',
      'transition-colors duration-150 hover:bg-bg-hover/60',
      className
    )}
    {...props}
  />
));
TableRow.displayName = 'TableRow';

/* ── TableHead ─────────────────────────────────────── */

export const TableHead = forwardRef<
  HTMLTableCellElement,
  ThHTMLAttributes<HTMLTableCellElement>
>(({ className, ...props }, ref) => (
  <th
    ref={ref}
    className={clsx(
      'h-8 px-3 text-left align-middle text-[11px] font-medium',
      'text-text-muted tracking-wide',
      className
    )}
    {...props}
  />
));
TableHead.displayName = 'TableHead';

/* ── TableCell ─────────────────────────────────────── */

export const TableCell = forwardRef<
  HTMLTableCellElement,
  TdHTMLAttributes<HTMLTableCellElement>
>(({ className, ...props }, ref) => (
  <td
    ref={ref}
    className={clsx(
      'px-3 py-2 align-middle text-xs text-text-primary',
      className
    )}
    {...props}
  />
));
TableCell.displayName = 'TableCell';
