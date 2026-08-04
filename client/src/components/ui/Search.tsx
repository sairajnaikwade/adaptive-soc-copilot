import { type InputHTMLAttributes, forwardRef } from 'react';
import clsx from 'clsx';
import { SearchIcon } from 'lucide-react';

interface SearchProps extends InputHTMLAttributes<HTMLInputElement> {
  shortcutHint?: string;
}

export const Search = forwardRef<HTMLInputElement, SearchProps>(
  ({ shortcutHint = '⌘K', className, ...props }, ref) => {
    return (
      <div className={clsx('relative', className)}>
        <SearchIcon
          className="absolute left-3 top-1/2 -translate-y-1/2 h-4 w-4 text-text-muted"
          aria-hidden="true"
        />
        <input
          ref={ref}
          type="search"
          className={clsx(
            'w-full h-9 rounded-md bg-bg-primary text-sm text-text-primary',
            'border border-border-default',
            'placeholder:text-text-muted',
            'pl-10 pr-14',
            'transition-colors duration-150',
            'hover:border-zinc-600',
            'focus:outline-none focus:border-accent-primary focus:ring-1 focus:ring-accent-primary'
          )}
          {...props}
        />
        {shortcutHint && (
          <kbd
            className={clsx(
              'absolute right-3 top-1/2 -translate-y-1/2',
              'inline-flex items-center rounded border border-border-default',
              'px-1.5 py-0.5 text-[10px] font-medium text-text-muted',
              'bg-bg-secondary'
            )}
          >
            {shortcutHint}
          </kbd>
        )}
      </div>
    );
  }
);

Search.displayName = 'Search';
