import clsx from 'clsx';

type AvatarSize = 'sm' | 'md' | 'lg';

interface AvatarProps {
  src?: string | null;
  alt?: string;
  fallback?: string;
  size?: AvatarSize;
  className?: string;
}

const sizeStyles: Record<AvatarSize, string> = {
  sm: 'h-7 w-7 text-xs',
  md: 'h-9 w-9 text-sm',
  lg: 'h-11 w-11 text-base',
};

export function Avatar({
  src,
  alt = '',
  fallback = '?',
  size = 'md',
  className,
}: AvatarProps) {
  const initials = fallback
    .split(' ')
    .map((word) => word[0])
    .join('')
    .toUpperCase()
    .slice(0, 2);

  return (
    <div
      className={clsx(
        'relative inline-flex items-center justify-center rounded-full',
        'bg-bg-hover text-text-secondary font-medium',
        'overflow-hidden shrink-0',
        sizeStyles[size],
        className
      )}
      role="img"
      aria-label={alt || fallback}
    >
      {src ? (
        <img
          src={src}
          alt={alt}
          className="h-full w-full object-cover"
        />
      ) : (
        <span>{initials}</span>
      )}
    </div>
  );
}
