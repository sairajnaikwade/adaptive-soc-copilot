import clsx from 'clsx';

type SkeletonVariant = 'text' | 'circle' | 'card';

interface SkeletonProps {
  variant?: SkeletonVariant;
  width?: string;
  height?: string;
  className?: string;
}

export function Skeleton({
  variant = 'text',
  width,
  height,
  className,
}: SkeletonProps) {
  const variantStyles: Record<SkeletonVariant, string> = {
    text: 'h-4 rounded',
    circle: 'rounded-full',
    card: 'h-32 rounded-lg',
  };

  return (
    <div
      className={clsx(
        'bg-bg-hover animate-pulse-subtle',
        variantStyles[variant],
        className
      )}
      style={{ width, height }}
      role="status"
      aria-label="Loading"
    />
  );
}
