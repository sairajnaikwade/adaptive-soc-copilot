import {
  type ReactNode,
  type KeyboardEvent,
  createContext,
  useContext,
  useState,
  useRef,
} from 'react';
import clsx from 'clsx';

/* ── Context ───────────────────────────────────────── */

interface TabsContextValue {
  activeTab: string;
  setActiveTab: (value: string) => void;
}

const TabsContext = createContext<TabsContextValue | null>(null);

function useTabsContext() {
  const ctx = useContext(TabsContext);
  if (!ctx) throw new Error('Tabs components must be used within <Tabs>');
  return ctx;
}

/* ── Tabs ──────────────────────────────────────────── */

interface TabsProps {
  defaultValue: string;
  children: ReactNode;
  className?: string;
}

export function Tabs({ defaultValue, children, className }: TabsProps) {
  const [activeTab, setActiveTab] = useState(defaultValue);

  return (
    <TabsContext.Provider value={{ activeTab, setActiveTab }}>
      <div className={className}>{children}</div>
    </TabsContext.Provider>
  );
}

/* ── TabsList ──────────────────────────────────────── */

interface TabsListProps {
  children: ReactNode;
  className?: string;
}

export function TabsList({ children, className }: TabsListProps) {
  const listRef = useRef<HTMLDivElement>(null);

  const handleKeyDown = (e: KeyboardEvent<HTMLDivElement>) => {
    const triggers = listRef.current?.querySelectorAll<HTMLButtonElement>(
      '[role="tab"]'
    );
    if (!triggers) return;

    const currentIndex = Array.from(triggers).findIndex(
      (t) => t === document.activeElement
    );

    let nextIndex = currentIndex;
    if (e.key === 'ArrowRight') {
      nextIndex = (currentIndex + 1) % triggers.length;
    } else if (e.key === 'ArrowLeft') {
      nextIndex = (currentIndex - 1 + triggers.length) % triggers.length;
    } else {
      return;
    }

    e.preventDefault();
    triggers[nextIndex].focus();
    triggers[nextIndex].click();
  };

  return (
    <div
      ref={listRef}
      role="tablist"
      onKeyDown={handleKeyDown}
      className={clsx(
        'inline-flex items-center gap-1 border-b border-border-default',
        className
      )}
    >
      {children}
    </div>
  );
}

/* ── TabsTrigger ───────────────────────────────────── */

interface TabsTriggerProps {
  value: string;
  children: ReactNode;
  className?: string;
}

export function TabsTrigger({ value, children, className }: TabsTriggerProps) {
  const { activeTab, setActiveTab } = useTabsContext();
  const isActive = activeTab === value;

  return (
    <button
      role="tab"
      tabIndex={isActive ? 0 : -1}
      aria-selected={isActive}
      onClick={() => setActiveTab(value)}
      className={clsx(
        'inline-flex items-center justify-center px-3 pb-2 pt-1',
        'text-xs font-medium transition-colors duration-150',
        'border-b-2 -mb-px cursor-pointer',
        isActive
          ? 'text-text-primary border-accent-primary font-semibold'
          : 'text-text-muted border-transparent hover:text-text-secondary hover:border-zinc-700',
        className
      )}
    >
      {children}
    </button>
  );
}

/* ── TabsContent ───────────────────────────────────── */

interface TabsContentProps {
  value: string;
  children: ReactNode;
  className?: string;
}

export function TabsContent({ value, children, className }: TabsContentProps) {
  const { activeTab } = useTabsContext();

  if (activeTab !== value) return null;

  return (
    <div
      role="tabpanel"
      tabIndex={0}
      className={clsx('animate-fade-in pt-4', className)}
    >
      {children}
    </div>
  );
}
