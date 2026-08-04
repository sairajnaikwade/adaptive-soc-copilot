import { useLocation } from 'react-router-dom';
import { Bell, Search as SearchIcon } from 'lucide-react';
import { Avatar } from '@/components/ui/Avatar';
import { Dropdown, DropdownItem, DropdownSeparator } from '@/components/ui/Dropdown';
import { Breadcrumb, type BreadcrumbItem } from './Breadcrumb';

interface TopNavProps {
  onSearchClick?: () => void;
}

const routeLabelMap: Record<string, string> = {
  '/': 'Dashboard',
  '/applications': 'Applications',
  '/events': 'Event Collection',
  '/logs': 'Logs',
  '/threats': 'Threats',
  '/incidents': 'Incidents',
  '/users': 'Users',
  '/reports': 'Reports',
  '/settings': 'Settings',
  '/help': 'Help',
};

function buildBreadcrumbs(pathname: string): BreadcrumbItem[] {
  const items: BreadcrumbItem[] = [{ label: 'SOC CoPilot', href: '/' }];

  if (pathname === '/') {
    items.push({ label: 'Dashboard' });
  } else {
    const segments = pathname.split('/').filter(Boolean);
    let currentPath = '';
    segments.forEach((segment, i) => {
      currentPath += `/${segment}`;
      const label =
        routeLabelMap[currentPath] ||
        segment.charAt(0).toUpperCase() + segment.slice(1);
      items.push({
        label,
        href: i < segments.length - 1 ? currentPath : undefined,
      });
    });
  }

  return items;
}

export function TopNav({ onSearchClick }: TopNavProps) {
  const location = useLocation();
  const breadcrumbs = buildBreadcrumbs(location.pathname);

  return (
    <header
      className="flex items-center h-12 px-4 border-b border-border-default bg-bg-primary shrink-0"
      role="banner"
    >
      {/* Breadcrumb */}
      <div className="flex-1 min-w-0">
        <Breadcrumb items={breadcrumbs} />
      </div>

      {/* Right actions */}
      <div className="flex items-center gap-2">
        {/* Global search */}
        <button
          onClick={onSearchClick}
          className="inline-flex items-center gap-2 h-7.5 px-2.5 rounded-md border border-border-default bg-bg-secondary/50 text-xs text-text-muted hover:border-zinc-700 hover:text-text-secondary transition-colors cursor-pointer"
          aria-label="Search"
        >
          <SearchIcon className="h-3.5 w-3.5" />
          <span className="hidden sm:inline">Search...</span>
          <kbd className="hidden md:inline-flex items-center rounded border border-border-default bg-bg-secondary px-1 py-0.2 text-[9px] font-medium text-text-muted ml-3">
            ⌘K
          </kbd>
        </button>

        {/* Notifications */}
        <button
          className="relative inline-flex items-center justify-center h-7.5 w-7.5 rounded-md text-text-muted hover:bg-bg-hover hover:text-text-primary transition-colors cursor-pointer"
          aria-label="Notifications"
        >
          <Bell className="h-3.5 w-3.5" />
          {/* Notification dot */}
          <span
            className="absolute top-1.5 right-1.5 h-1.5 w-1.5 rounded-full bg-accent-primary"
            aria-hidden="true"
          />
        </button>

        {/* Profile */}
        <Dropdown
          trigger={
            <button
              className="inline-flex items-center gap-2 rounded-md p-1 hover:bg-bg-hover transition-colors cursor-pointer"
              aria-label="User menu"
            >
              <Avatar fallback="SO" size="sm" />
            </button>
          }
          align="right"
        >
          <div className="px-3 py-2 border-b border-border-default">
            <p className="text-xs font-medium text-text-primary">SOC Admin</p>
            <p className="text-[11px] text-text-muted">admin@soccopilot.io</p>
          </div>
          <DropdownItem>Profile</DropdownItem>
          <DropdownItem>Preferences</DropdownItem>
          <DropdownSeparator />
          <DropdownItem danger>Sign out</DropdownItem>
        </Dropdown>
      </div>
    </header>
  );
}
