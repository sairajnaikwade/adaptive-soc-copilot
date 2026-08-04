import { NavLink, useLocation } from 'react-router-dom';
import clsx from 'clsx';
import {
  LayoutDashboard,
  AppWindow,
  Radio,
  ScrollText,
  ShieldAlert,
  AlertCircle,
  Users,
  BarChart3,
  Settings,
  HelpCircle,
  PanelLeftClose,
  PanelLeftOpen,
  Shield,
} from 'lucide-react';

interface SidebarProps {
  collapsed: boolean;
  onToggle: () => void;
  onMobileClose?: () => void;
}

interface NavItem {
  label: string;
  href: string;
  icon: React.ReactNode;
}

const mainNav: NavItem[] = [
  { label: 'Dashboard', href: '/', icon: <LayoutDashboard className="h-3.5 w-3.5" /> },
  { label: 'Applications', href: '/applications', icon: <AppWindow className="h-3.5 w-3.5" /> },
  { label: 'Event Collection', href: '/events', icon: <Radio className="h-3.5 w-3.5" /> },
  { label: 'Logs', href: '/logs', icon: <ScrollText className="h-3.5 w-3.5" /> },
  { label: 'Threats', href: '/threats', icon: <ShieldAlert className="h-3.5 w-3.5" /> },
  { label: 'Incidents', href: '/incidents', icon: <AlertCircle className="h-3.5 w-3.5" /> },
  { label: 'Users', href: '/users', icon: <Users className="h-3.5 w-3.5" /> },
  { label: 'Reports', href: '/reports', icon: <BarChart3 className="h-3.5 w-3.5" /> },
];

const bottomNav: NavItem[] = [
  { label: 'Settings', href: '/settings', icon: <Settings className="h-3.5 w-3.5" /> },
  { label: 'Help', href: '/help', icon: <HelpCircle className="h-3.5 w-3.5" /> },
];

export function Sidebar({ collapsed, onToggle, onMobileClose }: SidebarProps) {
  const location = useLocation();

  const renderNavItem = (item: NavItem) => {
    const isActive =
      item.href === '/'
        ? location.pathname === '/'
        : location.pathname.startsWith(item.href);

    return (
      <NavLink
        key={item.href}
        to={item.href}
        onClick={onMobileClose}
        className={clsx(
          'group relative flex items-center gap-2.5 rounded-md px-2.5 py-1.5',
          'text-xs font-medium transition-colors duration-150',
          isActive
            ? 'bg-bg-hover text-text-primary'
            : 'text-text-secondary hover:bg-bg-hover/60 hover:text-text-primary'
        )}
        aria-current={isActive ? 'page' : undefined}
      >
        {/* Active indicator bar */}
        {isActive && (
          <span
            className="absolute left-0 top-1/2 -translate-y-1/2 w-0.5 h-4 rounded-r-full bg-accent-primary"
            aria-hidden="true"
          />
        )}

        <span className="shrink-0">{item.icon}</span>
        {!collapsed && (
          <span className="truncate">{item.label}</span>
        )}
      </NavLink>
    );
  };

  return (
    <aside
      className={clsx(
        'flex flex-col h-full bg-bg-sidebar border-r border-border-default',
        'transition-all duration-200 ease-in-out',
        collapsed ? 'w-14' : 'w-52'
      )}
      role="navigation"
      aria-label="Main navigation"
    >
      {/* Logo */}
      <div
        className={clsx(
          'flex items-center h-12 border-b border-border-default shrink-0',
          collapsed ? 'justify-center px-2' : 'px-3.5 gap-2.5'
        )}
      >
        <div className="flex items-center justify-center h-7 w-7 rounded-md bg-accent-primary shrink-0 shadow-sm">
          <Shield className="h-3.5 w-3.5 text-[#131413]" />
        </div>
        {!collapsed && (
          <span className="text-xs font-semibold text-text-primary tracking-tight truncate">
            SOC CoPilot
          </span>
        )}
      </div>

      {/* Main nav */}
      <nav className="flex-1 overflow-y-auto px-2 py-3 space-y-0.5">
        {mainNav.map(renderNavItem)}
      </nav>

      {/* Bottom nav */}
      <div className="px-2 pb-2 space-y-0.5">
        {bottomNav.map(renderNavItem)}
      </div>

      {/* Collapse toggle */}
      <div className="px-2 pb-3">
        <button
          onClick={onToggle}
          className={clsx(
            'flex items-center justify-center w-full rounded-md py-1.5 text-xs',
            'text-text-muted hover:text-text-primary hover:bg-bg-hover',
            'transition-colors duration-150 cursor-pointer'
          )}
          aria-label={collapsed ? 'Expand sidebar' : 'Collapse sidebar'}
        >
          {collapsed ? (
            <PanelLeftOpen className="h-3.5 w-3.5" />
          ) : (
            <PanelLeftClose className="h-3.5 w-3.5" />
          )}
        </button>
      </div>
    </aside>
  );
}
