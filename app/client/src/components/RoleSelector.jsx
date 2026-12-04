import React from 'react';
import { Shield, Users, User } from 'lucide-react';

const ALL_ROLES = [
  {
    id: 'super-admin',
    icon: Shield,
    name: 'Super Admin',
    sub: 'SOC Owner',
  },
  {
    id: 'admin',
    icon: Users,
    name: 'Admin',
    sub: 'Client Owner',
  },
  {
    id: 'analyst',
    icon: User,
    name: 'Analyst',
    sub: 'Client Analyst',
  },
];

/**
 * RoleSelector
 *
 * Props:
 *   selectedRole : string
 *   onSelectRole : (id: string) => void
 *   roles        : string[] | undefined — optional list of role IDs to display.
 *                  Defaults to all three roles when omitted.
 */
export default function RoleSelector({ selectedRole, onSelectRole, roles }) {
  const visibleRoles = roles
    ? ALL_ROLES.filter((r) => roles.includes(r.id))
    : ALL_ROLES;

  const isTwoCol = visibleRoles.length === 2;

  return (
    <div className="role-section">
      <p className="role-section-label">Select Role</p>
      <div
        className={`role-cards${isTwoCol ? ' two-col' : ''}`}
        role="group"
        aria-label="Select your role"
      >
        {visibleRoles.map((role) => {
          const isSelected = selectedRole === role.id;
          const Icon = role.icon;
          return (
            <button
              key={role.id}
              id={`role-${role.id}`}
              className={`role-card${isSelected ? ' selected' : ''}`}
              onClick={() => onSelectRole(role.id)}
              aria-pressed={isSelected}
              aria-label={`Select role: ${role.name} — ${role.sub}`}
            >
              <div className="role-icon">
                <Icon size={16} strokeWidth={1.8} />
              </div>
              <span className="role-name">{role.name}</span>
              <span className="role-sub">{role.sub}</span>
            </button>
          );
        })}
      </div>
    </div>
  );
}
