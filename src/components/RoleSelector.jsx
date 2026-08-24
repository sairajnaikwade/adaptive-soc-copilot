import React from 'react';
import { Shield, Users, User } from 'lucide-react';

const ROLES = [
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

export default function RoleSelector({ selectedRole, onSelectRole }) {
  return (
    <div className="role-section">
      <p className="role-section-label">Select Role</p>
      <div className="role-cards" role="group" aria-label="Select your role">
        {ROLES.map((role) => {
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
