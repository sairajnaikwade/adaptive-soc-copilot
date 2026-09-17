/**
 * UsersPage.jsx
 * Route: /super-admin/users  (also /super-admin/users/admins and /super-admin/users/analysts)
 *
 * Displays all users. The `filter` prop scopes the view to ADMIN or ANALYST.
 */
import React, { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { Users, UserCog, UserCheck, PlusCircle } from 'lucide-react';
import SuperAdminLayout from '../../components/superadmin/SuperAdminLayout';
import { fetchUsers } from '../../services/superAdminApi';

export default function UsersPage({ filter }) {
  // filter: undefined | 'ADMIN' | 'ANALYST'
  const [allUsers, setAllUsers] = useState([]);
  const [loading, setLoading]   = useState(true);
  const [error, setError]       = useState(null);

  useEffect(() => {
    let cancelled = false;
    async function load() {
      setLoading(true); setError(null);
      try {
        const { ok, data } = await fetchUsers();
        if (cancelled) return;
        if (ok && data.success) setAllUsers(data.users);
        else setError(data.error || 'Unable to load users.');
      } catch {
        if (!cancelled) setError('Network error. Please try again.');
      } finally {
        if (!cancelled) setLoading(false);
      }
    }
    load();
    return () => { cancelled = true; };
  }, []);

  const users = filter ? allUsers.filter((u) => u.role === filter) : allUsers;

  const pageTitle = filter === 'ADMIN' ? 'Admins'
    : filter === 'ANALYST' ? 'Analysts'
    : 'Users';

  const h1 = filter === 'ADMIN' ? 'Client Administrators'
    : filter === 'ANALYST' ? 'Security Analysts'
    : 'Platform Users';

  const sub = filter === 'ADMIN' ? 'Manage client administrator accounts.'
    : filter === 'ANALYST' ? 'Manage security analyst accounts.'
    : 'Manage all Admin and Analyst accounts across the platform.';

  const EmptyIcon = filter === 'ADMIN' ? UserCog : filter === 'ANALYST' ? UserCheck : Users;
  const emptyMsg  = filter === 'ADMIN' ? 'No admin accounts found.'
    : filter === 'ANALYST' ? 'No analyst accounts found.'
    : 'No user accounts found.';

  return (
    <SuperAdminLayout pageTitle={pageTitle}>
      <div className="sa-page">
        <div className="sa-page-heading">
          <div>
            <h1 className="sa-page-h1">{h1}</h1>
            <p className="sa-page-sub">{sub}</p>
          </div>
          <Link to="/super-admin/users/new" className="sa-btn sa-btn-primary">
            <PlusCircle size={14} strokeWidth={2} /> Create User
          </Link>
        </div>

        <div className="sa-card">
          {loading && <div className="sa-loading-row">Loading users…</div>}
          {error   && <div className="sa-error-row">{error}</div>}
          {!loading && !error && users.length === 0 && (
            <div className="sa-empty-state">
              <EmptyIcon size={28} strokeWidth={1.2} className="sa-empty-icon" />
              <p>{emptyMsg}</p>
              <Link to="/super-admin/users/new" className="sa-btn sa-btn-primary" style={{ marginTop: 12 }}>
                <PlusCircle size={13} strokeWidth={2} /> Create User
              </Link>
            </div>
          )}
          {!loading && !error && users.length > 0 && (
            <div className="sa-table-wrap">
              <table className="sa-table">
                <thead>
                  <tr>
                    <th>Name</th>
                    <th>Email</th>
                    <th>Role</th>
                    <th>Client</th>
                    <th>Status</th>
                    <th>Created</th>
                  </tr>
                </thead>
                <tbody>
                  {users.map((u) => (
                    <tr key={u.id}>
                      <td className="sa-table-primary">{u.name}</td>
                      <td className="sa-mono">{u.email}</td>
                      <td>
                        <span className={`sa-badge ${u.role === 'ADMIN' ? 'violet' : 'cyan'}`}>{u.role}</span>
                      </td>
                      <td>{u.clientName || '--'}</td>
                      <td>
                        <span className={`sa-badge ${u.isActive ? 'green' : 'gray'}`}>
                          {u.isActive ? 'ACTIVE' : 'INACTIVE'}
                        </span>
                      </td>
                      <td>{u.createdAt ? new Date(u.createdAt).toLocaleDateString() : '--'}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      </div>
    </SuperAdminLayout>
  );
}
