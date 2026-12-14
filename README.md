# Admin Dashboard

A responsive, full-stack admin dashboard for managing **users**, **analytics** and **application data**, built with Node.js + Express and a dependency-free front end. Authentication and security are handled on the server.

## Quick start

```powershell
cd "C:\Users\Lenovo\OneDrive\Dokumen\AI Projects\admin-dashboard"
npm install
npm start
```

Open <http://localhost:3000>.

**Demo login**

- Email: `admin@admindashboard.local`
- Password: `Admin@123`

> Set `SESSION_SECRET` to a long random value in production. Data is persisted to `data/db.json` (created automatically on first run).

## Features

### Dashboard
- Responsive layout (desktop, tablet, mobile) with collapsible sidebar.
- Overview cards, SVG visitor charts, recent activity feed and quick user table.
- Analytics page with visitor/signup/revenue trends, day-by-day breakdown and conversion rate.
- User management: search, filter, create, edit, unlock and delete accounts.
- Application data registry: add, edit and remove service records.
- Security center: live login monitoring, active defenses and self-service password change.
- Account settings with profile and workspace details.

### Security tools
| Requirement | Implementation |
|---|---|
| **Authentication** | Session-based login with HTTP-only, SameSite cookies; protected API routes; role-based authorization (`admin`, `manager`, `user`). |
| **Login attempt detection** | Per-IP + per-email attempt tracking, progressive warning messages, automatic lockout after 5 failed attempts for 15 minutes, lockout events logged, unlock action for admins/managers. A bcrypt comparison is always run to reduce user-enumeration via timing. |
| **Password security** | bcrypt hashing (12 rounds) for all stored passwords; strong-password policy (uppercase, lowercase, number, special character, 8+ chars); current-password verification and server-side rehash on change. |
| **Server-side validation** | Every write endpoint validates required fields, email format, names, roles, statuses, keys and numeric values before persistence. No client-side check is trusted. |
| **Helpful error messages** | Field-level errors mapped to the exact input, status-aware alerts (401/403/409/429/500), remaining-attempt hints and toast notifications. |
| **Extra hardening** | Helmet security headers + CSP, CSRF token required on all state-changing API calls, JSON body size limit, no `x-powered-by`, atomic JSON writes, and no password hash ever returned to the client. |

## API overview

| Method | Endpoint | Description |
|---|---|---|
| GET | `/api/auth/session` | Current auth state + CSRF token |
| POST | `/api/auth/login` | Authenticate (rate-limited & monitored) |
| POST | `/api/auth/logout` | End session |
| GET | `/api/users` | List/filter users |
| POST | `/api/users` | Create user (admin/manager) |
| PUT | `/api/users/:id` | Update user (admin/manager) |
| DELETE | `/api/users/:id` | Delete user (admin) |
| POST | `/api/users/:id/unlock` | Clear lockout |
| POST | `/api/account/password` | Change own password |
| GET | `/api/analytics` | Stats, series, events |
| GET/POST | `/api/app-data` | List / create records |
| PUT/DELETE | `/api/app-data/:id` | Update / remove record |

## Notes

- This is a demo/learning app. For production, use a real database, add email verification / MFA, HTTPS-only cookies, a persistent session store and centralized rate limiting (e.g. Redis).
- Never commit `data/db.json` (it contains password hashes). It is ignored by Git.
