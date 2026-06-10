# MedVault Auth Gateway

OAuth2/OIDC authentication gateway with RBAC and session management, designed for healthcare environments requiring HIPAA-compliant access controls.

## Features

- **OAuth2/OIDC Endpoints** - Authorization code, client credentials, and refresh token grant types with JWT (RS256) token issuance
- **HIPAA-Compliant Session Management** - Redis-backed sessions with configurable timeouts, concurrent session limits, and full audit trail
- **Role-Based Access Control** - Six predefined roles (super_admin, org_admin, provider, nurse, patient, billing) with granular permissions mapped to API routes
- **Multi-Factor Authentication** - TOTP-based MFA with backup codes, enrollment flow, and per-login challenge enforcement
- **Secure Password Handling** - bcrypt hashing with configurable cost factor

## Architecture

```
┌─────────────┐     ┌──────────────┐     ┌───────────┐
│   Client     │────▶│  Auth Gateway │────▶│ PostgreSQL│
│  (Browser/   │◀────│  (Go + Chi)  │     │ (Users)   │
│   Service)   │     │              │────▶│           │
└─────────────┘     └──────┬───────┘     └───────────┘
                           │
                           ▼
                    ┌──────────────┐
                    │    Redis     │
                    │ (Sessions)   │
                    └──────────────┘
```

## Roles and Permissions

| Role | Description | Example Permissions |
|------|-------------|-------------------|
| `super_admin` | Full system access | All permissions |
| `org_admin` | Organization management | user:*, audit:read, settings:write |
| `provider` | Physician/clinician | patient:read/write, prescription:write, lab:read/write |
| `nurse` | Nursing staff | patient:read, vitals:write, lab:read |
| `patient` | Patient self-service | own_record:read, appointment:read/write |
| `billing` | Billing department | billing:*, patient:read, insurance:read/write |

## API Endpoints

| Method | Path | Description |
|--------|------|-------------|
| POST | `/auth/register` | Register a new user |
| POST | `/auth/login` | Authenticate and receive tokens |
| POST | `/auth/logout` | Revoke session and tokens |
| POST | `/auth/refresh` | Refresh an access token |
| POST | `/auth/mfa/enroll` | Begin MFA enrollment |
| POST | `/auth/mfa/verify` | Verify MFA code |
| GET | `/auth/userinfo` | Get current user info |
| POST | `/auth/password/reset` | Request password reset |
| POST | `/oauth/authorize` | OAuth2 authorization endpoint |
| POST | `/oauth/token` | OAuth2 token endpoint |
| POST | `/oauth/introspect` | Token introspection (RFC 7662) |

## Setup

### Prerequisites

- Go 1.22+
- PostgreSQL 15+
- Redis 7+

### Environment Variables

```bash
export DATABASE_URL="postgres://medvault:secret@localhost:5432/authgateway?sslmode=require"
export REDIS_URL="redis://localhost:6379/0"
export JWT_PRIVATE_KEY_PATH="/path/to/private.pem"
export JWT_PUBLIC_KEY_PATH="/path/to/public.pem"
export SERVER_ADDR=":8080"
export TOKEN_ISSUER="https://auth.medvault.io"
export ACCESS_TOKEN_TTL="15m"
export REFRESH_TOKEN_TTL="7d"
export SESSION_TIMEOUT="30m"
export MAX_CONCURRENT_SESSIONS="3"
export MFA_ISSUER="MedVault"
```

### Generate RSA Keys

```bash
openssl genrsa -out private.pem 4096
openssl rsa -in private.pem -pubout -out public.pem
```

### Run

```bash
go run main.go
```

### Docker

```bash
docker build -t medvault-auth-gateway .
docker run -p 8080:8080 --env-file .env medvault-auth-gateway
```

### Run Tests

```bash
go test ./... -v -cover
```

## Security Considerations

- All tokens are signed with RS256 (4096-bit RSA keys)
- Passwords are hashed with bcrypt (cost 12)
- Sessions are stored server-side in Redis with encryption at rest
- MFA backup codes are single-use and bcrypt-hashed
- Automatic session revocation on password change
- Concurrent session limits prevent session hijacking spread
- All authentication events are logged for HIPAA audit compliance
