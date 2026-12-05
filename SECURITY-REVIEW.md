# Security Review

## Finding

| # | Severity | File | Lines | Vulnerability | Confidence |
|---|----------|------|-------|---------------|------------|
| 1 | 🟡 MEDIUM | `api/index.py` | 84-105, 189-204 | Login throttling is stored in the client-side session, so starting a fresh session resets the failed-attempt count. | 9/10 |

**Status:** Fixed in the application code. Apply the migration at `supabase/migrations/20261205233500_admin_login_rate_limit.sql` to enable the shared rate-limit store in Supabase.

### Impact

The five-attempt limit applies only while a client retains its session cookie. A client can obtain a fresh session and CSRF token for additional attempts, so the limit does not meaningfully constrain repeated password guesses across sessions.

### Verification

The original behavior was reproduced locally with Flask's test client; no external service or network requests were used:

- Six failed attempts using one client returned `401, 401, 401, 401, 401, 429`.
- Six failed attempts using a fresh client per attempt returned `401` each time.

After the fix, focused regression tests use a fake rate-limit store and verify that six fresh sessions from one client address return `401, 401, 401, 401, 401, 429`, successful login clears the count, and a storage failure returns `503`. The migration itself has not been applied to a live Supabase project.

### Fix

Failed attempts are now tracked in Supabase by an HMAC of the client address, with an atomic database function enforcing the cap. Rate-limit storage failures fail closed; apply the migration before deploying this change.
