# NodeSentinel Demo-App Verification & Test Results

This document records live end-to-end verification concepts for both Express + MongoDB demo applications. The authoritative automated implementation is `demo-app/verify.js`, run with `npm run verify`.

## Test Environment

| Component                     | Configuration                                                         |
| ----------------------------- | --------------------------------------------------------------------- |
| **MongoDB**             | Docker `mongo:7` (`nodesentinel-mongo`) on `127.0.0.1:27017`    |
| **Vulnerable App**      | `http://127.0.0.1:3001` (DB: `demo_vulnerable`)                   |
| **Secure App**          | `http://127.0.0.1:3002` (DB: `demo_secure`)                       |
| **Verification Script** | `npm run verify` (`demo-app/verify.js`, Node.js native `fetch`) |

---

## 1. MongoDB Startup & Connectivity

Command: `docker compose up -d` inside `demo-app/`

```text
NAME                 IMAGE     COMMAND                  SERVICE   CREATED         STATUS                  PORTS
nodesentinel-mongo   mongo:7   "docker-entrypoint.s…"   mongodb   2 seconds ago   Up Less than a second   127.0.0.1:27017->27017/tcp
MongoDB reachable on 127.0.0.1:27017
```

---

## 2. Database Seeding Confirmation

Command: `npm run seed`

```text
[seed] Seeding vulnerable and secure MongoDB databases...
[seed] Seeded 'demo_vulnerable': 3 users, 10 products.
[seed] Seeded 'demo_secure': 3 users, 10 products.
[seed] Done.
```

Verified documents in both databases:

| Database            | Seeded Users                                                    | Seeded Products |
| ------------------- | --------------------------------------------------------------- | --------------- |
| `demo_vulnerable` | `admin` (`admin`), `alice` (`user`), `bob` (`user`) | 10              |
| `demo_secure`     | `admin` (`admin`), `alice` (`user`), `bob` (`user`) | 10              |

---

## 3. Server Startup

- **Vulnerable (`:3001`):**
  ```text
  [vulnerable] Connected to MongoDB: demo_vulnerable
  [vulnerable] Server listening on http://127.0.0.1:3001
  [vulnerable] WARNING: Deliberately vulnerable test target. Local lab use only.
  ```
- **Secure (`:3002`):**
  ```text
  [secure] Connected to MongoDB: demo_secure
  [secure] Server listening on http://127.0.0.1:3002
  ```

---

## 4. Live Database Verification Results (`npm run verify`)

### Automated PASS / FAIL Summary

The current verification script runs 10 checks: health, normal login and cookie flags, two login operator payloads, product `$where`, weak-secret JWT, `alg:none`, account lockout, and IP rate limiting.

| Check | Automated assertion |
| --- | --- |
| Health check (`:3001` & `:3002`) | Both return HTTP 200 and expose their database name. |
| Normal login (`admin/Admin@123`) | Both return HTTP 200 with a token. |
| Set-Cookie security flags | Vulnerable omits HttpOnly, Secure, and SameSite; secure sets all three. |
| NoSQL login (`{"$ne": null}`) | Vulnerable accepts; secure rejects with 400/401. |
| NoSQL login (`{"$gt": ""}`) | Vulnerable accepts; secure rejects with 400/401. |
| Product search `$where` payload | Vulnerable baseline has 0, payload returns 10; secure payload returns 0. |
| JWT weak secret (`secret123`) | Vulnerable accepts the signed token; secure rejects it. |
| JWT `alg:none` | Vulnerable accepts the unsigned token; secure rejects it. |
| Account lockout | An isolated secure app returns 401 four times, then 423 on attempt five. |
| IP rate limiting | In the normal secure server, the first two probes return 401 and the third returns 429. |

---

### Set-Cookie Header Inspection (Login Response)

| Application                      | `Set-Cookie` Header                                                                     | `HttpOnly` | `Secure` | `SameSite`          |
| -------------------------------- | ----------------------------------------------------------------------------------------- | ------------ | ---------- | --------------------- |
| **Vulnerable (`:3001`)** | `session_id=<jwt>; Path=/`                                                              | `false`    | `false`  | `false`             |
| **Secure (`:3002`)**     | `session_id=<jwt>; Max-Age=900; Path=/; Expires=...; HttpOnly; Secure; SameSite=Strict` | `true`     | `true`   | `true` (`Strict`) |

---

## 5. Post-Test Database Reset

After running `npm run verify`, `npm run seed` was executed to clear any failed-attempt / lockout state in `demo_secure`:

```text
[seed] Seeding vulnerable and secure MongoDB databases...
[seed] Seeded 'demo_vulnerable': 3 users, 10 products.
[seed] Seeded 'demo_secure': 3 users, 10 products.
[seed] Done.
```

---

## 6. Negative, Error-Path & Boundary Tests (Expected Failures / Rejections)

To confirm that both applications fail closed on malformed requests and that `secure` enforces both account lockout (`423`) and IP rate limiting (`429`), the following negative test cases were executed against the live servers:

| Negative / Boundary Test                                 | Vulnerable (`:3001`)                     | Secure (`:3002`)                           | Observed Behavior                                                                                           |
| -------------------------------------------------------- | ------------------------------------------ | -------------------------------------------- | ----------------------------------------------------------------------------------------------------------- |
| Unauthenticated `GET /api/profile` (no token)          | `401`                                    | `401`                                      | Both reject missing Authorization header                                                                    |
| Malformed JWT (`Bearer not-a-jwt`) on `/api/profile` | `401`                                    | `401`                                      | Both reject malformed tokens                                                                                |
| Wrong-secret JWT on `/api/profile`                     | `401`                                    | `401`                                      | Both reject invalid HMAC signatures                                                                         |
| Expired JWT (`exp` in past) on `/api/profile`        | `401`                                    | `401`                                      | Both reject tokens with expired `exp` claim                                                               |
| Query NoSQLi `GET /api/users/search?name[$ne]=`        | `200` (`count=3`: `admin,alice,bob`) | `400` (`Invalid search query parameter`) | Vulnerable dumps all 3 users; Secure rejects operator object                                                |
| Unknown route `GET /api/does-not-exist`                | `404`                                    | `404`                                      | Both return 404                                                                                             |
| Untrusted `Origin: https://evil.example` on `GET /`  | `ACAO=*`                                 | `ACAO=null` (omitted)                      | Vulnerable sends wildcard CORS; Secure omits header                                                         |
| 6 consecutive wrong passwords for `bob`                | `401,401,401,401,401,401`                | `401,401,401,401,423,429`                  | Vulnerable never blocks; Secure locks account (`423`) on attempt 5 and rate-limits (`429`) on attempt 6 |
| Missing `password` field on `POST /api/login`        | `400`                                    | `400` (`429` once rate-limited)          | Rejects incomplete login payload                                                                            |

---

## 7. Known Edge Cases & Limitations (Where Checks Fail or Miss)

Useful for the project's security analysis (false negatives & test-environment limitations):

1. **HSTS and `Secure` cookies over local HTTP:** Both demo servers run over `http://127.0.0.1`. The secure app sends HSTS and a `Secure` cookie, but browser enforcement of those settings should be verified over HTTPS.
2. **IP rate-limit versus account lockout:** The secure app uses a per-IP limiter of five requests in 15 minutes and account lockout after five failed passwords. With repeated tests from one IP, the IP limiter can return `429` before account lockout returns `423`. Restarting the server clears the in-memory IP window; `npm run seed` clears account lockout fields.

## How to Re-Run Locally

```bash
cd demo-app
docker compose up -d
npm run seed
# Start vulnerable (:3001) and secure (:3002) in separate terminals, then:
npm run verify
npm run seed
```
