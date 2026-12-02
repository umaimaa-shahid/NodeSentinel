# NodeSentinel — Evaluation Notes

## 1. Evaluation Objective

The objective of this evaluation is to assess the ability of NodeSentinel to identify selected security misconfigurations in Node.js/Express applications.

The evaluation will compare the scanner's findings against two application configurations:

- Vulnerable application
- Hardened application

The evaluation focuses on HTTP security headers, CORS configuration, cookie security attributes, and brute-force exposure.

## 2. Evaluation Environment

| Component              | Configuration                 |
| ---------------------- | ----------------------------- |
| Scanner                | NodeSentinel                  |
| Scanner language       | Python                        |
| Target framework       | Node.js / Express             |
| Vulnerable application | demo-app/vulnerable (:3001)   |
| Hardened application   | demo-app/secure (:3002)       |
| Database               | MongoDB 7 (Docker)            |
| Testing environment    | Local development environment |

## 3. Evaluation Methodology

Each security module will be tested against both application configurations.

For every test:

1. Start the relevant application.
2. Run NodeSentinel against its local target URL.
3. Record the scanner output.
4. Compare the actual findings with the expected findings.
5. Identify missed detections and false positives.
6. Record any limitations affecting the result.

Only controlled tests against the team's own demo applications will be performed.

## 4. Evaluation Metrics

**Detection success:** Whether the scanner identifies the intended security issue.

**False positive:** A security issue reported when the tested configuration does not contain that issue.

**False negative:** An expected security issue that the scanner fails to identify.

**Detection coverage:** The number of intended test conditions successfully detected divided by the number of executed positive test conditions.

**Execution status:** Whether a test is pending, passed, failed, or blocked.

## 5. Planned Test Cases

| ID       | Module           | Application | Expected outcome                          | Status |
| -------- | ---------------- | ----------- | ----------------------------------------- | ------ |
| EVAL-001 | Security Headers | Vulnerable  | Missing headers identified                | Pass   |
| EVAL-002 | Security Headers | Hardened    | Configured headers accepted               | Pass   |
| EVAL-003 | CORS             | Vulnerable  | Unsafe CORS identified                    | Pass   |
| EVAL-004 | CORS             | Hardened    | Restricted CORS accepted                  | Pass   |
| EVAL-005 | Cookie Security  | Vulnerable  | Missing cookie attributes identified      | Pass   |
| EVAL-006 | Cookie Security  | Hardened    | Correct cookie attributes accepted        | Pass   |
| EVAL-007 | Brute Force      | Vulnerable  | Lack of observable rate limiting reported | Pass   |
| EVAL-008 | Brute Force      | Hardened    | Rate-limiting behavior observed           | Pass   |
| EVAL-009 | NoSQL Injection  | Vulnerable  | Login operator injection ($ne) detected   | Pass   |
| EVAL-010 | NoSQL Injection  | Hardened    | No findings                               | Pass   |
| EVAL-011 | NoSQL Injection  | Vulnerable  | $where injection detected                 | Pass   |
| EVAL-012 | NoSQL Injection  | Hardened    | No findings                               | Pass   |
| EVAL-013 | JWT              | Vulnerable  | Weak secret detected                      | Pass   |
| EVAL-014 | JWT              | Vulnerable  | alg:none and missing exp detected         | Pass   |
| EVAL-015 | JWT              | Hardened    | No findings                               | Pass   |

## 6. Recorded Evaluation Status

The 15 cases below document the intended and observed module behavior. Re-run them after scanner or demo-app changes; live API behavior is also covered by `demo-app/verify.js`. Brute-force results for the hardened app are expected to include informational or rate-limit evidence, while the vulnerable app should report missing protection.

## 7. Known Evaluation Limitations

- Security checks depend on the HTTP responses and endpoints accessible to the scanner.
- Cookie evaluation requires actual Set-Cookie responses.
- HSTS evaluation requires HTTPS.
- A limited number of login attempts cannot conclusively prove the absence of rate limiting.
- A rate-limit response does not establish protection against every brute-force strategy.
- Automated configuration checks do not replace manual security testing.
- Results will be limited to the specific demo applications and test conditions used.
- The JWT weak-secret check only finds secrets present in its wordlist.
- Over plain HTTP, HSTS and the Secure cookie flag cannot be meaningfully evaluated.
