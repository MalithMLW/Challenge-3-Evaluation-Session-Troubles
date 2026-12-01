# Security Assessment Report — Session Troubles

**Assessment date:** 22 November 2026  
**Target:** `http://127.0.0.1:8000`  
**Environment:** Kali Linux VM (VMware Workstation)  
**Tools:** Ping, RustScan, HyperDirb, curl, Firefox Developer Tools, `base64`, `md5sum`

## 1. Executive Summary

A black-box assessment was performed against the local NoteKeep training application. Route discovery identified the login, logout, admin, and notes endpoints. Testing demonstrated that a session value could be constructed from a username-derived Base64 value and MD5 digest, after which the application displayed the Admin area. This indicates a session-integrity weakness that permits privilege escalation in the tested lab.

## 2. Scope and Date

| Item | Details |
|---|---|
| In-scope target | `127.0.0.1:8000` only |
| Application | NoteKeep (response header: `NoteKeep/0.4`) |
| Assessment date | 22 November 2026 (date shown in captured HTTP responses) |
| Environment | Kali Linux running in VMware Workstation |
| Scope limitation | No external host or other network target was tested in the recorded steps. |

## 3. Methodology

### 3.1 Local host check

**Command**

```bash
ping -c 4 127.0.0.1
```

**Why:** To confirm that the local loopback interface responded before testing the web application. Four replies were recorded. This check confirms loopback reachability only; it does not establish that the web application is available.

### 3.2 Port and service discovery

**Command**

```bash
rustscan -a 127.0.0.1 -- -sC -sV
```

**Why:** To identify listening TCP ports on the local host and request service/version information through the Nmap options passed after `--`.

**Recorded open ports:** `8000`, `9050`, `11434`, `37298`, `46721`. The recorded evidence does not identify the services on ports other than the application port `8000`.

### 3.3 Web route discovery

**Command**

```bash
python3 hyperdirb_v3.py http://127.0.0.1:8000 /usr/share/wordlists/dirb/common.txt
```

**Why:** To identify available application paths and note the HTTP status returned by each path.

| Path | Recorded result |
|---|---|
| `/login` | `200` — login form |
| `/admin` | `401` — authentication response during directory discovery |
| `/logout` | `200` |
| `/notes` | `401` — authentication response during directory discovery |

### 3.4 Authentication and access checks

The login page was opened and the application was accessed as the user `kavi`. The Notes page and its HTML source were reviewed. A separate request to `/notes` was made without the authenticated browser session:

```bash
curl -i http://127.0.0.1:8000/notes
```

**Observed response:** `HTTP/1.0 401 Unauthorized` with the body `401 - please log in`.

![Unauthenticated request to the notes endpoint](images/Screenshot_2408.png)

*Figure 2 — `curl` received `401 Unauthorized` from `/notes`.*

The `/admin` page was also opened while using the `kavi` session. The browser displayed `403 - admins only`.

**Why:** These checks established the application's observed access response for the current user and for a request without the browser session.

### 3.5 Session cookie review

The browser session cookie was inspected. The recorded notes describe its structure as a Base64-encoded username followed by a dot and an MD5 digest of the username. The following commands were used to calculate the components for the username `admin`:

```bash
# Base64-encode the username
echo -n "admin" | base64

# Calculate the MD5 digest of the username
echo -n "admin" | md5sum
```

![Session design note in the homepage HTML source](images/Screenshot_2409.png)

*Figure 3 — A client-side HTML comment describes the username-plus-signature session format.*

The recorded outputs were:

```text
Base64: YWRtaW4=
MD5:    21232f297a57a5a743894a0e4a801fc3
```

![Kavi digest and admin Base64 calculation; session value redacted](images/Screenshot_2410_redacted.png)

*Figure 4 — The screenshot records the Kavi MD5 calculation and admin Base64 output. The browser-stored session value is redacted.*

![MD5 digest of the admin username](images/Screenshot_2411.png)

*Figure 5 — MD5 output recorded for the username `admin`.*

The notes record that these values were joined with a dot, placed in the session cookie, and followed by successful display of the Admin area. The exact forged `Cookie` request header was not captured in the screenshots; see **Limitations** and **Editor Notes**.

### 3.6 Login request verification with curl

**Command recorded in the terminal**

```bash
curl -i -X POST -d "username=kavi&password=[REDACTED]" \
  http://127.0.0.1:8000/login
```

**Observed response:** `HTTP/1.0 200 OK`. The response included a `Set-Cookie` header with `Path=/` and `HttpOnly` attributes. The credential and session value are redacted in the report evidence copy.

![Successful login response with credentials and cookie redacted](images/Screenshot_2415_redacted.png)

*Figure 6 — Login request and `Set-Cookie` response; sensitive values have been redacted.*

**Why:** To observe the login endpoint's HTTP response and the session cookie issued after a successful login.

## 4. Findings

### F-01 — Predictable Session Cookie Allows Admin Access

**Severity:** High (provisional; impact beyond the displayed Admin and Notes pages was not tested)

**Evidence**

- The homepage HTML comment states that the session cookie is based on the username and a signature, and includes the flag `FLAG{the_signature_signs_the_wrong_thing}`.
- The recorded `base64` and `md5sum` commands generated values for the username `admin`.
- The subsequent browser screenshot displays `Admin area` and `Welcome, admin` at `/admin`, with the flag `FLAG{forged_my_way_to_admin}`.

![Admin area displayed after the recorded cookie manipulation](images/Screenshot_2413.png)

*Figure 7 — The application displayed the Admin area.*
- Before this test, `/admin` displayed `403 - admins only` in the `kavi` session.

**Impact**

A user able to construct an accepted session value may impersonate the `admin` account and access the demonstrated Admin area and admin Notes page. Other administrative actions or access to additional data were not tested.

**Recommended Fix**

- Use a cryptographically random session identifier that does not encode the username or role.
- Keep session state and role information server-side.
- If signed session data is used, authenticate it with a strong server-side secret and a modern MAC (for example, HMAC-SHA-256); do not use `MD5(username)` as a signature.
- Enforce server-side authorization checks on every admin endpoint.
- Rotate the session-signing secret and invalidate existing sessions after deployment of the fix.

### F-02 — Internal Session Design Exposed in HTML Comment

**Severity:** Low (informational disclosure; the comment alone does not prove account compromise)

**Evidence**

The HTML source of `/` contains a developer comment describing the session cookie as a username plus signature. The same comment contains `FLAG{the_signature_signs_the_wrong_thing}`.

**Impact**

The comment exposes implementation detail that helps explain the session design and can make further testing easier.

**Recommended Fix**

Remove development comments and challenge/debug information from production HTML. Do not expose authentication design details or secrets in client-side content.

## 5. Flags Captured

| Flag | Observed location |
|---|---|
| `FLAG{logged_in_as_kavi}` | Kavi welcome/Notes content and the Notes HTML source |
| `FLAG{the_signature_signs_the_wrong_thing}` | HTML comment in the homepage source |
| `FLAG{forged_my_way_to_admin}` | `/admin` page after the recorded cookie-manipulation step |
| `FLAG{rotate_your_signing_secrets}` | Admin Notes page at `/notes` |

![Admin Notes page](images/Screenshot_2412.png)

*Figure 8 — Admin Notes page containing the signing-secret rotation reminder.*

![HyperDirb route discovery output](images/Screenshot_2417.png)

*Figure 9 — Discovered route paths and their recorded HTTP status codes.*

## 6. Limitations

- Testing was limited to `127.0.0.1:8000`.
- Services on the other discovered open ports were not identified or assessed.
- The exact forged admin `Cookie` header and corresponding HTTP request/response were not captured. The recorded notes describe the cookie manipulation, and the screenshot shows the resulting Admin page.
- The internal signing implementation and presence or absence of a server-side secret were not independently verified.
- No testing was recorded after applying a remediation.
- No administrative action beyond viewing the Admin area and Admin Notes page was tested.

## 7. Lessons Learned

- A successful `ping` to `127.0.0.1` confirms loopback response, not that an application is running.
- RustScan and directory discovery help identify ports and application paths before testing individual endpoints.
- HTTP `401` and `403` responses show different access-control outcomes and must be interpreted in their request/session context.
- Base64 is encoding, not encryption. A predictable value derived only from a username should not be used to protect a session.
- Authorization must be enforced by the server for every privileged endpoint.

## 8. Editor Notes

1. **Unverified — exact forged request:** The screenshots do not show the complete forged admin `Cookie` header being sent. The recorded notes describe the cookie construction, and Screenshot 2413 shows the Admin page afterwards. The exact request value is therefore not reproduced here.
2. **Unverified — internal implementation:** The statement that the application uses no secret key is not independently proven by the black-box screenshots. The observed cookie pattern and successful Admin page are consistent with a predictable cookie, but the internal implementation was not inspected.
3. **Location discrepancy:** The notes associate `FLAG{logged_in_as_kavi}` with `/login`; Screenshot 2406 shows the `/notes` HTML source containing that flag, while Screenshot 2403 shows the Kavi welcome page. The report lists the locations visible in the screenshots.
4. **Connection attempt:** Screenshot 2414 shows a `curl` connection failure to `127.0.0.1:8000`; Screenshot 2415 later shows a successful `200 OK` response. The reason for the earlier failure is not recorded.
5. **Sensitive screenshot data:** Screenshots 2410, 2414 and 2415 expose session-related values and/or login credentials. Those values are redacted in the report copies (`Screenshot_2410_redacted.png`, `Screenshot_2414_redacted.png`, and `Screenshot_2415_redacted.png`). The unredacted originals are not included in this client package.
6. **Unverified route extraction:** Screenshot 2418 shows `grep` commands with no visible matching output. No route discovery claim is based on that screenshot.

---

**End of Report**
