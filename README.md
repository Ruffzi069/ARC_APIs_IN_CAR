# ThunderCipher Day 6 — ARC Connected Vehicle API & OTA Security Lab

**ARC — AutoSec Research Collective**  
**Lab version:** 1.1.0  
**Platform:** Local FastAPI application + browser-based vehicle digital twin  
**Primary target:** `http://127.0.0.1:8000`

> **Scope notice:** This is a synthetic, local-only training environment. It does not connect to a real vehicle, OEM backend, telematics unit, or public service. Perform every exercise only against your own local instance at `127.0.0.1:8000`.

## 1. What this lab is

You will assess a simplified connected-vehicle application in which a browser communicates with a local REST API. You can sign in as different synthetic users, issue commands to a simulated vehicle, inspect and modify HTTP requests in Burp Suite, compare secure and intentionally vulnerable object-authorization behaviour, and evaluate offline OTA update packages.

The purpose is to understand how a connected-vehicle application should protect **identity, vehicle ownership, remote commands, and software updates**.

### Learning objectives

By the end of the session, you should be able to:

- Explain the difference between authentication (who are you?) and authorization (what are you allowed to access?).
- Capture and inspect HTTP requests and responses using Burp Suite Community.
- Identify the object identifier and bearer token in an API request.
- Test for Broken Object Level Authorization (BOLA), also commonly called IDOR, using two lab accounts.
- Explain why changing a vehicle ID must not grant access to another owner's vehicle.
- Observe how an API command changes a simulated vehicle's state.
- Inspect an OTA package and understand signature, payload-integrity, ECU-target, and anti-rollback checks.
- Record reproducible evidence and recommend appropriate mitigations.

## 2. Lab capabilities

### A. Authentication and identity

- Sign in as User A, User B, or Fleet Admin.
- Receive a random bearer access token from the login API.
- Inspect the current session and identity.
- Sign out and observe token revocation.
- Test missing, invalid, and valid authentication headers.

### B. Vehicle digital twin

The Vehicle Twin is a browser-based simulation. Select Vehicle A or Vehicle B and issue the available commands:

| UI action | API command | Simulated effect |
|---|---|---|
| Unlock | `unlock` | Sets the vehicle lock state to unlocked |
| Lock | `lock` | Sets the vehicle lock state to locked |
| Lights ON | `lights_on` | Turns simulated lights on |
| Lights OFF | `lights_off` | Turns simulated lights off |
| AC ON | `climate_on` | Turns simulated climate control on |
| AC OFF | `climate_off` | Turns simulated climate control off |
| Horn | `horn` | Records the horn command in command history; no physical sound/hardware is activated |
| Refresh | — | Reloads the selected vehicle state from the API |

The twin displays the lock state, climate state, lights state, battery percentage, and recent command history. Commands are sent to the same API endpoint that you will inspect in Burp.

### C. API security testing

- Inspect login and authenticated API traffic.
- Read your own vehicle record.
- Attempt to read another user's vehicle while retaining your own token.
- Attempt a remote command against another user's vehicle.
- Compare the secure profile with the instructor-enabled vulnerable profile.

### D. OTA package integrity

The OTA Integrity page offers five synthetic `.arcota` packages. You can list, download, inspect, and verify them. The verifier evaluates four conditions:

1. **Digital signature:** Is the manifest signature valid under the trusted ARC training public key?
2. **Firmware integrity:** Does the firmware's SHA-256 digest match the digest in the signed manifest?
3. **Target compatibility:** Is the package intended for the lab's TCU target?
4. **Anti-rollback:** Is the package version at least the installed training version (`1.0.0`)?

All four checks must pass for the package to be accepted. A valid signature alone does not guarantee that an update is safe or suitable for the target ECU.

### E. Evidence and reset

- Review the synthetic audit events in **Evidence & Audit**.
- Refresh the event list.
- Export the visible audit history as `arc-lab-evidence.json`.
- Reset simulated vehicle states, restore the secure profile, and clear audit events.

## 3. Requirements

- Linux recommended (Kali, Ubuntu, Debian, or a compatible distribution).
- Python 3.10 or newer.
- `python3-venv` support.
- Burp Suite Community Edition.
- A modern browser (Burp's built-in browser is recommended).
- `curl`, `unzip`, `sha256sum`, and OpenSSL are useful for the optional command-line OTA exercise.

Python dependencies are installed from `requirements.txt`:

- FastAPI
- Uvicorn
- cryptography
- pytest
- httpx

## 4. Download and start

1. Extract `THUNDER_CIPHER_D6.zip`.
2. Open a terminal in the `ARC_Connected_Vehicle_Security_Lab` directory.
3. Start the application:

```bash
chmod +x start.sh enable_training_mode.sh
./enable_training.mode.sh
```

The start script creates a local virtual environment (`.venv`), installs the Python requirements, and launches Uvicorn on `127.0.0.1:8000` by default.

Open these addresses:

| Resource | URL | Purpose |
|---|---|---|
| Student application | `http://127.0.0.1:8000` | Main lab UI |
| Interactive API documentation | `http://127.0.0.1:8000/docs` | Explore API routes and schemas |
| Health check | `http://127.0.0.1:8000/api/health` | Check service and active profile |
| Lab quickstart JSON | `http://127.0.0.1:8000/api/docs/quickstart` | API quickstart data |

Stop the server with **Ctrl+C** in the terminal.

### Troubleshooting startup

If virtual-environment creation fails on Debian/Kali/Ubuntu, install the venv package and retry:

```bash
sudo apt update
sudo apt install -y python3-venv
./enable_training.mode.sh
```

If port 8000 is already occupied, start on another local port:

```bash
./enable_training.mode.sh 127.0.0.1 8001
```

Then use `http://127.0.0.1:8001` consistently in the browser, Burp, and cURL commands.

## 5. Training accounts

Use the credentials below in the application's sign-in screen. These are disposable workshop-only credentials.

| Account | Username | Password | Assigned access |
|---|---|---|---|
| User A | `owner_a` | `ArcLab-OwnerA-26!` | Owns `veh_A` |
| User B | `owner_b` | `ArcLab-OwnerB-26!` | Owns `veh_B` |
| Fleet Admin | `fleet_admin` | `ArcLab-Fleet-26!` | Fleet role; can access both training vehicles |

After successful login, the API returns a random bearer token. The browser stores the session token for the active session and sends it in authenticated requests using:

```http
Authorization: Bearer <ACCESS_TOKEN>
```

Do not confuse the account labels/tokens shown in the UI's illustrative lab-account panel with the actual login credentials. For API requests, use the bearer token returned by `POST /api/auth/login`.

Tokens expire after one hour or when the user signs out. Treat them as secrets and redact them from screenshots and reports.

## 6. Configure Burp Suite Community

1. Start Burp Suite Community Edition.
2. Open **Proxy → Intercept** and confirm the proxy listener is running (normally `127.0.0.1:8080`).
3. Click **Open browser** in Burp.
4. In the Burp browser, visit `http://127.0.0.1:8000`.
5. Keep **Intercept OFF** while the page initially loads.
6. Use **Proxy → HTTP history** to review traffic.
7. Turn **Intercept ON** immediately before signing in or clicking a vehicle control.
8. Forward requests when ready, then inspect them in HTTP history. Right-click a request and choose **Send to Repeater** to modify and replay it.

If you use a separate browser, configure its HTTP proxy as `127.0.0.1:8080`. Keep the target restricted to the local training host.

## 7. Suggested practical sequence

### Exercise 1 — Understand the API surface

Open `/docs` and identify the authentication, user, vehicle, command, OTA, evidence, and lab-management routes. Note the HTTP method, path, request body, and whether authentication is required.

Useful questions:

- Which routes issue a token?
- Which routes require a bearer token?
- Which route accepts a vehicle ID in the URL?
- Which route accepts a command in the request body?
- Which endpoint returns the OTA verification decision?

### Exercise 2 — Capture login and inspect the token

1. In the application, sign in as User A.
2. Capture `POST /api/auth/login` in Burp.
3. Inspect the JSON body and response.
4. Locate `access_token`, `token_type`, and `expires_in` in the response.
5. Inspect a subsequent authenticated request and find its `Authorization` header.
6. Sign out and observe the logout request.

Example login request:

```http
POST /api/auth/login HTTP/1.1
Host: 127.0.0.1:8000
Content-Type: application/json

{"username":"owner_a","password":"ArcLab-OwnerA-26!"}
```

Expected outcomes: valid credentials return `200 OK` and a bearer token; incorrect credentials return `401 Unauthorized`.

### Exercise 3 — Capture a normal vehicle command

1. Sign in as User A.
2. Open **Vehicle Twin** and select Vehicle A.
3. Turn Burp Intercept ON.
4. Click **Unlock** and forward the request.
5. Inspect the request and response in HTTP history.
6. Confirm the digital twin changes to UNLOCKED.

Representative request:

```http
POST /api/vehicles/veh_A/commands HTTP/1.1
Host: 127.0.0.1:8000
Authorization: Bearer <USER_A_TOKEN>
Content-Type: application/json

{"command":"unlock"}
```

The response should indicate that the command was accepted and include the updated simulated vehicle view.

### Exercise 4 — Test BOLA / IDOR

This is the main API authorization exercise.

1. Sign in as User A and capture a successful request to Vehicle A.
2. Send the request to **Repeater**.
3. Keep User A's bearer token unchanged.
4. Change only the vehicle identifier from `veh_A` to `veh_B`.
5. Send the modified request.
6. Compare the HTTP status and response body.

Example:

```http
GET /api/vehicles/veh_B HTTP/1.1
Host: 127.0.0.1:8000
Authorization: Bearer <USER_A_TOKEN>
```

**Secure profile:** expected `403 Forbidden`.  
**Instructor-enabled vulnerable profile:** expected `200 OK` for this synthetic cross-owner access test.

Repeat the same principle with the remote command route, changing the path to `/api/vehicles/veh_B/commands` and using a command body such as `{"command":"unlock"}`. In vulnerable mode, refresh the Vehicle Twin and observe the simulated state change for Vehicle B.

**What you are demonstrating:** the user is authenticated, but does not own the requested object. Authorization must be checked against the specific vehicle on every read and command operation—not merely at login.

### Exercise 5 — Compare secure and vulnerable profiles

The application starts in the secure profile. The vulnerable profile is deliberately gated behind an environment variable and should only be used for an instructor-led comparison.

For the vulnerable demonstration, stop the server and start:

```bash
./enable_training_mode.sh
```

This enables the training-mode switch and starts the application on localhost. In the API Lab page, use the profile toggle to switch between secure and vulnerable. Repeat the exact same Repeater request with the same User A token and compare the results.

Return to the secure profile when instructed. You can also restart normally with `./start.sh`, which disables the vulnerable-mode gate and returns to the secure baseline.

**Never bind this vulnerable lab to a LAN, public IP, or internet-facing interface.** Do not change the default host from `127.0.0.1` for this exercise.

### Exercise 6 — Inspect OTA packages in the web interface

1. Sign in to the application.
2. Open **OTA Integrity**.
3. Select each package and run **Verify selected package**.
4. Read the individual check results, not just ACCEPT/REJECT.
5. Capture the package-list, package-download, and verification requests in Burp.
6. Compare the verifier's signature, digest, target, and version decisions.

| Package ID | Expected decision | Investigation focus |
|---|---|---|
| `valid-update` | ACCEPT | Trusted signature, matching firmware digest, TCU target, permitted version |
| `tampered-update` | REJECT | Firmware payload digest mismatch |
| `wrong-target` | REJECT | Package targets a different ECU |
| `downgrade-update` | REJECT | Package version is older than installed `1.0.0` |
| `untrusted-signer` | REJECT | Signature is not trusted by the configured public key |

The packages are offline synthetic examples. **Do not flash or install them on physical hardware.**

### Exercise 7 — Optional offline OTA inspection

Download a package and the trusted public key from the local service:

```bash
curl -OJ http://127.0.0.1:8000/api/ota/packages/valid-update/download
curl -OJ http://127.0.0.1:8000/api/ota/public-key
```

Extract and inspect the package:

```bash
mkdir -p ota-review
unzip valid-update.arcota -d ota-review
ls -lah ota-review
cat ota-review/manifest.json
sha256sum ota-review/firmware.bin
```

Verify the signed manifest:

```bash
openssl dgst -sha256 \
  -verify arc_ota_trusted_public.pem \
  -signature ota-review/signature.sig \
  ota-review/manifest.canonical.json
```

The package container includes `manifest.json`, `firmware.bin`, and `signature.sig`. The OpenSSL exercise uses the package's canonical manifest file. Compare the computed firmware hash with the manifest's `firmware_sha256` value. A successful signature check does not replace the other policy checks.

Repeat the inspection for the other four package IDs.

### Exercise 8 — Evidence and reporting

Open **Evidence & Audit** and refresh the event list. Export the JSON evidence file when finished.

Your short report should include:

1. Lab scope and active profile (secure or vulnerable).
2. Account used (do not include its password or bearer token).
3. Endpoint, HTTP method, and objective for each test.
4. Sanitised request and response, including status code.
5. Expected result versus observed result.
6. Whether the digital twin's state changed.
7. OTA package ID and each verification check's result.
8. Finding title, impact, evidence, and remediation.
9. Limitations: this is a synthetic local simulation, not a real vehicle assessment.

Suggested remediation themes:

- Enforce server-side object-level authorization for every vehicle resource and command.
- Derive user identity from a validated session; never trust a client-supplied owner or vehicle association.
- Apply role-based access controls and least privilege for fleet operations.
- Validate command names and parameters against an explicit allowlist.
- Protect sessions, use appropriate expiry/revocation, and avoid logging bearer tokens.
- Verify update signatures and payload hashes, enforce ECU compatibility and anti-rollback policy, and fail closed.
- Keep audit records useful for investigation while excluding secrets.

## 8. API endpoint reference

Base URL: `http://127.0.0.1:8000`

| Method | Endpoint | Purpose | Authentication |
|---|---|---|---|
| `GET` | `/api/health` | Health, version, profile and verifier status | No |
| `GET` | `/api/lab/profile` | Read active lab profile | No |
| `POST` | `/api/lab/profile` | Set secure/vulnerable profile (vulnerable requires startup gate) | No; instructor/local lab control |
| `POST` | `/api/lab/reset` | Reset vehicle state, profile and audit events | No; local lab control |
| `POST` | `/api/auth/login` | Authenticate and issue bearer token | No |
| `GET` | `/api/auth/session` | Read current session | Yes |
| `POST` | `/api/auth/logout` | Revoke current token | Yes |
| `GET` | `/api/users/me` | Read authenticated identity | Yes |
| `GET` | `/api/vehicles` | List vehicles visible to the user | Yes |
| `GET` | `/api/vehicles/{vehicle_id}` | Read a vehicle | Yes |
| `POST` | `/api/vehicles/{vehicle_id}/commands` | Issue a simulated vehicle command | Yes |
| `GET` | `/api/evidence/events` | Read audit events | Yes |
| `GET` | `/api/ota/packages` | List OTA packages | Yes |
| `GET` | `/api/ota/packages/{package_id}/download` | Download a package | Yes |
| `POST` | `/api/ota/verify` | Verify a package | Yes |
| `GET` | `/api/ota/public-key` | Download trusted public key | No |
| `GET` | `/api/docs/quickstart` | Return lab quickstart information | No |

### Useful request examples

Login:

```bash
curl -i -X POST http://127.0.0.1:8000/api/auth/login \
  -H 'Content-Type: application/json' \
  -d '{"username":"owner_a","password":"ArcLab-OwnerA-26!"}'
```

Copy the `access_token` from the response and set it in your terminal:

```bash
TOKEN='<PASTE_USER_A_ACCESS_TOKEN_HERE>'
```

Read your identity and own vehicle:

```bash
curl -i -H "Authorization: Bearer $TOKEN" \
  http://127.0.0.1:8000/api/users/me

curl -i -H "Authorization: Bearer $TOKEN" \
  http://127.0.0.1:8000/api/vehicles/veh_A
```

Attempt cross-owner read (secure profile should return 403):

```bash
curl -i -H "Authorization: Bearer $TOKEN" \
  http://127.0.0.1:8000/api/vehicles/veh_B
```

Issue a command to your own vehicle:

```bash
curl -i -X POST \
  -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"command":"unlock"}' \
  http://127.0.0.1:8000/api/vehicles/veh_A/commands
```

List OTA packages and verify one:

```bash
curl -s -H "Authorization: Bearer $TOKEN" \
  http://127.0.0.1:8000/api/ota/packages | python3 -m json.tool

curl -s -X POST \
  -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"package_id":"valid-update"}' \
  http://127.0.0.1:8000/api/ota/verify | python3 -m json.tool
```

Missing or invalid bearer tokens should produce `401 Unauthorized`. A valid user attempting to access another owner's vehicle in the secure profile should receive `403 Forbidden`. A nonexistent vehicle or package should return `404 Not Found`.

## 9. Reset the lab

Use **Evidence & Audit → Reset lab state** in the application. This resets both vehicle states, clears command histories and audit events, and restores the secure profile. Training accounts and OTA packages remain available.

You can also restart the server normally using:

```bash
./start.sh
```

## 10. Repository structure

```text
ARC_Connected_Vehicle_Security_Lab/
├── app/
│   ├── main.py                         # FastAPI routes and simulation logic
│   ├── static/
│   │   └── index.html                  # Student web application and digital twin
│   └── data/
│       ├── trusted_signing_public.pem  # Trusted OTA verification public key
│       └── ota_packages/               # Five synthetic OTA samples
├── student/
│   ├── API_SAMPLE_REQUESTS.http
│   ├── BURP_AND_CURL_QUICK_REFERENCE.md
│   ├── BURP_FIRST_WORKFLOW.md
│   ├── OTA_COMMANDS_QUICK_REFERENCE.md
│   └── STUDENT_LAB_GUIDE.md
├── enable_training_mode.sh             # Starts with vulnerable-mode gate enabled
├── requirements.txt
├── start.sh                            # Creates venv and starts local API
└── README.md
```

## 11. Safety, limitations, and responsible use

- The only authorised target is your own local instance at `127.0.0.1:8000` (or the alternate localhost port you selected).
- Do not test the techniques against real OEM applications, public APIs, customer accounts, or vehicles.
- Do not expose the vulnerable profile to a LAN, public IP, or the internet.
- The vehicle is a software-only digital twin. No CAN bus, ECU, telematics hardware, or physical vehicle is connected.
- OTA packages are synthetic offline samples. Never flash them to a real ECU.
- Do not submit passwords, bearer tokens, or other secrets in screenshots or reports.
- The lab's simplified controls and policies are for teaching concepts; they are not a complete production security architecture.

**The central lesson:** a connected-vehicle API must authenticate the user, authorize access to the specific vehicle and action, and independently validate the integrity and policy suitability of every software update.

---

** ARC — AutoSec Research Collective **

