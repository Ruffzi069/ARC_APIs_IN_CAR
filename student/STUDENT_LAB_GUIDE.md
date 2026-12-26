# Student Lab Guide — ARC Connected Vehicle Security Lab v1.1

## Mission

Assess a synthetic connected-vehicle platform using real HTTP API requests and Burp Suite Community. You will sign in, inspect browser-generated API traffic, replay requests in Repeater, test object-level authorization, observe a remote command update the virtual vehicle, and inspect OTA verification calls.

All accounts, vehicles, tokens, packages and data are synthetic. The only authorised target is `http://127.0.0.1:8000`. Do not test OEM systems or public APIs.

## 1. Start the lab

```bash
./start.sh
```

Open `http://127.0.0.1:8000` in Burp Suite's built-in browser. The application is a local FastAPI server. The browser makes actual HTTP requests to its API routes.

Interactive API schema: `http://127.0.0.1:8000/docs`

## 2. Training accounts

| Account | Username | Password | Assigned vehicle |
|---|---|---|---|
| User A | `owner_a` | `ArcLab-OwnerA-26!` | `veh_A` |
| User B | `owner_b` | `ArcLab-OwnerB-26!` | `veh_B` |
| Fleet Admin | `fleet_admin` | `ArcLab-Fleet-26!` | Fleet role |

These are disposable workshop credentials. Do not reuse them anywhere else. After login, the API issues a random bearer token that expires after one hour or when the user signs out.

## 3. Configure Burp Suite

1. Start Burp Suite Community Edition.
2. Select **Proxy → Intercept** and confirm the local proxy listener is running (normally `127.0.0.1:8080`).
3. Click **Open browser** from Burp. This browser is preconfigured to send traffic through Burp.
4. Browse to `http://127.0.0.1:8000`.
5. Keep Burp's **Intercept** OFF while the page initially loads. Review the initial requests in **Proxy → HTTP history**.
6. Turn **Intercept ON** before signing in or clicking a vehicle control.

If you use a separate browser, configure its proxy explicitly to `127.0.0.1:8080`. For this lab, proxy only the local training host.

## 4. Exercise A — Observe the login API

1. Choose User A on the login page.
2. Turn Intercept ON and click **Sign in**.
3. Inspect the request in Burp. It should be:

```http
POST /api/auth/login HTTP/1.1
Host: 127.0.0.1:8000
Content-Type: application/json

{
  "username": "owner_a",
  "password": "ArcLab-OwnerA-26!"
}
```

4. Forward the request. Inspect the response. It contains an `access_token`, `token_type` and expiry. Treat the token as a secret even though it is training-only.
5. In HTTP history, inspect subsequent requests. Authenticated API calls should contain `Authorization: Bearer <issued-token>`.

Try a missing or incorrect password by signing out and replaying a login request in Repeater. Expected result: `401 Unauthorized`.

## 5. Exercise B — Intercept a normal vehicle action

1. Sign in as User A.
2. Open **Vehicle Twin**.
3. Turn Burp Intercept ON.
4. Click **Unlock**.
5. Forward the request and inspect it in HTTP history. The request is a real API call, similar to:

```http
POST /api/vehicles/veh_A/commands HTTP/1.1
Host: 127.0.0.1:8000
Authorization: Bearer <USER_A_TOKEN>
Content-Type: application/json

{"command":"unlock"}
```

6. Confirm a `200 OK` response and that Vehicle A changes to UNLOCKED in the twin.

## 6. Exercise C — BOLA / IDOR in Repeater

1. In Burp **Proxy → HTTP history**, find the successful User A vehicle command or vehicle-read request.
2. Right-click it and select **Send to Repeater**.
3. Keep User A's bearer token unchanged.
4. Change only the object identifier from `veh_A` to `veh_B`.
5. Click **Send**.

Example read request:

```http
GET /api/vehicles/veh_B HTTP/1.1
Host: 127.0.0.1:8000
Authorization: Bearer <USER_A_TOKEN>
```

Secure profile expected result: `403 Forbidden`. This demonstrates that authentication does not automatically grant access to every vehicle.

For the instructor-led vulnerable comparison, the instructor starts the lab with `./enable_training_mode.sh` and enables the vulnerable profile in the application. Repeat the same request. In vulnerable mode the cross-owner read or command is deliberately allowed (`200 OK`). For the command test, confirm that Vehicle B's state changes in the twin after refreshing it.

Do not enable vulnerable mode on a network-accessible or public host.

## 7. Exercise D — OTA API traffic and package verification

1. Open **OTA Integrity**.
2. Turn Burp Intercept ON and select/download a package.
3. Inspect the authenticated `GET /api/ota/packages` and `GET /api/ota/packages/{id}/download` requests in HTTP history.
4. Click **Verify selected package** and inspect `POST /api/ota/verify`.
5. Send the verification request to Repeater and compare package identifiers.

The five package outcomes are:

| Package | Expected result | Reason |
|---|---|---|
| `valid-update` | ACCEPT | Trusted signature, intact payload, TCU target and permitted version |
| `tampered-update` | REJECT | Firmware digest mismatch |
| `wrong-target` | REJECT | Signed for a different ECU |
| `downgrade-update` | REJECT | Older than installed version |
| `untrusted-signer` | REJECT | Signature not trusted |

The OTA packages are synthetic offline samples. Do not flash them to hardware.

## 8. Evidence and report

Open **Evidence & Audit** and export the JSON activity log. Your report should include:

1. Account used and lab profile.
2. Endpoint, HTTP method and test objective.
3. Sanitised Burp request and response.
4. Expected versus observed status and behaviour.
5. Whether the virtual vehicle state changed.
6. OTA package ID and verification checks.
7. Finding, impact, remediation and limitations.

Redact bearer tokens and passwords from screenshots and reports.

## Safety and scope

This is a self-hosted training API, not an OEM cloud service or production vehicle system. Use Burp only against `127.0.0.1:8000`. The vulnerable profile intentionally weakens only the local BOLA object-authorization check.
