# Burp-First Workflow — ARC Connected Vehicle API Lab

## Target

`http://127.0.0.1:8000` only. This is the locally hosted training API.

## Configure Burp

1. Start Burp Suite Community Edition.
2. Use **Proxy → Open browser**.
3. Browse to `http://127.0.0.1:8000`.
4. Keep Intercept OFF while the initial page loads. Use HTTP history to review requests.
5. Turn Intercept ON when you are ready to perform an action.

## Capture login

Choose User A and sign in. Intercept:

`POST /api/auth/login`

The JSON request includes the synthetic username and password. The response includes a random bearer token. Subsequent API calls include that token in `Authorization: Bearer ...`. Redact it in submitted evidence.

## Capture a vehicle command

In the Vehicle Twin, click Unlock. Intercept:

`POST /api/vehicles/veh_A/commands`

with body:

```json
{"command":"unlock"}
```

Forward the request. Confirm the lock state changes in the browser.

## Test BOLA in Repeater

1. Find the request in **Proxy → HTTP history**.
2. Right-click → **Send to Repeater**.
3. In Repeater, preserve User A's bearer token.
4. Change the path object ID from `veh_A` to `veh_B`.
5. Send and compare the response.

Secure profile: `403 Forbidden`. Instructor-enabled vulnerable profile: `200 OK` for this synthetic lab. The same operation can be tested with the `unlock` command endpoint.

## Capture OTA requests

Use the OTA Integrity page. Intercept the package list, package download and verification request. The verification request is:

`POST /api/ota/verify`

with a JSON package identifier. Send it to Repeater to compare the valid and negative training packages.

## Notes

- All requests are actual HTTP traffic to a working FastAPI application.
- The backend makes the authorization and OTA decisions; Burp is the interception and replay tool.
- The UI is only a client. Do not confuse hiding a control in the browser with server-side authorization.
- Never use these instructions against real OEM APIs or systems without written authorization.
