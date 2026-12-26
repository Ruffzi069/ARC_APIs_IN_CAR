# API Testing Quick Reference

Base URL: `http://127.0.0.1:8000`

## Training identities

- User A: `ABCD123` → `veh_A`
- User B: `BCDE123` → `veh_B`
- Fleet Admin: `FLEET456` → fleet-wide lab access

## Authentication checks

Missing token (expected 401):

```bash
curl -i http://127.0.0.1:8000/api/users/me
```

Invalid token (expected 401):

```bash
curl -i -H 'Authorization: Bearer INVALIDTOKEN' \
  http://127.0.0.1:8000/api/users/me
```

Valid User A identity (expected 200):

```bash
curl -i -H 'Authorization: Bearer ABCD123' \
  http://127.0.0.1:8000/api/users/me
```

## BOLA / IDOR object-level authorization

Own vehicle (expected 200):

```bash
curl -i -H 'Authorization: Bearer ABCD123' \
  http://127.0.0.1:8000/api/vehicles/veh_A
```

Other owner's vehicle (secure expected 403; vulnerable expected 200):

```bash
curl -i -H 'Authorization: Bearer ABCD123' \
  http://127.0.0.1:8000/api/vehicles/veh_B
```

## Remote command authorization

User A's own vehicle (expected 200):

```bash
curl -i -X POST \
  -H 'Authorization: Bearer ABCD123' \
  -H 'Content-Type: application/json' \
  -d '{"command":"unlock"}' \
  http://127.0.0.1:8000/api/vehicles/veh_A/commands
```

User A attempts to unlock User B's vehicle (secure expected 403; vulnerable expected 200):

```bash
curl -i -X POST \
  -H 'Authorization: Bearer ABCD123' \
  -H 'Content-Type: application/json' \
  -d '{"command":"unlock"}' \
  http://127.0.0.1:8000/api/vehicles/veh_B/commands
```

## OTA checks

```bash
curl -s http://127.0.0.1:8000/api/ota/packages | python -m json.tool
```

```bash
curl -s -X POST \
  -H 'Content-Type: application/json' \
  -d '{"package_id":"tampered-update"}' \
  http://127.0.0.1:8000/api/ota/verify | python -m json.tool
```

## Burp workflow

1. Open Burp Suite Community and launch its dedicated browser.
2. Browse to `http://127.0.0.1:8000`.
3. In the lab, navigate to API Security and send a request.
4. Inspect Proxy → HTTP history.
5. Send the own-vehicle request to Repeater.
6. Retain User A's bearer token and change only `veh_A` to `veh_B`.
7. Compare secure and vulnerable profile outcomes.

Keep testing to this local training host only.
