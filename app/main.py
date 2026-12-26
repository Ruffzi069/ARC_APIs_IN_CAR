from __future__ import annotations

import hashlib
import json
import os
import secrets
import time
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from threading import Lock
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

BASE_DIR = Path(__file__).resolve().parent.parent
APP_DIR = Path(__file__).resolve().parent
DATA_DIR = APP_DIR / "data"
PACKAGE_DIR = DATA_DIR / "ota_packages"
STATIC_DIR = APP_DIR / "static"
PUBLIC_KEY_PATH = DATA_DIR / "trusted_signing_public.pem"

app = FastAPI(
    title="ARC Connected Vehicle Security Lab",
    version="1.1.0",
    description="Local-only teaching environment for connected-vehicle API authorization and OTA integrity exercises.",
)
app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

# Deliberately synthetic identities and records. These credentials are for this local lab only.
USERS: dict[str, dict[str, str]] = {
    "ABCD123": {"user_id": "user_A", "name": "User A", "role": "owner", "vehicle_id": "veh_A"},
    "BCDE123": {"user_id": "user_B", "name": "User B", "role": "owner", "vehicle_id": "veh_B"},
    "FLEET456": {"user_id": "fleet_admin", "name": "Fleet Admin", "role": "fleet_admin", "vehicle_id": "veh_A"},
}

VEHICLES: dict[str, dict[str, Any]] = {
    "veh_A": {
        "vehicle_id": "veh_A", "display_name": "ARC Test Vehicle A", "owner_id": "user_A",
        "model": "Training Sedan A", "status": "parked", "locked": True,
        "battery_percent": 86, "range_km": 412, "location": "Training Lot · Bay 01",
        "odometer_km": 12840, "last_seen": "just now", "climate": "off", "lights": "off",
        "command_history": [],
    },
    "veh_B": {
        "vehicle_id": "veh_B", "display_name": "ARC Test Vehicle B", "owner_id": "user_B",
        "model": "Training SUV B", "status": "parked", "locked": True,
        "battery_percent": 73, "range_km": 338, "location": "Training Lot · Bay 02",
        "odometer_km": 23105, "last_seen": "just now", "climate": "off", "lights": "off",
        "command_history": [],
    },
}

STATE_LOCK = Lock()
LAB_PROFILE = "secure"
VULNERABLE_MODE_ENABLED = os.getenv("ARC_ENABLE_VULNERABLE_MODE", "0").lower() in {"1", "true", "yes"}
# One-hour opaque bearer sessions issued by the local training login endpoint.
SESSION_TTL_SECONDS = 3600
SESSION_TOKENS: dict[str, dict[str, Any]] = {}
PASSWORD_SALT = b"ARC-Day6-Training-Salt-v1"
LOGIN_ACCOUNTS: dict[str, dict[str, str]] = {
    "owner_a": {"password_hash": "024a7766fdebc031a2a46d3afe2b2c214cead56e1076f041ead8053c54c1ec11", "token_identity": "user_A"},
    "owner_b": {"password_hash": "84bf894912518d1f6b811ff43149997b47a8c01874e28c430d8295c1fa184bcf", "token_identity": "user_B"},
    "fleet_admin": {"password_hash": "91e940cbd7a77b0794bab40df0d18f51a70d7c5a51de0ac902351e25ed714075", "token_identity": "fleet_admin"},
}
IDENTITIES_BY_ID = {value["user_id"]: value for value in USERS.values()}
AUDIT_EVENTS: list[dict[str, Any]] = []
MAX_AUDIT_EVENTS = 250
CURRENT_ECU_VERSION = "1.0.0"
OTA_TARGET_ECU = "TCU"


class LoginRequest(BaseModel):
    username: str = Field(min_length=2, max_length=40)
    password: str = Field(min_length=8, max_length=128)


class CommandRequest(BaseModel):
    command: str = Field(min_length=2, max_length=40)


class ProfileRequest(BaseModel):
    profile: str


class VerifyRequest(BaseModel):
    package_id: str


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def audit(event: str, *, user_id: str = "anonymous", vehicle_id: str | None = None,
          outcome: str = "info", detail: str = "") -> None:
    record = {
        "timestamp": utc_now(), "event": event, "user_id": user_id,
        "vehicle_id": vehicle_id, "outcome": outcome, "detail": detail,
    }
    AUDIT_EVENTS.append(record)
    if len(AUDIT_EVENTS) > MAX_AUDIT_EVENTS:
        del AUDIT_EVENTS[:-MAX_AUDIT_EVENTS]


def get_identity(authorization: str | None = Header(default=None)) -> dict[str, str]:
    if not authorization or not authorization.lower().startswith("bearer "):
        audit("authentication", outcome="denied", detail="Missing bearer token")
        raise HTTPException(status_code=401, detail="Authentication required", headers={"WWW-Authenticate": "Bearer"})
    token = authorization.split(" ", 1)[1].strip()
    session = SESSION_TOKENS.get(token)
    if not session:
        audit("authentication", outcome="denied", detail="Invalid training session")
        raise HTTPException(status_code=401, detail="Invalid or expired training session", headers={"WWW-Authenticate": "Bearer"})
    if session["expires_at"] <= time.time():
        SESSION_TOKENS.pop(token, None)
        audit("authentication", outcome="denied", detail="Expired bearer session")
        raise HTTPException(status_code=401, detail="Session expired; sign in again", headers={"WWW-Authenticate": "Bearer"})
    return session["identity"]


def vehicle_for_user(vehicle_id: str, identity: dict[str, str], action: str) -> dict[str, Any]:
    vehicle = VEHICLES.get(vehicle_id)
    if vehicle is None:
        raise HTTPException(status_code=404, detail="Vehicle not found")

    owns_vehicle = vehicle["owner_id"] == identity["user_id"]
    is_fleet_admin = identity["role"] == "fleet_admin"
    if not (owns_vehicle or is_fleet_admin):
        if LAB_PROFILE == "vulnerable":
            audit("BOLA", user_id=identity["user_id"], vehicle_id=vehicle_id,
                  outcome="vulnerable_access", detail=f"Cross-owner {action} allowed by training profile")
            return vehicle
        audit("BOLA", user_id=identity["user_id"], vehicle_id=vehicle_id,
              outcome="blocked", detail=f"Cross-owner {action} denied by object-level policy")
        raise HTTPException(status_code=403, detail="Forbidden: this account is not authorised for this vehicle")
    return vehicle


def safe_vehicle_view(vehicle: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in vehicle.items() if k != "command_history"}


@app.get("/", include_in_schema=False)
def index() -> FileResponse:
    return FileResponse(STATIC_DIR / "index.html")


@app.get("/api/health")
def health() -> dict[str, Any]:
    return {
        "app": "ARC Connected Vehicle Security Lab", "version": "1.1.0",
        "status": "online", "profile": LAB_PROFILE,
        "vulnerable_mode_enabled": VULNERABLE_MODE_ENABLED,
        "ota_verifier": PUBLIC_KEY_PATH.exists(), "bind_recommendation": "127.0.0.1",
        "mode": "local-training-only",
    }


@app.get("/api/lab/profile")
def get_profile() -> dict[str, Any]:
    return {"profile": LAB_PROFILE, "vulnerable_mode_enabled": VULNERABLE_MODE_ENABLED,
            "warning": "Vulnerable mode is an intentional, local training configuration."}


@app.post("/api/lab/profile")
def set_profile(payload: ProfileRequest) -> dict[str, Any]:
    global LAB_PROFILE
    requested = payload.profile.lower().strip()
    if requested not in {"secure", "vulnerable"}:
        raise HTTPException(status_code=400, detail="Profile must be 'secure' or 'vulnerable'")
    if requested == "vulnerable" and not VULNERABLE_MODE_ENABLED:
        raise HTTPException(status_code=403, detail="Vulnerable profile is disabled. Restart with ARC_ENABLE_VULNERABLE_MODE=1")
    LAB_PROFILE = requested
    audit("lab_profile_changed", user_id="local_instructor", outcome="warning" if requested == "vulnerable" else "success", detail=f"Profile set to {requested}")
    return {"profile": LAB_PROFILE, "message": f"Lab profile set to {LAB_PROFILE}"}


@app.post("/api/lab/reset")
def reset_lab() -> dict[str, Any]:
    global LAB_PROFILE
    with STATE_LOCK:
        for vehicle_id, vehicle in VEHICLES.items():
            vehicle.update({"status": "parked", "locked": True, "climate": "off", "lights": "off"})
            vehicle["command_history"] = []
    LAB_PROFILE = "secure"
    AUDIT_EVENTS.clear()
    audit("lab_reset", user_id="local_instructor", outcome="success", detail="Vehicle state, profile and evidence reset")
    return {"status": "reset", "profile": LAB_PROFILE}


@app.post("/api/auth/login")
def login(payload: LoginRequest) -> dict[str, Any]:
    username = payload.username.strip().lower()
    account = LOGIN_ACCOUNTS.get(username)
    supplied_hash = hashlib.pbkdf2_hmac("sha256", payload.password.encode("utf-8"), PASSWORD_SALT, 180000).hex()
    if not account or not secrets.compare_digest(supplied_hash, account["password_hash"]):
        audit("login", outcome="denied", detail=f"Invalid credentials for {username[:40]}")
        raise HTTPException(status_code=401, detail="Invalid username or password")
    identity = IDENTITIES_BY_ID[account["token_identity"]]
    token = secrets.token_urlsafe(32)
    expires_at = time.time() + SESSION_TTL_SECONDS
    SESSION_TOKENS[token] = {"identity": identity, "expires_at": expires_at}
    audit("login", user_id=identity["user_id"], outcome="success", detail="Bearer session issued")
    return {
        "access_token": token, "token_type": "bearer", "expires_in": SESSION_TTL_SECONDS,
        "user": {"user_id": identity["user_id"], "name": identity["name"], "role": identity["role"], "assigned_vehicle": identity["vehicle_id"]},
    }


@app.get("/api/auth/session")
def auth_session(identity: dict[str, str] = Depends(get_identity)) -> dict[str, Any]:
    return {"authenticated": True, "user": {"user_id": identity["user_id"], "name": identity["name"], "role": identity["role"], "assigned_vehicle": identity["vehicle_id"]}}


@app.post("/api/auth/logout")
def logout(authorization: str | None = Header(default=None), identity: dict[str, str] = Depends(get_identity)) -> dict[str, str]:
    token = authorization.split(" ", 1)[1].strip() if authorization and " " in authorization else ""
    SESSION_TOKENS.pop(token, None)
    audit("logout", user_id=identity["user_id"], outcome="success", detail="Bearer session revoked")
    return {"status": "logged_out"}


@app.get("/api/users/me")
def me(identity: dict[str, str] = Depends(get_identity)) -> dict[str, Any]:
    audit("identity_read", user_id=identity["user_id"], outcome="success")
    return {"user_id": identity["user_id"], "name": identity["name"], "role": identity["role"], "assigned_vehicle": identity["vehicle_id"]}


@app.get("/api/vehicles")
def list_vehicles(identity: dict[str, str] = Depends(get_identity)) -> dict[str, Any]:
    visible = [safe_vehicle_view(v) for v in VEHICLES.values()
               if v["owner_id"] == identity["user_id"] or identity["role"] == "fleet_admin"]
    audit("vehicle_list", user_id=identity["user_id"], outcome="success", detail=f"{len(visible)} vehicle(s) returned")
    return {"count": len(visible), "vehicles": visible}


@app.get("/api/vehicles/{vehicle_id}")
def get_vehicle(vehicle_id: str, identity: dict[str, str] = Depends(get_identity)) -> dict[str, Any]:
    vehicle = vehicle_for_user(vehicle_id, identity, "read")
    audit("vehicle_read", user_id=identity["user_id"], vehicle_id=vehicle_id, outcome="success")
    return safe_vehicle_view(vehicle)


ALLOWED_COMMANDS = {"lock", "unlock", "horn", "lights_on", "lights_off", "climate_on", "climate_off"}


@app.post("/api/vehicles/{vehicle_id}/commands")
def vehicle_command(vehicle_id: str, payload: CommandRequest,
                    identity: dict[str, str] = Depends(get_identity)) -> dict[str, Any]:
    command = payload.command.lower().strip()
    if command not in ALLOWED_COMMANDS:
        raise HTTPException(status_code=422, detail=f"Unsupported command. Allowed: {', '.join(sorted(ALLOWED_COMMANDS))}")
    vehicle = vehicle_for_user(vehicle_id, identity, f"command:{command}")
    with STATE_LOCK:
        if command == "lock":
            vehicle["locked"] = True
        elif command == "unlock":
            vehicle["locked"] = False
        elif command == "lights_on":
            vehicle["lights"] = "on"
        elif command == "lights_off":
            vehicle["lights"] = "off"
        elif command == "climate_on":
            vehicle["climate"] = "on"
        elif command == "climate_off":
            vehicle["climate"] = "off"
        history_item = {"timestamp": utc_now(), "command": command, "issued_by": identity["user_id"]}
        vehicle["command_history"].append(history_item)
    audit("vehicle_command", user_id=identity["user_id"], vehicle_id=vehicle_id, outcome="success", detail=command)
    return {"status": "accepted", "vehicle": safe_vehicle_view(vehicle), "command": command}


@app.get("/api/evidence/events")
def evidence_events(identity: dict[str, str] = Depends(get_identity)) -> dict[str, Any]:
    return {"count": len(AUDIT_EVENTS), "events": list(reversed(AUDIT_EVENTS))}


def _load_package(package_id: str) -> tuple[dict[str, Any], bytes, bytes]:
    if not package_id.replace("-", "").replace("_", "").isalnum():
        raise HTTPException(status_code=400, detail="Invalid package identifier")
    path = PACKAGE_DIR / f"{package_id}.arcota"
    if not path.exists():
        raise HTTPException(status_code=404, detail="OTA package not found")
    try:
        with zipfile.ZipFile(path) as archive:
            names = set(archive.namelist())
            if not {"manifest.json", "firmware.bin", "signature.sig"}.issubset(names):
                raise ValueError("Required package entries are missing")
            manifest_bytes = archive.read("manifest.json")
            manifest = json.loads(manifest_bytes.decode("utf-8"))
            firmware = archive.read("firmware.bin")
            signature = archive.read("signature.sig")
        return manifest, firmware, signature
    except (zipfile.BadZipFile, ValueError, json.JSONDecodeError, UnicodeDecodeError, KeyError) as exc:
        raise HTTPException(status_code=422, detail=f"Invalid OTA package: {exc}") from exc


def verify_package(package_id: str) -> dict[str, Any]:
    manifest, firmware, signature = _load_package(package_id)
    manifest_bytes = json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode("utf-8")
    signature_valid = False
    signer = "trusted ARC training key"
    try:
        public_key = serialization.load_pem_public_key(PUBLIC_KEY_PATH.read_bytes())
        public_key.verify(signature, manifest_bytes, padding.PKCS1v15(), hashes.SHA256())
        signature_valid = True
    except InvalidSignature:
        signature_valid = False
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Verifier error: {exc}") from exc

    actual_hash = hashlib.sha256(firmware).hexdigest()
    expected_hash = str(manifest.get("firmware_sha256", ""))
    payload_hash_valid = actual_hash == expected_hash
    target = str(manifest.get("target_ecu", "UNKNOWN"))
    version = str(manifest.get("version", "0.0.0"))
    target_valid = target == OTA_TARGET_ECU
    version_valid = _version_tuple(version) >= _version_tuple(CURRENT_ECU_VERSION)
    checks = [
        {"name": "Digital signature", "passed": signature_valid, "detail": "Manifest signature matches the trusted training public key" if signature_valid else "Signature is invalid or not signed by the trusted training key"},
        {"name": "Firmware integrity", "passed": payload_hash_valid, "detail": "Firmware SHA-256 matches the signed manifest" if payload_hash_valid else "Firmware bytes do not match the signed SHA-256 digest"},
        {"name": "Target compatibility", "passed": target_valid, "detail": f"Target {target} is compatible" if target_valid else f"Package targets {target}; this lab expects {OTA_TARGET_ECU}"},
        {"name": "Anti-rollback policy", "passed": version_valid, "detail": f"Version {version} is not older than installed {CURRENT_ECU_VERSION}" if version_valid else f"Version {version} is older than installed {CURRENT_ECU_VERSION}"},
    ]
    accepted = all(item["passed"] for item in checks)
    result = {
        "package_id": package_id, "accepted": accepted,
        "decision": "ACCEPT" if accepted else "REJECT",
        "manifest": manifest, "checks": checks,
        "actual_sha256": actual_hash, "expected_sha256": expected_hash,
        "signer": signer if signature_valid else "untrusted / unverifiable signer",
        "installed_target": OTA_TARGET_ECU, "installed_version": CURRENT_ECU_VERSION,
        "training_only": True,
    }
    audit("ota_verification", user_id="ota_lab", outcome="accepted" if accepted else "rejected", detail=f"{package_id}: {result['decision']}")
    return result


def _version_tuple(value: str) -> tuple[int, ...]:
    try:
        return tuple(int(part) for part in value.split("."))
    except ValueError:
        return (0,)


@app.get("/api/ota/packages")
def ota_packages(identity: dict[str, str] = Depends(get_identity)) -> dict[str, Any]:
    items = []
    for path in sorted(PACKAGE_DIR.glob("*.arcota")):
        try:
            manifest, _, _ = _load_package(path.stem)
            items.append({"package_id": path.stem, "target_ecu": manifest.get("target_ecu"), "version": manifest.get("version"), "description": manifest.get("description", "Training package")})
        except HTTPException:
            continue
    return {"count": len(items), "packages": items}


@app.get("/api/ota/packages/{package_id}/download")
def download_package(package_id: str, identity: dict[str, str] = Depends(get_identity)) -> FileResponse:
    if not package_id.replace("-", "").replace("_", "").isalnum():
        raise HTTPException(status_code=400, detail="Invalid package identifier")
    path = PACKAGE_DIR / f"{package_id}.arcota"
    if not path.exists():
        raise HTTPException(status_code=404, detail="OTA package not found")
    return FileResponse(path, filename=path.name, media_type="application/zip")


@app.post("/api/ota/verify")
def ota_verify(payload: VerifyRequest, identity: dict[str, str] = Depends(get_identity)) -> dict[str, Any]:
    return verify_package(payload.package_id)


@app.get("/api/ota/public-key")
def ota_public_key() -> FileResponse:
    if not PUBLIC_KEY_PATH.exists():
        raise HTTPException(status_code=503, detail="Trusted public key is not installed")
    return FileResponse(PUBLIC_KEY_PATH, filename="arc_ota_trusted_public.pem", media_type="application/x-pem-file")


@app.get("/api/docs/quickstart")
def quickstart() -> dict[str, Any]:
    return {
        "demo_accounts": [
            {"user": "User A", "username": "owner_a", "password": "ArcLab-OwnerA-26!", "vehicle": "veh_A"},
            {"user": "User B", "username": "owner_b", "password": "ArcLab-OwnerB-26!", "vehicle": "veh_B"},
            {"user": "Fleet Admin", "username": "fleet_admin", "password": "ArcLab-Fleet-26!", "vehicle": "fleet access"},
        ],
        "sample_requests": [
            {"method": "GET", "path": "/api/vehicles/veh_A", "token": "<ACCESS_TOKEN_FROM_LOGIN>"},
            {"method": "GET", "path": "/api/vehicles/veh_B", "token": "<ACCESS_TOKEN_FROM_LOGIN>"},
            {"method": "POST", "path": "/api/vehicles/veh_B/commands", "token": "<ACCESS_TOKEN_FROM_LOGIN>", "body": {"command": "unlock"}},
        ],
        "note": "Synthetic credentials; use only against this local lab.",
    }


if __name__ == "__main__":
    import uvicorn
    uvicorn.run("app.main:app", host="127.0.0.1", port=8000, reload=False)
