#!/usr/bin/env python3
"""
Wifi File Share - Zero-dependency personal Wi-Fi file sharing server.
Works on any mobile or PC browser without installing any app.
Compatible with Python 3.9+ (including Python 3.13+).
"""

from __future__ import annotations

import argparse
import datetime
import hashlib
import hmac
import html
import ipaddress
import json
import mimetypes
import os
import posixpath
import secrets
import shutil
import socket
import ssl
import sys
import tempfile
import threading
import time
import urllib.parse
import uuid
import zipfile
from http import HTTPStatus
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

try:
    from app.qr_svg import make_qr_svg, make_qr_terminal
except ImportError:
    make_qr_svg = None
    make_qr_terminal = None

BASE_DIR = Path(__file__).resolve().parent
DEFAULT_SHARE_DIR = BASE_DIR / "shared_files"
NOTES_FILE = BASE_DIR / ".shared_notes.json"
CONFIG_FILE = BASE_DIR / "config.json"
PID_FILE = BASE_DIR / ".wifishare.pid"
CERTS_DIR = BASE_DIR / ".certs"
DIRECT_TEMP_DIR = BASE_DIR / ".direct_temp"
CHUNK_SIZE = 1024 * 1024  # 1 MB streaming chunks


DEFAULT_CONFIG = {
    "port": 8000,
    "dir": "shared_files",
    "pin": "",
    "https": True,
    "clear_on_start": False,
    "min_free_mb": 100,
}


def restrict_key_permissions(path: Path):
    """Restrict private key file permissions to owner-only (0600)."""
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def load_config() -> dict:
    """Load config.json, creating it with defaults if missing."""
    if not CONFIG_FILE.exists():
        try:
            CONFIG_FILE.write_text(json.dumps(DEFAULT_CONFIG, indent=2), encoding="utf-8")
        except OSError:
            pass
        return dict(DEFAULT_CONFIG)
    try:
        loaded = json.loads(CONFIG_FILE.read_text(encoding="utf-8"))
        if isinstance(loaded, dict):
            merged = dict(DEFAULT_CONFIG)
            merged.update(loaded)
            return merged
    except (OSError, json.JSONDecodeError):
        pass
    return dict(DEFAULT_CONFIG)


def ensure_local_ca_and_cert(ips: list[str]) -> tuple[Path, Path, Path]:
    """
    Create or reuse a local Root CA (.certs/ca.pem) and a server certificate
    signed by it (.certs/cert.pem, .certs/key.pem). Automatically regenerates
    the server cert if the PC's local Wi-Fi IPs changed.
    """
    ca_cert_path = CERTS_DIR / "ca.pem"
    ca_key_path = CERTS_DIR / "ca.key"
    cert_path = CERTS_DIR / "cert.pem"
    key_path = CERTS_DIR / "key.pem"
    ips_meta_path = CERTS_DIR / "ips.json"

    try:
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import rsa
        from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
    except ImportError as exc:
        raise RuntimeError(
            "HTTPS mode requires the 'cryptography' package. "
            "Install it with: pip install cryptography"
        ) from exc

    CERTS_DIR.mkdir(parents=True, exist_ok=True)
    now = datetime.datetime.now(datetime.timezone.utc)

    # 1. Load or create the local Root CA
    if ca_cert_path.exists() and ca_key_path.exists():
        ca_cert = x509.load_pem_x509_certificate(ca_cert_path.read_bytes())
        ca_key = serialization.load_pem_private_key(ca_key_path.read_bytes(), password=None)
        restrict_key_permissions(ca_key_path)
    else:
        ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        ca_name = x509.Name([
            x509.NameAttribute(NameOID.COMMON_NAME, "WiFiShare Local Root CA"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "WiFiShare Personal"),
        ])
        permitted_subtrees = [
            x509.DNSName("localhost"),
            x509.IPAddress(ipaddress.IPv4Network("10.0.0.0/8")),
            x509.IPAddress(ipaddress.IPv4Network("172.16.0.0/12")),
            x509.IPAddress(ipaddress.IPv4Network("192.168.0.0/16")),
            x509.IPAddress(ipaddress.IPv4Network("127.0.0.0/8")),
            x509.IPAddress(ipaddress.IPv6Network("fc00::/7")),
            x509.IPAddress(ipaddress.IPv6Network("::1/128")),
        ]
        ca_cert = (
            x509.CertificateBuilder()
            .subject_name(ca_name)
            .issuer_name(ca_name)
            .public_key(ca_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=3650))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .add_extension(
                x509.NameConstraints(permitted_subtrees=permitted_subtrees, excluded_subtrees=None),
                critical=True,
            )
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True,
                    key_cert_sign=True,
                    crl_sign=True,
                    content_commitment=False,
                    key_encipherment=False,
                    data_encipherment=False,
                    key_agreement=False,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=True,
            )
            .sign(ca_key, hashes.SHA256())
        )
        ca_key_path.write_bytes(
            ca_key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.TraditionalOpenSSL,
                encryption_algorithm=serialization.NoEncryption(),
            )
        )
        restrict_key_permissions(ca_key_path)
        ca_cert_path.write_bytes(ca_cert.public_bytes(serialization.Encoding.PEM))

    # 2. Check if server cert already exists for the current IP set and is not near expiry
    current_ips = sorted(set(ips))
    cert_valid = False
    if ips_meta_path.exists() and cert_path.exists() and key_path.exists():
        try:
            ips_match = json.loads(ips_meta_path.read_text(encoding="utf-8")) == current_ips
            if ips_match:
                existing_cert = x509.load_pem_x509_certificate(cert_path.read_bytes())
                not_after = getattr(existing_cert, "not_valid_after_utc", None)
                if not_after is None:
                    not_after = existing_cert.not_valid_after.replace(tzinfo=datetime.timezone.utc)
                cert_valid = (not_after - now) > datetime.timedelta(days=30)
                restrict_key_permissions(key_path)
        except (OSError, json.JSONDecodeError, ValueError):
            cert_valid = False
    if cert_valid:
        return ca_cert_path, cert_path, key_path

    # 3. Generate server cert signed by our Root CA
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, current_ips[0] if current_ips else "localhost"),
    ])
    alt_names: list[x509.GeneralName] = [
        x509.DNSName("localhost"),
        x509.IPAddress(ipaddress.IPv4Address("127.0.0.1")),
    ]
    for ip in current_ips:
        try:
            addr = ipaddress.ip_address(ip)
            if x509.IPAddress(addr) not in alt_names:
                alt_names.append(x509.IPAddress(addr))
        except ValueError:
            pass

    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(ca_cert.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=825))
        .add_extension(x509.SubjectAlternativeName(alt_names), critical=False)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]),
            critical=False,
        )
        .sign(ca_key, hashes.SHA256())
    )

    key_path.write_bytes(
        key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )
    restrict_key_permissions(key_path)
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    ips_meta_path.write_text(json.dumps(current_ips), encoding="utf-8")
    return ca_cert_path, cert_path, key_path


def get_local_ips():
    """Detect local LAN IPv4 addresses."""
    ips = []
    # Primary outbound interface IP (usually Wi-Fi/Ethernet)
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("8.8.8.8", 80))
            primary = s.getsockname()[0]
            if primary and not primary.startswith("127."):
                ips.append(primary)
    except OSError:
        pass

    # Fallback: enumerate host addresses
    try:
        hostname = socket.gethostname()
        for info in socket.getaddrinfo(hostname, None, socket.AF_INET):
            ip = info[4][0]
            if ip and not ip.startswith("127.") and ip not in ips:
                ips.append(ip)
    except OSError:
        pass

    if not ips:
        ips.append("127.0.0.1")
    return ips


def format_size(num_bytes: int) -> str:
    size = float(num_bytes)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if size < 1024.0 or unit == "TB":
            return f"{int(size)} {unit}" if unit == "B" else f"{size:.1f} {unit}"
        size /= 1024.0
    return f"{size:.1f} TB"


def sanitize_filename(name: str) -> str:
    name = name.replace("\\", "/").split("/")[-1].strip()
    # Remove Windows-forbidden characters
    forbidden = '<>:"/\\|?*'
    cleaned = "".join("_" if ch in forbidden or ord(ch) < 32 else ch for ch in name)
    cleaned = cleaned.strip(". ")
    if not cleaned or cleaned in (".", ".."):
        return "unnamed_file"
    return cleaned


def resolve_safe_path(root: Path, rel_path: str) -> Path | None:
    """Resolve rel_path strictly inside root to prevent path traversal."""
    root_resolved = root.resolve()
    rel_clean = urllib.parse.unquote(rel_path or "").replace("\\", "/")
    rel_clean = posixpath.normpath("/" + rel_clean).lstrip("/")
    target = (root_resolved / rel_clean).resolve()
    try:
        target.relative_to(root_resolved)
    except ValueError:
        return None
    return target


def unique_target_path(directory: Path, filename: str) -> Path:
    candidate = directory / filename
    if not candidate.exists():
        return candidate
    stem = candidate.stem
    suffix = candidate.suffix
    counter = 1
    while True:
        new_candidate = directory / f"{stem} ({counter}){suffix}"
        if not new_candidate.exists():
            return new_candidate
        counter += 1


class NotesStore:
    def __init__(self, path: Path):
        self.path = path
        self.lock = threading.Lock()
        self.notes = []
        self._load()

    def _load(self):
        if self.path.exists():
            try:
                data = json.loads(self.path.read_text(encoding="utf-8"))
                if isinstance(data, list):
                    self.notes = data
            except (OSError, json.JSONDecodeError):
                self.notes = []

    def _save(self):
        try:
            self.path.write_text(json.dumps(self.notes, indent=2), encoding="utf-8")
        except OSError:
            pass

    def list(self):
        with self.lock:
            return list(self.notes)

    def add(self, text: str):
        text = text.strip()
        if not text:
            return None
        entry = {
            "id": str(int(time.time() * 1000)),
            "text": text[:20000],
            "created": time.strftime("%Y-%m-%d %H:%M:%S"),
        }
        with self.lock:
            self.notes.insert(0, entry)
            self.notes = self.notes[:50]
            self._save()
        return entry

    def delete(self, note_id: str) -> bool:
        with self.lock:
            before = len(self.notes)
            self.notes = [n for n in self.notes if n.get("id") != note_id]
            changed = len(self.notes) != before
            if changed:
                self._save()
            return changed


class PinRateLimiter:
    """Per-IP exponential backoff rate limiter for wrong PIN attempts."""

    def __init__(self):
        self.lock = threading.Lock()
        self.records: dict[str, dict] = {}

    def check_allowed(self, ip: str) -> int:
        """Return 0 if allowed, or remaining lockout seconds if blocked."""
        now = time.time()
        with self.lock:
            rec = self.records.get(ip)
            if not rec:
                return 0
            until = rec.get("locked_until", 0.0)
            if now < until:
                return max(1, int(until - now + 0.999))
            return 0

    def record_failure(self, ip: str) -> int:
        """Record a failed attempt; return lockout seconds if now locked."""
        now = time.time()
        with self.lock:
            rec = self.records.setdefault(ip, {"fails": 0, "locked_until": 0.0})
            rec["fails"] += 1
            fails = rec["fails"]
            if fails < 5:
                return 0
            backoff = min(300, 5 * (2 ** (fails - 5)))
            rec["locked_until"] = now + backoff
            return int(backoff)

    def reset(self, ip: str):
        with self.lock:
            self.records.pop(ip, None)


class SessionManager:
    """In-memory per-boot session store using random HttpOnly tokens."""

    def __init__(self):
        self.lock = threading.Lock()
        self.tokens: set[str] = set()

    def create(self) -> str:
        token = secrets.token_urlsafe(32)
        with self.lock:
            self.tokens.add(token)
        return token

    def verify(self, token: str | None) -> bool:
        if not token:
            return False
        with self.lock:
            return any(hmac.compare_digest(token, t) for t in self.tokens)

    def revoke(self, token: str | None):
        if not token:
            return
        with self.lock:
            self.tokens.discard(token)


class DirectTransferManager:
    """Manages online Wi-Fi peers and multi-file direct send offers with accept/decline."""

    PEER_TTL = 12.0
    OFFER_TTL = 900.0  # 15 minutes max temp storage

    def __init__(self, temp_dir: Path):
        self.temp_dir = temp_dir
        self.lock = threading.Lock()
        self.secret = secrets.token_bytes(32)
        self.peers: dict[str, dict] = {}
        self.offers: dict[str, dict] = {}
        self.reset_storage()

    def sign_device_token(self, peer_id: str) -> str:
        safe_id = sanitize_filename(peer_id)[:48]
        sig = hmac.new(self.secret, safe_id.encode("utf-8"), hashlib.sha256).hexdigest()
        return f"{safe_id}.{sig}"

    def verify_device_token(self, token: str | None) -> str | None:
        if not token or "." not in token:
            return None
        peer_id, sig = token.rsplit(".", 1)
        if not peer_id or not sig:
            return None
        expected = hmac.new(self.secret, peer_id.encode("utf-8"), hashlib.sha256).hexdigest()
        if hmac.compare_digest(sig, expected):
            return peer_id
        return None

    def reset_storage(self):
        if self.temp_dir.exists():
            shutil.rmtree(self.temp_dir, ignore_errors=True)
        self.temp_dir.mkdir(parents=True, exist_ok=True)

    def _prune_locked(self, now: float):
        dead_peers = [pid for pid, p in self.peers.items() if now - p["last_seen"] > self.PEER_TTL]
        for pid in dead_peers:
            del self.peers[pid]

        dead_offers = [oid for oid, o in self.offers.items() if now - o["created"] > self.OFFER_TTL]
        for oid in dead_offers:
            self._remove_offer_files(oid)
            del self.offers[oid]

    def _remove_offer_files(self, offer_id: str):
        offer_dir = self.temp_dir / sanitize_filename(offer_id)
        if offer_dir.exists():
            shutil.rmtree(offer_dir, ignore_errors=True)

    def heartbeat(self, peer_id: str, name: str, kind: str, ip: str, token_peer_id: str | None = None) -> tuple[dict, str | None]:
        now = time.time()
        safe_id = sanitize_filename(peer_id)[:48]
        safe_name = (name or "Device").strip()[:40] or "Device"
        safe_kind = "mobile" if kind == "mobile" else "desktop"
        issued_token = None
        with self.lock:
            self._prune_locked(now)
            # If peer_id is already active, require matching signed token; otherwise issue a new one
            if safe_id in self.peers and token_peer_id != safe_id:
                safe_id = f"dev_{secrets.token_hex(6)}"
            if token_peer_id != safe_id:
                issued_token = self.sign_device_token(safe_id)
            self.peers[safe_id] = {
                "id": safe_id,
                "name": safe_name,
                "kind": safe_kind,
                "ip": ip,
                "last_seen": now,
            }
            others = [
                {"id": p["id"], "name": p["name"], "kind": p["kind"], "ip": p["ip"]}
                for pid, p in self.peers.items()
                if pid != safe_id
            ]
            others.sort(key=lambda p: p["name"].lower())

            incoming = []
            sent = []
            received = []
            for o in self.offers.values():
                file_items = [
                    {"name": f.get("rel_path") or f["name"], "size_human": format_size(f["size"])}
                    for f in o["files"]
                ]
                total_human = format_size(sum(f["size"] for f in o["files"]))
                if o["to_id"] == safe_id and o["status"] == "pending":
                    incoming.append({
                        "id": o["id"],
                        "from_id": o["from_id"],
                        "from_name": o["from_name"],
                        "is_folder": o.get("is_folder", False),
                        "folder_name": o.get("folder_name", ""),
                        "total_size": sum(f["size"] for f in o["files"]),
                        "total_size_human": total_human,
                        "files": [
                            {
                                "file_id": f["file_id"],
                                "name": f.get("rel_path") or f["name"],
                                "size": f["size"],
                                "size_human": format_size(f["size"]),
                            }
                            for f in o["files"]
                        ],
                    })
                elif o["to_id"] == safe_id and o["status"] in ("accepted", "declined", "completed"):
                    received.append({
                        "id": o["id"],
                        "from_name": o["from_name"],
                        "status": o["status"],
                        "is_folder": o.get("is_folder", False),
                        "folder_name": o.get("folder_name", ""),
                        "file_count": len(o["files"]),
                        "file_names": [f["name"] for f in file_items],
                        "files": file_items,
                        "total_size_human": total_human,
                        "created": o["created"],
                    })
                elif o["from_id"] == safe_id and o["status"] in ("uploading", "pending", "accepted", "declined", "completed"):
                    sent.append({
                        "id": o["id"],
                        "to_name": self.peers.get(o["to_id"], {}).get("name") or o.get("to_name", "Device"),
                        "status": o["status"],
                        "is_folder": o.get("is_folder", False),
                        "folder_name": o.get("folder_name", ""),
                        "file_count": len(o["files"]),
                        "file_names": [f["name"] for f in file_items],
                        "files": file_items,
                        "total_size_human": total_human,
                        "created": o["created"],
                    })
            sent.sort(key=lambda x: x["created"], reverse=True)
            received.sort(key=lambda x: x["created"], reverse=True)
            payload = {
                "peer_id": safe_id,
                "peers": others,
                "incoming": incoming,
                "sent": sent[:10],
                "received": received[:10],
            }
            if issued_token:
                payload["device_token"] = issued_token
            return payload, issued_token

    def can_add_file(self, offer_id: str, from_id: str) -> bool:
        safe_oid = sanitize_filename(offer_id)[:48]
        safe_from = sanitize_filename(from_id)[:48]
        with self.lock:
            offer = self.offers.get(safe_oid)
            if not offer:
                return True
            return offer["from_id"] == safe_from and offer["status"] == "uploading"

    def register_file(
        self,
        offer_id: str,
        from_id: str,
        from_name: str,
        to_id: str,
        file_id: str,
        filename: str,
        size: int,
        file_path: Path,
        is_last: bool,
        rel_path: str = "",
        is_folder: bool = False,
    ) -> bool:
        now = time.time()
        safe_oid = sanitize_filename(offer_id)[:48]
        safe_from = sanitize_filename(from_id)[:48]
        safe_to = sanitize_filename(to_id)[:48]
        clean_rel = posixpath.normpath("/" + rel_path.replace("\\", "/")).lstrip("/") if rel_path else filename
        folder_name = clean_rel.split("/", 1)[0] if (is_folder and "/" in clean_rel) else ""
        with self.lock:
            offer = self.offers.get(safe_oid)
            if not offer:
                to_name = self.peers.get(safe_to, {}).get("name", "Device")
                offer = {
                    "id": safe_oid,
                    "from_id": safe_from,
                    "from_name": (from_name or "Device").strip()[:40] or "Device",
                    "to_id": safe_to,
                    "to_name": to_name,
                    "is_folder": is_folder,
                    "folder_name": folder_name,
                    "status": "uploading",
                    "files": [],
                    "downloaded_ids": set(),
                    "created": now,
                }
                self.offers[safe_oid] = offer
            elif offer["from_id"] != safe_from or offer["status"] != "uploading":
                return False
            if is_folder and folder_name and not offer.get("folder_name"):
                offer["folder_name"] = folder_name
                offer["is_folder"] = True
            offer["files"].append({
                "file_id": sanitize_filename(file_id)[:32],
                "name": filename,
                "rel_path": clean_rel,
                "size": size,
                "path": file_path,
            })
            if is_last:
                offer["status"] = "pending"
            return True

    def respond(self, offer_id: str, peer_id: str, action: str) -> dict | None:
        safe_oid = sanitize_filename(offer_id)[:48]
        safe_pid = sanitize_filename(peer_id)[:48]
        with self.lock:
            offer = self.offers.get(safe_oid)
            if not offer or offer["to_id"] != safe_pid or offer["status"] != "pending":
                return None
            if action == "decline":
                offer["status"] = "declined"
                self._remove_offer_files(safe_oid)
                return {"ok": True, "status": "declined", "files": []}
            if action == "accept":
                offer["status"] = "accepted"
                return {
                    "ok": True,
                    "status": "accepted",
                    "is_folder": offer.get("is_folder", False),
                    "folder_name": offer.get("folder_name", ""),
                    "files": [
                        {"file_id": f["file_id"], "name": f["name"], "rel_path": f.get("rel_path") or f["name"], "size": f["size"]}
                        for f in offer["files"]
                    ],
                }
            return None

    def get_file(self, offer_id: str, file_id: str, peer_id: str) -> tuple[Path, str] | None:
        safe_oid = sanitize_filename(offer_id)[:48]
        safe_fid = sanitize_filename(file_id)[:32]
        safe_pid = sanitize_filename(peer_id)[:48]
        with self.lock:
            offer = self.offers.get(safe_oid)
            if not offer or offer["to_id"] != safe_pid or offer["status"] != "accepted":
                return None
            for f in offer["files"]:
                if f["file_id"] == safe_fid and f["path"].exists():
                    return f["path"], f["name"]
            return None

    def mark_file_sent(self, offer_id: str, file_id: str) -> bool:
        """Mark a file as downloaded; clean up temp files once all files in offer are sent."""
        safe_oid = sanitize_filename(offer_id)[:48]
        safe_fid = sanitize_filename(file_id)[:32]
        with self.lock:
            offer = self.offers.get(safe_oid)
            if not offer:
                return False
            offer["downloaded_ids"].add(safe_fid)
            if len(offer["downloaded_ids"]) >= len(offer["files"]):
                offer["status"] = "completed"
                self._remove_offer_files(safe_oid)
                return True
            return False

    def get_offer_zip_info(self, offer_id: str, peer_id: str) -> tuple[str, list[tuple[Path, str]]] | None:
        safe_oid = sanitize_filename(offer_id)[:48]
        safe_pid = sanitize_filename(peer_id)[:48]
        with self.lock:
            offer = self.offers.get(safe_oid)
            if not offer or offer["to_id"] != safe_pid or offer["status"] != "accepted":
                return None
            folder_name = sanitize_filename(offer.get("folder_name") or "folder")
            entries = [
                (f["path"], f.get("rel_path") or f["name"])
                for f in offer["files"]
                if f["path"].exists()
            ]
            return f"{folder_name}.zip", entries

    def cleanup(self, offer_id: str, peer_id: str | None = None) -> bool:
        safe_oid = sanitize_filename(offer_id)[:48]
        with self.lock:
            offer = self.offers.get(safe_oid)
            if not offer:
                return False
            if peer_id is not None:
                safe_pid = sanitize_filename(peer_id)[:48]
                if safe_pid not in (offer["to_id"], offer["from_id"]):
                    return False
            if offer["status"] == "accepted":
                offer["status"] = "completed"
            self._remove_offer_files(safe_oid)
            return True


INDEX_HTML = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0, viewport-fit=cover">
<title>Wifi File Share — Personal File Server</title>
<style>
  :root {
    --bg: #000000;
    --surface: rgba(8, 8, 8, 0.72);
    --surface-hover: rgba(255, 255, 255, 0.12);
    --border: rgba(255, 255, 255, 0.18);
    --text: #ffffff;
    --muted: #b8b8b8;
    --accent: #ffffff;
    --accent-hover: #e2e2e2;
    --danger: #ff6b6b;
    --danger-bg: rgba(255, 107, 107, 0.16);
    --success: #e5e5e5;
    --radius: 14px;
  }
  * { box-sizing: border-box; margin: 0; padding: 0; }
  body {
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
    background: #000000;
    color: var(--text);
    min-height: 100vh;
    padding: 16px;
    padding-bottom: 48px;
    overflow-x: hidden;
  }
  #bgCanvas {
    position: fixed;
    inset: 0;
    width: 100%;
    height: 100%;
    z-index: 0;
    pointer-events: none;
    display: block;
  }
  .container { max-width: 920px; margin: 0 auto; position: relative; z-index: 1; }

  header {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    margin-bottom: 18px;
  }
  .brand { display: flex; align-items: center; gap: 10px; }
  .brand-icon {
    width: 40px; height: 40px; border-radius: 12px;
    background: #111111;
    border: 1px solid rgba(255, 255, 255, 0.24);
    display: grid; place-items: center; font-size: 20px;
  }
  .brand h1 { font-size: 1.25rem; font-weight: 700; letter-spacing: -0.02em; }
  .brand p { font-size: 0.8rem; color: var(--muted); }

  .url-pill {
    display: flex; align-items: center; gap: 8px;
    background: var(--surface); border: 1px solid var(--border);
    backdrop-filter: blur(14px); -webkit-backdrop-filter: blur(14px);
    padding: 8px 12px; border-radius: 999px; font-size: 0.82rem;
    color: #ffffff;
  }
  .url-pill button {
    border: 1px solid rgba(255, 255, 255, 0.18); color: #ffffff;
    cursor: pointer; font-size: 0.78rem; padding: 3px 9px;
    border-radius: 999px; background: rgba(255, 255, 255, 0.08);
    transition: 0.15s;
  }
  .url-pill button:hover { background: #ffffff; color: #000000; }

  .tabs {
    display: flex; gap: 8px; margin-bottom: 16px;
    background: var(--surface); padding: 5px; border-radius: 12px;
    border: 1px solid var(--border); width: fit-content;
    backdrop-filter: blur(14px); -webkit-backdrop-filter: blur(14px);
  }
  .tab {
    display: inline-flex; align-items: center; gap: 7px;
    border: none; background: transparent; color: var(--muted);
    padding: 8px 16px; border-radius: 9px; font-size: 0.88rem;
    font-weight: 600; cursor: pointer; transition: all 0.2s ease;
  }
  .tab:hover { color: #ffffff; background: rgba(255, 255, 255, 0.06); }
  .tab.active {
    background: #ffffff; color: #000000;
  }
  .tab svg, .btn svg { width: 15px; height: 15px; flex-shrink: 0; }

  .card {
    background: var(--surface); border: 1px solid var(--border);
    backdrop-filter: blur(16px); -webkit-backdrop-filter: blur(16px);
    border-radius: var(--radius); padding: 16px; margin-bottom: 16px;
    box-shadow: 0 12px 32px rgba(0, 0, 0, 0.65);
  }

  .dropzone {
    border: 2px dashed var(--border); border-radius: 12px;
    padding: 28px 16px; text-align: center; cursor: pointer;
    transition: border-color 0.2s, background 0.2s;
  }
  .dropzone.dragover {
    border-color: #ffffff;
    background: rgba(255, 255, 255, 0.08);
    box-shadow: inset 0 0 24px rgba(255, 255, 255, 0.08);
  }
  .dropzone h2 { font-size: 1rem; margin-bottom: 6px; }
  .dropzone p { font-size: 0.85rem; color: var(--muted); margin-bottom: 14px; }
  .btn-row { display: flex; flex-wrap: wrap; gap: 8px; justify-content: center; align-items: center; }

  .btn {
    display: inline-flex; align-items: center; justify-content: center; gap: 7px;
    border: 1px solid rgba(255, 255, 255, 0.16);
    background: linear-gradient(180deg, rgba(255, 255, 255, 0.09), rgba(255, 255, 255, 0.04));
    color: #f5f5f5; padding: 9px 14px; border-radius: 999px;
    font-size: 0.84rem; font-weight: 600; letter-spacing: 0.01em;
    cursor: pointer; text-decoration: none; white-space: nowrap;
    box-shadow: inset 0 1px 0 rgba(255, 255, 255, 0.12), 0 4px 12px rgba(0, 0, 0, 0.35);
    transition: transform 0.16s ease, background 0.18s ease, border-color 0.18s ease, box-shadow 0.18s ease;
  }
  .btn:hover {
    border-color: rgba(255, 255, 255, 0.48);
    background: linear-gradient(180deg, rgba(255, 255, 255, 0.16), rgba(255, 255, 255, 0.08));
    box-shadow: inset 0 1px 0 rgba(255, 255, 255, 0.22), 0 6px 18px rgba(0, 0, 0, 0.45);
    transform: translateY(-1px);
  }
  .btn:active { transform: translateY(0px) scale(0.98); }
  .btn-primary {
    background: #ffffff;
    color: #050505; border-color: #ffffff;
    box-shadow: 0 4px 12px rgba(0, 0, 0, 0.4);
  }
  .btn-primary:hover {
    background: #e5e5e5;
    border-color: #e5e5e5;
    box-shadow: 0 6px 16px rgba(0, 0, 0, 0.5);
  }
  .btn-danger {
    color: #ff8080;
    background: rgba(255, 80, 80, 0.1);
    border-color: rgba(255, 100, 100, 0.26);
    box-shadow: none;
  }
  .btn-danger:hover {
    color: #ffffff;
    background: rgba(255, 82, 82, 0.85);
    border-color: rgba(255, 120, 120, 0.9);
    box-shadow: 0 0 16px rgba(255, 82, 82, 0.35);
  }
  .btn-sm { padding: 6px 12px; font-size: 0.78rem; border-radius: 999px; gap: 5px; }

  .progress-wrap { margin-top: 14px; display: none; }
  .progress-wrap.active { display: block; }
  .progress-label {
    display: flex; justify-content: space-between;
    font-size: 0.82rem; color: var(--muted); margin-bottom: 6px;
  }
  .progress-bar {
    height: 8px; background: #1f1f1f; border-radius: 999px; overflow: hidden;
  }
  .progress-fill {
    height: 100%; width: 0%; background: linear-gradient(90deg, #a3a3a3, #ffffff);
    transition: width 0.1s linear;
  }

  .toolbar {
    display: flex; flex-wrap: wrap; align-items: center;
    justify-content: space-between; gap: 10px; margin-bottom: 12px;
  }
  .breadcrumbs {
    display: flex; flex-wrap: wrap; align-items: center; gap: 6px;
    font-size: 0.88rem; color: var(--muted);
  }
  .breadcrumbs button {
    background: none; border: none; color: var(--accent);
    cursor: pointer; font-size: 0.88rem; font-weight: 600; padding: 2px 4px;
    border-radius: 6px;
  }
  .breadcrumbs button:hover { background: var(--surface-hover); }

  .search-input {
    background: var(--bg); border: 1px solid var(--border);
    color: var(--text); padding: 8px 12px; border-radius: 10px;
    font-size: 0.86rem; min-width: 180px; outline: none;
  }
  .search-input:focus { border-color: var(--accent); }

  .file-list { display: flex; flex-direction: column; gap: 8px; }
  .file-item {
    display: flex; align-items: center; justify-content: space-between;
    gap: 12px; padding: 11px 12px; border-radius: 11px;
    background: rgba(16, 16, 16, 0.78); border: 1px solid rgba(255, 255, 255, 0.14);
    transition: 0.15s;
  }
  .file-item:hover { border-color: rgba(255, 255, 255, 0.42); background: rgba(28, 28, 28, 0.88); }
  .file-main {
    display: flex; align-items: center; gap: 12px;
    min-width: 0; flex: 1; cursor: pointer;
  }
  .file-icon {
    width: 38px; height: 38px; border-radius: 10px;
    background: #1f1f1f; border: 1px solid #303030; display: grid; place-items: center;
    font-size: 1.15rem; flex-shrink: 0;
  }
  .file-meta { min-width: 0; }
  .file-name {
    font-size: 0.92rem; font-weight: 600;
    white-space: nowrap; overflow: hidden; text-overflow: ellipsis;
  }
  .file-sub { font-size: 0.78rem; color: var(--muted); margin-top: 2px; }
  .file-actions { display: flex; align-items: center; gap: 6px; flex-shrink: 0; }

  .empty-state {
    text-align: center; padding: 36px 16px; color: var(--muted); font-size: 0.9rem;
  }

  .note-form { display: flex; flex-direction: column; gap: 10px; }
  textarea {
    width: 100%; min-height: 92px; resize: vertical;
    background: var(--bg); border: 1px solid var(--border);
    color: var(--text); border-radius: 10px; padding: 12px;
    font-family: inherit; font-size: 0.92rem; outline: none;
  }
  textarea:focus { border-color: var(--accent); }
  .note-item {
    background: var(--bg); border: 1px solid var(--border);
    border-radius: 11px; padding: 12px; margin-bottom: 10px;
  }
  .note-text {
    white-space: pre-wrap; word-break: break-word;
    font-size: 0.92rem; line-height: 1.45; margin-bottom: 8px;
  }
  .note-foot {
    display: flex; justify-content: space-between; align-items: center;
    font-size: 0.76rem; color: var(--muted);
  }

  .modal-backdrop {
    position: fixed; inset: 0; background: rgba(0, 0, 0, 0.88);
    backdrop-filter: blur(6px); -webkit-backdrop-filter: blur(6px);
    display: none; place-items: center; padding: 12px; z-index: 50;
  }
  .modal-backdrop.open { display: grid; animation: fadeIn 0.16s ease-out; }
  .modal {
    background: rgba(12, 12, 12, 0.96); border: 1px solid rgba(255, 255, 255, 0.22);
    backdrop-filter: blur(20px); -webkit-backdrop-filter: blur(20px);
    border-radius: 20px; padding: 22px 20px;
    width: 100%; max-width: min(390px, calc(100vw - 24px)); margin: 0 auto;
    text-align: center;
    box-shadow: 0 24px 60px rgba(0, 0, 0, 0.9);
  }
  @keyframes fadeIn { from { opacity: 0; transform: scale(0.98); } to { opacity: 1; transform: scale(1); } }
  .modal h2 { margin-bottom: 8px; font-size: 1.1rem; }
  .modal p { color: var(--muted); font-size: 0.86rem; margin-bottom: 14px; }
  .modal input {
    width: 100%; text-align: center; letter-spacing: 0.25em;
    font-size: 1.2rem; padding: 10px; border-radius: 10px;
    background: var(--bg); border: 1px solid var(--border); color: var(--text);
    margin-bottom: 12px; outline: none;
  }
  .modal input:focus { border-color: var(--accent); }

  .toast {
    position: fixed; bottom: 20px; left: 50%; transform: translateX(-50%);
    background: var(--surface); border: 1px solid var(--accent);
    color: var(--text); padding: 10px 18px; border-radius: 999px;
    font-size: 0.86rem; box-shadow: 0 10px 25px rgba(0,0,0,0.4);
    opacity: 0; pointer-events: none; transition: opacity 0.2s; z-index: 60;
  }
  .toast.show { opacity: 1; }

  .badge-dot {
    display: inline-flex; align-items: center; justify-content: center;
    min-width: 18px; height: 18px; padding: 0 5px; border-radius: 999px;
    font-size: 0.72rem; font-weight: 700;
    background: rgba(255, 255, 255, 0.16); color: #ffffff;
  }
  .tab.active .badge-dot { background: #000000; color: #ffffff; }

  .peer-grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(220px, 1fr)); gap: 10px; }
  .peer-card {
    display: flex; align-items: center; justify-content: space-between; gap: 10px;
    padding: 12px 14px; border-radius: 12px;
    background: rgba(16, 16, 16, 0.85); border: 1px solid rgba(255, 255, 255, 0.16);
    transition: 0.15s;
  }
  .peer-card:hover { border-color: rgba(255, 255, 255, 0.45); background: rgba(28, 28, 28, 0.9); }
  .peer-info { display: flex; align-items: center; gap: 10px; min-width: 0; }
  .peer-icon {
    width: 36px; height: 36px; border-radius: 10px;
    background: #1a1a1a; border: 1px solid rgba(255, 255, 255, 0.18);
    display: grid; place-items: center; font-size: 1.05rem; flex-shrink: 0;
  }
  .peer-name { font-size: 0.9rem; font-weight: 600; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
  .peer-sub { font-size: 0.75rem; color: var(--muted); }
  .incoming-hero {
    width: 44px; height: 44px; border-radius: 13px; margin: 0 auto 12px;
    background: rgba(255, 255, 255, 0.08); border: 1px solid rgba(255, 255, 255, 0.22);
    display: grid; place-items: center; color: #ffffff;
  }
  .incoming-badge {
    display: inline-flex; align-items: center; gap: 6px;
    background: rgba(255, 255, 255, 0.07); border: 1px solid rgba(255, 255, 255, 0.14);
    border-radius: 999px; padding: 4px 12px; font-size: 0.78rem; color: #e5e5e5;
    margin-bottom: 12px; max-width: 100%;
  }
  .incoming-badge span { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .incoming-list {
    max-height: 200px; overflow-y: auto; text-align: left;
    background: #060606; border: 1px solid rgba(255, 255, 255, 0.14);
    border-radius: 12px; padding: 6px 12px; margin-bottom: 16px;
  }
  .incoming-row {
    display: flex; align-items: center; justify-content: space-between; gap: 10px;
    font-size: 0.82rem; padding: 8px 0; border-bottom: 1px solid rgba(255, 255, 255, 0.07);
  }
  .incoming-row:last-child { border-bottom: none; }
  .incoming-file {
    display: flex; align-items: center; gap: 8px; min-width: 0; flex: 1;
  }
  .incoming-file-name {
    overflow: hidden; text-overflow: ellipsis; white-space: nowrap; color: #f5f5f5;
  }
  .incoming-size {
    color: var(--muted); font-size: 0.76rem; flex-shrink: 0;
    background: rgba(255, 255, 255, 0.06); padding: 2px 7px; border-radius: 999px;
  }

  .hidden { display: none !important; }

  @media (max-width: 560px) {
    .file-item { flex-wrap: wrap; }
    .file-actions { width: 100%; justify-content: flex-end; }
    .url-pill { width: 100%; justify-content: space-between; }
    .tabs { width: 100%; justify-content: space-between; }
    .tab { padding: 7px 10px; font-size: 0.8rem; white-space: nowrap; gap: 5px; flex: 1; justify-content: center; }
  }
</style>
</head>
<body>
<canvas id="bgCanvas" aria-hidden="true"></canvas>
<div class="container">
  <header>
    <div class="brand">
      <div class="brand-icon">
        <svg viewBox="0 0 24 24" width="20" height="20" fill="none" stroke="#ffffff" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M5 12.55a11 11 0 0 1 14.08 0"/><path d="M1.42 9a16 16 0 0 1 21.16 0"/><path d="M8.53 16.11a6 6 0 0 1 6.95 0"/><line x1="12" y1="20" x2="12.01" y2="20"/></svg>
      </div>
      <div>
        <h1>Wifi File Share</h1>
        <p id="statusSub">Local Wi-Fi File Server • No App Needed</p>
      </div>
    </div>
    <div class="url-pill">
      <span id="serverUrl"></span>
      <button type="button" onclick="copyUrl()">Copy</button>
      <button type="button" onclick="openQrModal()">QR / Setup</button>
    </div>
  </header>

  <div class="tabs">
    <button type="button" class="tab active" id="tabFiles" onclick="switchTab('files')">
      <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M22 19a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h5l2 3h9a2 2 0 0 1 2 2z"/></svg>
      <span>Files</span>
    </button>
    <button type="button" class="tab" id="tabDirect" onclick="switchTab('direct')">
      <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polygon points="13 2 3 14 12 14 11 22 21 10 12 10 13 2"/></svg>
      <span>Direct Send</span>
      <span class="badge-dot" id="peerBadge">0</span>
    </button>
    <button type="button" class="tab" id="tabNotes" onclick="switchTab('notes')">
      <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/><line x1="16" y1="13" x2="8" y2="13"/><line x1="16" y1="17" x2="8" y2="17"/></svg>
      <span>Quick Notes</span>
    </button>
  </div>

  <!-- FILES VIEW -->
  <section id="filesView">
    <div class="card">
      <div class="dropzone" id="dropzone">
        <h2>Send files between Mobile &amp; PC</h2>
        <p>Drag &amp; drop files or folders here, or choose an action below</p>
        <div class="btn-row">
          <button type="button" class="btn btn-primary" onclick="openFilePicker()">
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="17 8 12 3 7 8"/><line x1="12" y1="3" x2="12" y2="15"/></svg>
            <span>Upload Files</span>
          </button>
          <button type="button" class="btn" onclick="openFolderPicker()">
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M22 19a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h5l2 3h9a2 2 0 0 1 2 2z"/><line x1="12" y1="11" x2="12" y2="17"/><polyline points="9 14 12 11 15 14"/></svg>
            <span>Upload Folder</span>
          </button>
          <button type="button" class="btn btn-primary" onclick="createFolder()">
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><path d="M22 19a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h5l2 3h9a2 2 0 0 1 2 2z"/><line x1="12" y1="11" x2="12" y2="17"/><line x1="9" y1="14" x2="15" y2="14"/></svg>
            <span>New Folder</span>
          </button>
          <button type="button" class="btn" onclick="downloadCurrentFiles()">
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="7 10 12 15 17 10"/><line x1="12" y1="15" x2="12" y2="3"/></svg>
            <span>Download All</span>
          </button>
          <button type="button" class="btn btn-primary" onclick="downloadCurrentZip()">
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 8v13H3V8"/><path d="M1 3h22v5H1z"/><path d="M10 12h4"/></svg>
            <span>ZIP</span>
          </button>
          <button type="button" class="btn" onclick="loadFiles()">
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="23 4 23 10 17 10"/><polyline points="1 20 1 14 7 14"/><path d="M3.51 9a9 9 0 0 1 14.85-3.36L23 10M1 14l4.64 4.36A9 9 0 0 0 20.49 15"/></svg>
            <span>Refresh</span>
          </button>
        </div>
        <input type="file" id="fileInput" multiple class="hidden">
        <input type="file" id="folderInput" webkitdirectory directory multiple class="hidden">
      </div>
      <div class="progress-wrap" id="progressWrap">
        <div class="progress-label">
          <span id="progressText">Uploading...</span>
          <span id="progressPct">0%</span>
        </div>
        <div class="progress-bar"><div class="progress-fill" id="progressFill"></div></div>
      </div>
    </div>

    <div class="card">
      <div class="toolbar">
        <div class="breadcrumbs" id="breadcrumbs"></div>
        <div style="display:flex; align-items:center; gap:8px; flex-wrap:wrap;">
          <input type="search" class="search-input" id="searchInput" placeholder="Filter files..." oninput="renderFiles()">
          <button type="button" class="btn btn-sm btn-danger" onclick="clearCurrentFolder()" title="Delete everything in this folder">Clear All</button>
        </div>
      </div>
      <div class="file-list" id="fileList"></div>
    </div>
  </section>

  <!-- DIRECT SEND VIEW -->
  <section id="directView" class="hidden">
    <div class="card">
      <div class="toolbar" style="margin-bottom: 12px;">
        <div>
          <div style="font-weight:700; font-size:0.98rem;">Send Files Directly (No Saving to PC)</div>
          <div style="font-size:0.8rem; color:var(--muted);" id="myDeviceLabel">Your device: Detecting...</div>
        </div>
        <button type="button" class="btn btn-sm" onclick="renameMyDevice()">Rename Device</button>
      </div>
      <div class="progress-wrap" id="directProgressWrap" style="margin-top:0; margin-bottom:14px;">
        <div class="progress-label">
          <span id="directProgressText">Sending...</span>
          <span id="directProgressPct">0%</span>
        </div>
        <div class="progress-bar"><div class="progress-fill" id="directProgressFill"></div></div>
      </div>
      <div id="peersList" class="peer-grid"></div>
      <input type="file" id="directFileInput" multiple class="hidden">
      <input type="file" id="directFolderInput" webkitdirectory directory multiple class="hidden">
    </div>
    <div class="card">
      <div class="toolbar" style="margin-bottom: 12px;">
        <div style="font-weight:600; font-size:0.92rem;">Direct Transfer History</div>
        <div class="tabs" style="margin-bottom:0;">
          <button type="button" class="tab active" id="histTabSent" onclick="switchDirectHistory('sent')" style="padding:6px 12px; font-size:0.8rem;">
            <span>Sent</span>
            <span class="badge-dot" id="sentBadge">0</span>
          </button>
          <button type="button" class="tab" id="histTabReceived" onclick="switchDirectHistory('received')" style="padding:6px 12px; font-size:0.8rem;">
            <span>Received</span>
            <span class="badge-dot" id="receivedBadge">0</span>
          </button>
        </div>
      </div>
      <div id="sentTransfersList" class="file-list">
        <div class="empty-state" style="padding:18px;">No direct transfers yet. Select an online device above to send multiple files!</div>
      </div>
      <div id="receivedTransfersList" class="file-list hidden">
        <div class="empty-state" style="padding:18px;">No received transfers yet.</div>
      </div>
    </div>
  </section>

  <!-- NOTES VIEW -->
  <section id="notesView" class="hidden">
    <div class="card">
      <form class="note-form" onsubmit="addNote(event)">
        <textarea id="noteInput" placeholder="Paste a link, code snippet, or quick message to share between your phone and PC..."></textarea>
        <div class="btn-row" style="justify-content: flex-end;">
          <button type="submit" class="btn btn-primary">Send Note</button>
        </div>
      </form>
    </div>
    <div id="notesList"></div>
  </section>
</div>

<!-- PIN MODAL -->
<div class="modal-backdrop" id="pinModal">
  <div class="modal">
    <h2>🔒 PIN Required</h2>
    <p>Enter the server PIN to access shared files.</p>
    <input type="password" id="pinInput" placeholder="••••" autocomplete="off">
    <button type="button" class="btn btn-primary" style="width:100%; justify-content:center;" onclick="submitPin()">Unlock</button>
  </div>
</div>

<!-- QR & SETUP MODAL -->
<div class="modal-backdrop" id="qrModal" onclick="if(event.target===this) closeQrModal()">
  <div class="modal" style="max-width: 360px;">
    <h2>📱 Connect Phone</h2>
    <p id="qrUrlLabel" style="word-break:break-all; color:var(--accent); font-weight:600;"></p>
    <div id="qrBox" style="background:#fff; padding:10px; border-radius:12px; display:inline-block; margin-bottom:14px;"></div>
    <div style="display:flex; flex-direction:column; gap:8px;">
      <a class="btn" style="justify-content:center;" href="/api/ca.pem" download="WiFiShare-Root-CA.pem">🔐 Download Trust Certificate</a>
      <button type="button" class="btn btn-primary" style="justify-content:center;" onclick="closeQrModal()">Close</button>
    </div>
    <p style="font-size:0.75rem; margin-top:10px; margin-bottom:0;">
      Install the certificate once on your phone to remove the HTTPS warning. Change PIN anytime in <code>config.json</code>.
    </p>
  </div>
</div>

<!-- INCOMING DIRECT TRANSFER MODAL -->
<div class="modal-backdrop" id="incomingModal">
  <div class="modal" style="max-width: min(410px, calc(100vw - 24px));">
    <div class="incoming-hero">
      <svg viewBox="0 0 24 24" width="21" height="21" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polygon points="13 2 3 14 12 14 11 22 21 10 12 10 13 2"/></svg>
    </div>
    <h2 style="margin-bottom:4px;">Incoming Transfer</h2>
    <p id="incomingFrom" style="margin-bottom:10px; font-size:0.84rem;"></p>
    <div id="incomingBadge" class="incoming-badge hidden"></div>
    <div class="incoming-list" id="incomingFilesList"></div>
    <div class="btn-row" style="gap:10px;">
      <button type="button" class="btn btn-primary" style="flex:1;" onclick="respondIncoming('accept')">
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round"><polyline points="20 6 9 17 4 12"/></svg>
        <span>Accept &amp; Download</span>
      </button>
      <button type="button" class="btn btn-danger" style="flex:1;" onclick="respondIncoming('decline')">
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg>
        <span>Decline</span>
      </button>
    </div>
  </div>
</div>

<div class="toast" id="toast"></div>

<script>
const SERVER_BOOT_ID = "__BOOT_ID__";
let currentBootId = SERVER_BOOT_ID;
let currentPath = "";
let cachedItems = [];
let toastTimer = null;
let isUploading = false;
let lastVersion = null;
let activeTab = "files";
const fileInput = document.getElementById("fileInput");
const folderInput = document.getElementById("folderInput");
const dropzone = document.getElementById("dropzone");

document.getElementById("serverUrl").textContent = window.location.origin;

function formatBytes(bytes) {
  if (bytes < 1024) return bytes.toFixed(0) + " B";
  if (bytes < 1024 * 1024) return (bytes / 1024).toFixed(1) + " KB";
  return (bytes / (1024 * 1024)).toFixed(1) + " MB";
}

function formatEta(seconds) {
  if (!isFinite(seconds) || seconds < 0) return "--";
  if (seconds < 60) return Math.ceil(seconds) + "s";
  const m = Math.floor(seconds / 60);
  const s = Math.ceil(seconds % 60);
  return `${m}m ${s}s`;
}

async function openQrModal() {
  const modal = document.getElementById("qrModal");
  const box = document.getElementById("qrBox");
  const label = document.getElementById("qrUrlLabel");
  modal.classList.add("open");
  box.innerHTML = `<div style="width:200px;height:200px;display:grid;place-items:center;color:#0f172a;font-size:0.85rem;">Loading QR...</div>`;
  try {
    const res = await fetch("/api/qr");
    const data = await res.json();
    label.textContent = data.url || window.location.origin;
    box.innerHTML = data.svg || `<div style="color:#0f172a;padding:12px;">QR unavailable</div>`;
  } catch (e) {
    label.textContent = window.location.origin;
    box.innerHTML = `<div style="color:#0f172a;padding:12px;">Could not load QR</div>`;
  }
}

function closeQrModal() {
  document.getElementById("qrModal").classList.remove("open");
}

function downloadCurrentZip() {
  window.location.href = `/api/zip?path=${encodeURIComponent(currentPath)}`;
}

function downloadFolderZip(fullPath) {
  window.location.href = `/api/zip?path=${encodeURIComponent(fullPath)}`;
}

function downloadCurrentFiles() {
  downloadFolderFiles(currentPath);
}

async function downloadFolderFiles(fullPath) {
  try {
    const res = await apiFetch(`/api/tree?path=${encodeURIComponent(fullPath)}`);
    if (!res.ok) throw new Error("Failed to list files");
    const data = await res.json();
    const files = data.files || [];
    if (!files.length) {
      showToast("No files to download in this folder.");
      return;
    }
    showToast(
      files.length === 1
        ? `Downloading ${files[0].name}...`
        : `Downloading ${files.length} files (allow multiple downloads if prompted)...`
    );
    files.forEach((f, idx) => {
      setTimeout(() => {
        const a = document.createElement("a");
        a.href = `/api/file?path=${encodeURIComponent(f.path)}&download=1`;
        a.download = f.name;
        a.style.display = "none";
        document.body.appendChild(a);
        a.click();
        document.body.removeChild(a);
      }, idx * 350);
    });
  } catch (err) {
    if (err.message !== "PIN required") showToast("Could not start downloads.");
  }
}

function getDeviceToken() {
  return localStorage.getItem("wifishare_device_token") || "";
}

function authHeaders(extra = {}) {
  if (currentBootId) extra["X-Boot-Id"] = currentBootId;
  const devTok = getDeviceToken();
  if (devTok) extra["X-Device-Token"] = devTok;
  return extra;
}

function showToast(msg) {
  const el = document.getElementById("toast");
  el.textContent = msg;
  el.classList.add("show");
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => el.classList.remove("show"), 2600);
}

function copyUrl() {
  copyText(window.location.origin, "Server link copied!");
}

function copyText(text, successMsg = "Copied!") {
  if (navigator.clipboard && window.isSecureContext) {
    navigator.clipboard.writeText(text).then(() => showToast(successMsg)).catch(() => fallbackCopy(text, successMsg));
  } else {
    fallbackCopy(text, successMsg);
  }
}

function fallbackCopy(text, successMsg) {
  const ta = document.createElement("textarea");
  ta.value = text;
  ta.style.position = "fixed";
  ta.style.opacity = "0";
  document.body.appendChild(ta);
  ta.select();
  try {
    document.execCommand("copy");
    showToast(successMsg);
  } catch (e) {
    showToast("Copy failed — select manually");
  }
  document.body.removeChild(ta);
}

function promptPin() {
  document.getElementById("pinModal").classList.add("open");
  document.getElementById("pinInput").focus();
}

async function submitPin() {
  const input = document.getElementById("pinInput");
  const val = input.value.trim();
  if (!val) {
    showToast("Please enter the PIN.");
    return;
  }
  try {
    const res = await fetch("/api/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ pin: val })
    });
    const data = await res.json().catch(() => ({}));
    if (res.status === 429) {
      showToast(data.error || "Too many attempts. Please wait.");
      return;
    }
    if (!res.ok) {
      showToast(data.error || "Incorrect PIN.");
      input.select();
      return;
    }
    if (data.boot_id) currentBootId = data.boot_id;
    input.value = "";
    document.getElementById("pinModal").classList.remove("open");
    loadFiles();
    loadNotes();
    sendHeartbeat();
  } catch (e) {
    showToast("Login failed — check connection.");
  }
}

document.getElementById("pinInput").addEventListener("keydown", (e) => {
  if (e.key === "Enter") submitPin();
});

async function handleUnauthorized(res) {
  try {
    const data = await res.clone().json();
    if (data && data.boot_id && data.boot_id !== currentBootId) {
      currentBootId = data.boot_id;
    }
  } catch (e) {}
  document.getElementById("pinInput").value = "";
  promptPin();
}

async function apiFetch(url, options = {}) {
  options.headers = authHeaders(options.headers || {});
  const res = await fetch(url, options);
  if (res.status === 401) {
    await handleUnauthorized(res);
    throw new Error("PIN required");
  }
  return res;
}

function switchTab(tab) {
  activeTab = tab;
  document.getElementById("tabFiles").classList.toggle("active", tab === "files");
  document.getElementById("tabDirect").classList.toggle("active", tab === "direct");
  document.getElementById("tabNotes").classList.toggle("active", tab === "notes");
  document.getElementById("filesView").classList.toggle("hidden", tab !== "files");
  document.getElementById("directView").classList.toggle("hidden", tab !== "direct");
  document.getElementById("notesView").classList.toggle("hidden", tab !== "notes");
  if (tab === "notes") loadNotes();
  if (tab === "direct") sendHeartbeat();
}

function fileIcon(item) {
  if (item.is_dir) return "📁";
  const ext = (item.name.split(".").pop() || "").toLowerCase();
  if (["jpg","jpeg","png","gif","webp","bmp","svg","heic"].includes(ext)) return "🖼️";
  if (["mp4","mkv","mov","avi","webm"].includes(ext)) return "🎬";
  if (["mp3","wav","flac","aac","ogg","m4a"].includes(ext)) return "🎵";
  if (["pdf"].includes(ext)) return "📕";
  if (["zip","rar","7z","tar","gz"].includes(ext)) return "🗜️";
  if (["doc","docx","txt","md","csv","xls","xlsx","ppt","pptx"].includes(ext)) return "📄";
  if (["apk","exe","msi","dmg"].includes(ext)) return "📦";
  return "📎";
}

function escapeHtml(str) {
  return String(str).replace(/[&<>"']/g, s => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"
  }[s]));
}

function joinPath(base, name) {
  return base ? `${base}/${name}` : name;
}

function renderBreadcrumbs() {
  const el = document.getElementById("breadcrumbs");
  const parts = currentPath ? currentPath.split("/") : [];
  let html = `<button type="button" data-action="nav" data-path="">Home</button>`;
  let acc = "";
  for (const part of parts) {
    acc = joinPath(acc, part);
    html += ` <span>/</span> <button type="button" data-action="nav" data-path="${escapeHtml(acc)}">${escapeHtml(part)}</button>`;
  }
  el.innerHTML = html;
}

document.getElementById("breadcrumbs").addEventListener("click", (e) => {
  const btn = e.target.closest("button[data-action='nav']");
  if (btn) navigate(btn.dataset.path || "");
});

function navigate(path) {
  currentPath = path;
  loadFiles();
}

async function loadFiles() {
  renderBreadcrumbs();
  try {
    const res = await apiFetch(`/api/list?path=${encodeURIComponent(currentPath)}`);
    if (!res.ok) throw new Error("Failed to load");
    const data = await res.json();
    cachedItems = data.items || [];
    document.getElementById("statusSub").textContent =
      `Free space: ${data.free_space} • ${cachedItems.length} item${cachedItems.length === 1 ? "" : "s"}`;
    renderFiles();
  } catch (err) {
    if (err.message !== "PIN required") {
      document.getElementById("fileList").innerHTML =
        `<div class="empty-state">Could not load files. Tap Refresh to try again.</div>`;
    }
  }
}

function renderFiles() {
  const listEl = document.getElementById("fileList");
  const query = document.getElementById("searchInput").value.trim().toLowerCase();
  const items = cachedItems.filter(it => !query || it.name.toLowerCase().includes(query));

  if (!items.length) {
    listEl.innerHTML = `<div class="empty-state">${query ? "No matching files." : "This folder is empty. Upload files to share them instantly!"}</div>`;
    return;
  }

  listEl.innerHTML = items.map(item => {
    const fullPath = joinPath(currentPath, item.name);
    const encPath = encodeURIComponent(fullPath);
    const safeName = escapeHtml(item.name);
    const safePathAttr = escapeHtml(fullPath);

    if (item.is_dir) {
      return `
        <div class="file-item">
          <div class="file-main" data-action="nav" data-path="${safePathAttr}">
            <div class="file-icon">📁</div>
            <div class="file-meta">
              <div class="file-name">${safeName}</div>
              <div class="file-sub">Folder • ${escapeHtml(item.modified)}</div>
            </div>
          </div>
          <div class="file-actions">
            <button type="button" class="btn btn-sm" data-action="nav" data-path="${safePathAttr}">Open</button>
            <button type="button" class="btn btn-sm btn-primary" data-action="dl-all" data-path="${safePathAttr}">Download All</button>
            <button type="button" class="btn btn-sm" data-action="zip" data-path="${safePathAttr}">ZIP</button>
            <button type="button" class="btn btn-sm btn-danger" data-action="del" data-path="${safePathAttr}" data-name="${safeName}" data-dir="1">Delete</button>
          </div>
        </div>`;
    }

    const viewUrl = `/api/file?path=${encPath}`;
    const dlUrl = `/api/file?path=${encPath}&download=1`;
    return `
      <div class="file-item">
        <div class="file-main" data-action="view" data-url="${escapeHtml(viewUrl)}">
          <div class="file-icon">${fileIcon(item)}</div>
          <div class="file-meta">
            <div class="file-name">${safeName}</div>
            <div class="file-sub">${escapeHtml(item.size_human)} • ${escapeHtml(item.modified)}</div>
          </div>
        </div>
        <div class="file-actions">
          <a class="btn btn-sm btn-primary" href="${dlUrl}" download>Download</a>
          <button type="button" class="btn btn-sm btn-danger" data-action="del" data-path="${safePathAttr}" data-name="${safeName}" data-dir="0">Delete</button>
        </div>
      </div>`;
  }).join("");
}

document.getElementById("fileList").addEventListener("click", (e) => {
  const el = e.target.closest("[data-action]");
  if (!el) return;
  const action = el.dataset.action;
  if (action === "nav") navigate(el.dataset.path || "");
  else if (action === "dl-all") downloadFolderFiles(el.dataset.path || "");
  else if (action === "zip") downloadFolderZip(el.dataset.path || "");
  else if (action === "del") deleteItem(el.dataset.path || "", el.dataset.name || "", el.dataset.dir === "1");
  else if (action === "view") window.open(el.dataset.url || "/", "_blank");
});

async function clearCurrentFolder() {
  if (!cachedItems.length) {
    showToast("Folder is already empty.");
    return;
  }
  const where = currentPath ? `"${currentPath}"` : "Home (all shared files)";
  if (!confirm(`Delete ALL ${cachedItems.length} item(s) inside ${where}?`)) return;
  try {
    const res = await apiFetch("/api/clear", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ path: currentPath })
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || "Clear failed");
    showToast(`Cleared ${data.deleted || 0} item(s)`);
    loadFiles();
  } catch (err) {
    if (err.message !== "PIN required") showToast(err.message);
  }
}

async function createFolder() {
  const name = prompt("New folder name:");
  if (!name || !name.trim()) return;
  try {
    const res = await apiFetch("/api/mkdir", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ path: currentPath, name: name.trim() })
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || "Failed");
    showToast(`Created "${data.name}"`);
    loadFiles();
  } catch (err) {
    if (err.message !== "PIN required") showToast(err.message);
  }
}

async function deleteItem(fullPath, name, isDir) {
  const kind = isDir ? "folder and everything inside it" : "file";
  if (!confirm(`Delete ${kind} "${name}"?`)) return;
  try {
    const res = await apiFetch("/api/delete", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ path: fullPath })
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || "Delete failed");
    showToast(`Deleted "${name}"`);
    loadFiles();
  } catch (err) {
    if (err.message !== "PIN required") showToast(err.message);
  }
}

function openFilePicker() {
  const el = document.getElementById("fileInput");
  if (el) el.click();
}

function openFolderPicker() {
  const el = document.getElementById("folderInput");
  if (!el) return;
  if (!("webkitdirectory" in el)) {
    showToast("Folder upload is not supported on this browser.");
    return;
  }
  el.click();
}

function uploadFiles(files, isFolderPick = false) {
  const list = files ? Array.from(files) : [];
  if (!list.length) {
    if (isFolderPick) showToast("Selected folder is empty (no files found).");
    return;
  }
  const progressWrap = document.getElementById("progressWrap");
  const progressText = document.getElementById("progressText");
  const progressPct = document.getElementById("progressPct");
  const progressFill = document.getElementById("progressFill");
  progressWrap.classList.add("active");
  isUploading = true;

  let index = 0;
  function finishAll() {
    isUploading = false;
    progressText.textContent = `Uploaded ${list.length} file${list.length === 1 ? "" : "s"}!`;
    progressPct.textContent = "100%";
    progressFill.style.width = "100%";
    setTimeout(() => {
      progressWrap.classList.remove("active");
      progressFill.style.width = "0%";
    }, 1500);
    loadFiles();
  }

  function failUpload(msg) {
    isUploading = false;
    showToast(msg);
    progressWrap.classList.remove("active");
    loadFiles();
  }

  function uploadNext() {
    if (index >= list.length) {
      finishAll();
      return;
    }

    const file = list[index];
    const relPathFull = (file._relPath || file.webkitRelativePath || "").replace(/\\/g, "/");
    let targetFolder = currentPath;
    if (relPathFull && relPathFull.includes("/")) {
      const subDir = relPathFull.split("/").slice(0, -1).filter(Boolean).join("/");
      if (subDir) targetFolder = joinPath(currentPath, subDir);
    }
    const label = `(${index + 1}/${list.length}) ${relPathFull || file.name}`;
    progressText.textContent = `Uploading ${label}`;
    progressPct.textContent = "0%";
    progressFill.style.width = "0%";

    const startedAt = performance.now();
    const encName = encodeURIComponent(file.name);
    const encPath = encodeURIComponent(targetFolder);
    const url = `/api/upload?name=${encName}&path=${encPath}`;

    function sendWithXhr(isRetry) {
      const xhr = new XMLHttpRequest();
      xhr.open("POST", url, true);
      xhr.timeout = 0;
      xhr.setRequestHeader("Content-Type", "application/octet-stream");
      xhr.setRequestHeader("X-Filename", encName);
      xhr.setRequestHeader("X-Path", encPath);
      if (currentBootId) xhr.setRequestHeader("X-Boot-Id", currentBootId);

      xhr.upload.onprogress = (e) => {
        if (e.lengthComputable) {
          const pct = Math.round((e.loaded / e.total) * 100);
          const elapsed = Math.max(0.05, (performance.now() - startedAt) / 1000);
          const speed = e.loaded / elapsed;
          const eta = speed > 0 ? (e.total - e.loaded) / speed : 0;
          progressText.textContent = `Uploading ${label} • ${formatBytes(speed)}/s • ETA ${formatEta(eta)}`;
          progressPct.textContent = pct + "%";
          progressFill.style.width = pct + "%";
        }
      };

      xhr.onload = () => {
        if (xhr.status === 401) {
          isUploading = false;
          progressWrap.classList.remove("active");
          promptPin();
          return;
        }
        if (xhr.status >= 200 && xhr.status < 300) {
          index++;
          uploadNext();
        } else {
          let errMsg = `Upload failed (${xhr.status}) for ${file.name}`;
          try {
            const parsed = JSON.parse(xhr.responseText);
            if (parsed && parsed.error) errMsg = parsed.error;
          } catch (e) {}
          failUpload(errMsg);
        }
      };

      xhr.onerror = () => {
        if (!isRetry) {
          progressText.textContent = `Retrying ${label}...`;
          setTimeout(() => sendWithXhr(true), 400);
          return;
        }
        failUpload(`Network error uploading ${file.name}.`);
      };

      xhr.onabort = () => {
        failUpload(`Upload cancelled for ${file.name}.`);
      };

      try {
        xhr.send(file);
      } catch (err) {
        failUpload(`Cannot read ${file.name}: ${err.message || err}`);
      }
    }

    sendWithXhr(false);
  }

  uploadNext();
}

async function readDroppedEntry(entry, prefix = "") {
  if (entry.isFile) {
    return new Promise((resolve) => {
      entry.file((file) => {
        file._relPath = prefix ? `${prefix}/${file.name}` : file.name;
        resolve([file]);
      }, () => resolve([]));
    });
  }
  if (entry.isDirectory) {
    const reader = entry.createReader();
    const entries = [];
    await new Promise((resolve) => {
      function readBatch() {
        reader.readEntries((batch) => {
          if (!batch.length) return resolve();
          entries.push(...batch);
          readBatch();
        }, () => resolve());
      }
      readBatch();
    });
    const nextPrefix = prefix ? `${prefix}/${entry.name}` : entry.name;
    const nested = [];
    for (const child of entries) {
      nested.push(...(await readDroppedEntry(child, nextPrefix)));
    }
    return nested;
  }
  return [];
}

fileInput.addEventListener("change", () => {
  const picked = Array.from(fileInput.files || []);
  fileInput.value = "";
  uploadFiles(picked, false);
});

folderInput.addEventListener("change", () => {
  const picked = Array.from(folderInput.files || []);
  folderInput.value = "";
  uploadFiles(picked, true);
});

["dragenter", "dragover"].forEach(ev => {
  dropzone.addEventListener(ev, (e) => {
    e.preventDefault();
    dropzone.classList.add("dragover");
  });
});
["dragleave", "drop"].forEach(ev => {
  dropzone.addEventListener(ev, (e) => {
    e.preventDefault();
    dropzone.classList.remove("dragover");
  });
});
dropzone.addEventListener("drop", async (e) => {
  const items = e.dataTransfer && e.dataTransfer.items;
  if (items && items.length && items[0].webkitGetAsEntry) {
    const collected = [];
    for (const item of Array.from(items)) {
      const entry = item.webkitGetAsEntry();
      if (entry) collected.push(...(await readDroppedEntry(entry)));
    }
    uploadFiles(collected, true);
    return;
  }
  if (e.dataTransfer && e.dataTransfer.files) {
    uploadFiles(e.dataTransfer.files, false);
  }
});

async function loadNotes() {
  try {
    const res = await apiFetch("/api/notes");
    if (!res.ok) throw new Error("Failed");
    const data = await res.json();
    const el = document.getElementById("notesList");
    const notes = data.notes || [];
    if (!notes.length) {
      el.innerHTML = `<div class="card empty-state">No notes yet. Paste text or a link above to send it across devices!</div>`;
      return;
    }
    el.innerHTML = notes.map(n => `
      <div class="note-item">
        <div class="note-text">${escapeHtml(n.text)}</div>
        <div class="note-foot">
          <span>${escapeHtml(n.created)}</span>
          <div style="display:flex; gap:6px;">
            <button type="button" class="btn btn-sm" data-action="copy-note" data-id="${escapeHtml(n.id)}">Copy</button>
            <button type="button" class="btn btn-sm btn-danger" data-action="del-note" data-id="${escapeHtml(n.id)}">Delete</button>
          </div>
        </div>
      </div>
    `).join("");
    window._notesCache = notes;
  } catch (err) {}
}

document.getElementById("notesList").addEventListener("click", (e) => {
  const btn = e.target.closest("button[data-action]");
  if (!btn) return;
  if (btn.dataset.action === "copy-note") copyNote(btn.dataset.id || "");
  else if (btn.dataset.action === "del-note") deleteNote(btn.dataset.id || "");
});

async function addNote(e) {
  e.preventDefault();
  const input = document.getElementById("noteInput");
  const text = input.value.trim();
  if (!text) return;
  try {
    const res = await apiFetch("/api/notes", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ text })
    });
    if (!res.ok) throw new Error("Failed");
    input.value = "";
    showToast("Note sent!");
    loadNotes();
  } catch (err) {
    if (err.message !== "PIN required") showToast("Could not save note");
  }
}

function copyNote(id) {
  const found = (window._notesCache || []).find(n => n.id === id);
  if (found) copyText(found.text, "Note copied!");
}

async function deleteNote(id) {
  try {
    await apiFetch(`/api/notes?id=${encodeURIComponent(id)}`, { method: "DELETE" });
    loadNotes();
  } catch (err) {}
}

(async function initApp() {
  try {
    const res = await fetch("/api/auth-status");
    if (res.ok) {
      const st = await res.json();
      if (st.boot_id) currentBootId = st.boot_id;
      if (st.pin_required && !st.authenticated) {
        promptPin();
        return;
      }
    }
  } catch (e) {}
  loadFiles();
  sendHeartbeat();
})();

// --- Direct Send (Multi-file peer-to-peer relay with Accept/Decline) ---
const directFileInput = document.getElementById("directFileInput");
const directFolderInput = document.getElementById("directFolderInput");
let directTargetPeer = null;
let directPeers = [];
let activeIncomingOffer = null;
const handledIncomingIds = new Set();

function getDeviceId() {
  let id = localStorage.getItem("wifishare_peer_id");
  if (!id) {
    id = "dev_" + Math.random().toString(36).slice(2, 10) + Date.now().toString(36);
    localStorage.setItem("wifishare_peer_id", id);
  }
  return id;
}

function detectDeviceKind() {
  return /Android|webOS|iPhone|iPad|iPod|BlackBerry|IEMobile|Opera Mini/i.test(navigator.userAgent)
    ? "mobile" : "desktop";
}

function getDeviceName() {
  let name = localStorage.getItem("wifishare_peer_name");
  if (!name) {
    const ua = navigator.userAgent;
    if (/Android/i.test(ua)) name = "Android Phone";
    else if (/iPhone/i.test(ua)) name = "iPhone";
    else if (/iPad/i.test(ua)) name = "iPad";
    else if (/Windows/i.test(ua)) name = "Windows PC";
    else if (/Mac/i.test(ua)) name = "Mac";
    else name = "Browser Device";
    localStorage.setItem("wifishare_peer_name", name);
  }
  return name;
}

function updateDeviceLabel() {
  const kind = detectDeviceKind();
  const icon = kind === "mobile" ? "📱" : "💻";
  const el = document.getElementById("myDeviceLabel");
  if (el) el.textContent = `Your device: ${icon} ${getDeviceName()}`;
}
updateDeviceLabel();

function renameMyDevice() {
  const next = prompt("Enter a name for this device:", getDeviceName());
  if (!next || !next.trim()) return;
  localStorage.setItem("wifishare_peer_name", next.trim().slice(0, 40));
  updateDeviceLabel();
  sendHeartbeat();
}

function renderPeers() {
  const badge = document.getElementById("peerBadge");
  if (badge) badge.textContent = String(directPeers.length);
  const el = document.getElementById("peersList");
  if (!el) return;
  if (!directPeers.length) {
    el.innerHTML = `<div class="empty-state" style="grid-column:1/-1; padding:24px;">No other devices online right now. Open WiFiShare on your phone or PC browser to send directly!</div>`;
    return;
  }
  el.innerHTML = directPeers.map(p => {
    const icon = p.kind === "mobile" ? "📱" : "💻";
    const safeId = escapeHtml(p.id);
    const safeName = escapeHtml(p.name);
    return `
      <div class="peer-card" style="flex-wrap:wrap;">
        <div class="peer-info">
          <div class="peer-icon">${icon}</div>
          <div style="min-width:0;">
            <div class="peer-name">${safeName}</div>
            <div class="peer-sub">${escapeHtml(p.ip || "Wi-Fi")} • Online</div>
          </div>
        </div>
        <div style="display:flex; gap:6px; flex-wrap:wrap;">
          <button type="button" class="btn btn-sm btn-primary" data-action="direct-files" data-id="${safeId}">Send Files</button>
          <button type="button" class="btn btn-sm" data-action="direct-folder" data-id="${safeId}">Send Folder</button>
        </div>
      </div>`;
  }).join("");
}

document.getElementById("peersList").addEventListener("click", (e) => {
  const btn = e.target.closest("button[data-action]");
  if (!btn) return;
  if (btn.dataset.action === "direct-files") pickDirectFiles(btn.dataset.id || "");
  else if (btn.dataset.action === "direct-folder") pickDirectFolder(btn.dataset.id || "");
});

const expandedTransferIds = new Set();
let lastSentTransfers = [];
let lastReceivedTransfers = [];
let directHistoryTab = "sent";

function switchDirectHistory(tab) {
  directHistoryTab = tab;
  document.getElementById("histTabSent").classList.toggle("active", tab === "sent");
  document.getElementById("histTabReceived").classList.toggle("active", tab === "received");
  document.getElementById("sentTransfersList").classList.toggle("hidden", tab !== "sent");
  document.getElementById("receivedTransfersList").classList.toggle("hidden", tab !== "received");
}

function toggleTransferDetails(offerId) {
  if (expandedTransferIds.has(offerId)) expandedTransferIds.delete(offerId);
  else expandedTransferIds.add(offerId);
  renderTransferHistory(lastSentTransfers, lastReceivedTransfers);
}

function renderTransferListHtml(list, direction) {
  if (!list || !list.length) {
    return direction === "sent"
      ? `<div class="empty-state" style="padding:18px;">No sent transfers yet. Select an online device above to send multiple files!</div>`
      : `<div class="empty-state" style="padding:18px;">No received transfers yet.</div>`;
  }
  const labels = {
    uploading: "Uploading...",
    pending: "Waiting for accept...",
    accepted: direction === "received" ? "Accepted & Saved ✓" : "Accepted & Downloading ✓",
    completed: "Completed ✓",
    declined: "Declined ✕"
  };
  return list.map(s => {
    const isOpen = expandedTransferIds.has(s.id);
    const safeId = escapeHtml(s.id);
    const peerPrefix = direction === "received"
      ? `From ${escapeHtml(s.from_name || "Device")}`
      : `To ${escapeHtml(s.to_name || "Device")}`;
    const headerLabel = (s.is_folder && s.folder_name)
      ? `${peerPrefix} • 📁 ${escapeHtml(s.folder_name)} (${s.file_count} file${s.file_count === 1 ? "" : "s"})`
      : `${peerPrefix} • ${s.file_count} file${s.file_count === 1 ? "" : "s"}`;
    const fileItems = (s.files && s.files.length)
      ? s.files
      : (s.file_names || []).map(n => ({ name: n, size_human: "" }));
    const detailsHtml = isOpen ? `
      <div class="incoming-list" style="margin:8px 0 0; width:100%;" data-stop="1">
        ${fileItems.map(f => `
          <div class="incoming-row" title="${escapeHtml(f.name)}">
            <div class="incoming-file">
              <svg viewBox="0 0 24 24" width="13" height="13" fill="none" stroke="#94a3b8" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" style="flex-shrink:0;"><path d="M13 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V9z"/><polyline points="13 2 13 9 20 9"/></svg>
              <span class="incoming-file-name">${escapeHtml(f.name)}</span>
            </div>
            ${f.size_human ? `<span class="incoming-size">${escapeHtml(f.size_human)}</span>` : ""}
          </div>
        `).join("")}
      </div>` : "";
    return `
      <div class="file-item" style="flex-direction:column; align-items:stretch; cursor:pointer;" data-action="toggle-transfer" data-id="${safeId}">
        <div style="display:flex; align-items:center; justify-content:space-between; gap:10px; width:100%;">
          <div class="file-main">
            <div class="file-icon">${direction === "received" ? "📥" : "⚡"}</div>
            <div class="file-meta">
              <div class="file-name">${headerLabel}</div>
              <div class="file-sub">${escapeHtml(s.total_size_human)} • ${escapeHtml(labels[s.status] || s.status)}</div>
            </div>
          </div>
          <span style="color:var(--muted); font-size:0.8rem; flex-shrink:0;">${isOpen ? "▲ Hide" : "▼ Files"}</span>
        </div>
        ${detailsHtml}
      </div>`;
  }).join("");
}

["sentTransfersList", "receivedTransfersList"].forEach(listId => {
  document.getElementById(listId).addEventListener("click", (e) => {
    if (e.target.closest("[data-stop]")) return;
    const card = e.target.closest("[data-action='toggle-transfer']");
    if (card) toggleTransferDetails(card.dataset.id || "");
  });
});

function renderTransferHistory(sentList, receivedList) {
  lastSentTransfers = sentList || [];
  lastReceivedTransfers = receivedList || [];
  const sentBadge = document.getElementById("sentBadge");
  const recvBadge = document.getElementById("receivedBadge");
  if (sentBadge) sentBadge.textContent = String(lastSentTransfers.length);
  if (recvBadge) recvBadge.textContent = String(lastReceivedTransfers.length);
  const sentEl = document.getElementById("sentTransfersList");
  const recvEl = document.getElementById("receivedTransfersList");
  if (sentEl) sentEl.innerHTML = renderTransferListHtml(lastSentTransfers, "sent");
  if (recvEl) recvEl.innerHTML = renderTransferListHtml(lastReceivedTransfers, "received");
}

function showNextIncoming(incoming) {
  if (activeIncomingOffer || !incoming || !incoming.length) return;
  const offer = incoming.find(o => !handledIncomingIds.has(o.id));
  if (!offer) return;
  activeIncomingOffer = offer;
  document.getElementById("incomingFrom").textContent =
    `From ${offer.from_name} • ${offer.files.length} file${offer.files.length === 1 ? "" : "s"} • ${offer.total_size_human}`;
  const badgeEl = document.getElementById("incomingBadge");
  if (offer.is_folder && offer.folder_name) {
    badgeEl.innerHTML = `<svg viewBox="0 0 24 24" width="13" height="13" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" style="flex-shrink:0;"><path d="M22 19a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h5l2 3h9a2 2 0 0 1 2 2z"/></svg><span>${escapeHtml(offer.folder_name)}</span>`;
    badgeEl.classList.remove("hidden");
  } else {
    badgeEl.classList.add("hidden");
  }
  const folderPrefix = (offer.is_folder && offer.folder_name) ? (offer.folder_name + "/") : "";
  document.getElementById("incomingFilesList").innerHTML = offer.files.map(f => {
    const displayName = (folderPrefix && f.name.startsWith(folderPrefix))
      ? f.name.slice(folderPrefix.length)
      : f.name;
    return `
      <div class="incoming-row" title="${escapeHtml(f.name)}">
        <div class="incoming-file">
          <svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="#94a3b8" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" style="flex-shrink:0;"><path d="M13 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V9z"/><polyline points="13 2 13 9 20 9"/></svg>
          <span class="incoming-file-name">${escapeHtml(displayName)}</span>
        </div>
        <span class="incoming-size">${escapeHtml(f.size_human)}</span>
      </div>`;
  }).join("");
  document.getElementById("incomingModal").classList.add("open");
}

async function respondIncoming(action) {
  if (!activeIncomingOffer) return;
  const offer = activeIncomingOffer;
  handledIncomingIds.add(offer.id);
  activeIncomingOffer = null;
  document.getElementById("incomingModal").classList.remove("open");

  try {
    const res = await apiFetch("/api/direct/respond", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ offer_id: offer.id, peer_id: getDeviceId(), action })
    });
    if (!res.ok) throw new Error("Failed");
    const data = await res.json();
    if (action === "decline") {
      showToast("Transfer declined.");
      return;
    }
    const files = data.files || [];
    if (data.is_folder && typeof window.showDirectoryPicker === "function") {
      try {
        const rootHandle = await window.showDirectoryPicker({ mode: "readwrite" });
        showToast(`Saving folder "${data.folder_name || "folder"}"...`);
        for (const f of files) {
          const relParts = (f.rel_path || f.name).split("/").filter(Boolean);
          const fileName = relParts.pop() || f.name;
          let dirHandle = rootHandle;
          for (const dirName of relParts) {
            dirHandle = await dirHandle.getDirectoryHandle(dirName, { create: true });
          }
          const fileResp = await apiFetch(`/api/direct/file?offer_id=${encodeURIComponent(offer.id)}&file_id=${encodeURIComponent(f.file_id)}`);
          if (!fileResp.ok) throw new Error("Download failed");
          const fileHandle = await dirHandle.getFileHandle(fileName, { create: true });
          const writable = await fileHandle.createWritable();
          if (fileResp.body && fileResp.body.pipeTo) {
            await fileResp.body.pipeTo(writable);
          } else {
            await writable.write(await fileResp.blob());
            await writable.close();
          }
        }
        showToast(`Folder "${data.folder_name || "folder"}" saved!`);
        sendHeartbeat();
        return;
      } catch (fsErr) {
        if (fsErr && fsErr.name === "AbortError") {
          showToast("Folder save cancelled — downloading files directly instead.");
        }
      }
    }
    showToast(
      files.length === 1
        ? `Downloading ${files[0].name}...`
        : `Downloading ${files.length} files (allow multiple downloads if prompted)...`
    );
    files.forEach((f, idx) => {
      setTimeout(() => {
        const a = document.createElement("a");
        a.href = `/api/direct/file?offer_id=${encodeURIComponent(offer.id)}&file_id=${encodeURIComponent(f.file_id)}`;
        a.download = f.name;
        a.style.display = "none";
        document.body.appendChild(a);
        a.click();
        document.body.removeChild(a);
      }, idx * 350);
    });
  } catch (err) {
    if (err.message !== "PIN required") showToast("Could not process transfer.");
  }
}

function pickDirectFiles(peerId) {
  directTargetPeer = directPeers.find(p => p.id === peerId) || { id: peerId, name: "Device" };
  directFileInput.click();
}

function pickDirectFolder(peerId) {
  if (!("webkitdirectory" in directFolderInput)) {
    showToast("Folder selection is not supported on this browser.");
    return;
  }
  directTargetPeer = directPeers.find(p => p.id === peerId) || { id: peerId, name: "Device" };
  directFolderInput.click();
}

directFileInput.addEventListener("change", () => {
  const picked = Array.from(directFileInput.files || []);
  directFileInput.value = "";
  if (picked.length && directTargetPeer) {
    sendDirectFiles(directTargetPeer, picked, false);
  }
});

directFolderInput.addEventListener("change", () => {
  const picked = Array.from(directFolderInput.files || []);
  directFolderInput.value = "";
  if (!picked.length) {
    showToast("Selected folder is empty (no files found).");
    return;
  }
  if (directTargetPeer) {
    sendDirectFiles(directTargetPeer, picked, true);
  }
});

function sendDirectFiles(peer, list, isFolder = false) {
  const wrap = document.getElementById("directProgressWrap");
  const txt = document.getElementById("directProgressText");
  const pctEl = document.getElementById("directProgressPct");
  const fill = document.getElementById("directProgressFill");
  wrap.classList.add("active");
  isUploading = true;

  const offerId = "off_" + Date.now().toString(36) + "_" + Math.random().toString(36).slice(2, 7);
  let index = 0;

  function nextFile() {
    if (index >= list.length) {
      isUploading = false;
      txt.textContent = `Sent ${list.length} file${list.length === 1 ? "" : "s"} to ${peer.name} — waiting for accept!`;
      pctEl.textContent = "100%";
      fill.style.width = "100%";
      setTimeout(() => {
        wrap.classList.remove("active");
        fill.style.width = "0%";
      }, 1800);
      sendHeartbeat();
      return;
    }

    const file = list[index];
    const fileId = "f_" + index;
    const isLast = index === list.length - 1 ? "1" : "0";
    const relPath = (file.webkitRelativePath || "").replace(/\\/g, "/");
    const label = `(${index + 1}/${list.length}) ${relPath || file.name}`;
    txt.textContent = `Sending ${label} to ${peer.name}`;
    pctEl.textContent = "0%";
    fill.style.width = "0%";

    const startedAt = performance.now();
    const folderQ = isFolder ? `&is_folder=1&rel_path=${encodeURIComponent(relPath || file.name)}` : "";
    const url = `/api/direct/upload?offer_id=${encodeURIComponent(offerId)}&from_id=${encodeURIComponent(getDeviceId())}&from_name=${encodeURIComponent(getDeviceName())}&to_id=${encodeURIComponent(peer.id)}&file_id=${encodeURIComponent(fileId)}&name=${encodeURIComponent(file.name)}&is_last=${isLast}${folderQ}`;

    const xhr = new XMLHttpRequest();
    xhr.open("POST", url, true);
    xhr.timeout = 0;
    xhr.setRequestHeader("Content-Type", "application/octet-stream");
    if (currentBootId) xhr.setRequestHeader("X-Boot-Id", currentBootId);
    const devTok = getDeviceToken();
    if (devTok) xhr.setRequestHeader("X-Device-Token", devTok);

    xhr.upload.onprogress = (e) => {
      if (e.lengthComputable) {
        const pct = Math.round((e.loaded / e.total) * 100);
        const elapsed = Math.max(0.05, (performance.now() - startedAt) / 1000);
        const speed = e.loaded / elapsed;
        const eta = speed > 0 ? (e.total - e.loaded) / speed : 0;
        txt.textContent = `Sending ${label} • ${formatBytes(speed)}/s • ETA ${formatEta(eta)}`;
        pctEl.textContent = pct + "%";
        fill.style.width = pct + "%";
      }
    };

    xhr.onload = () => {
      if (xhr.status >= 200 && xhr.status < 300) {
        index++;
        nextFile();
      } else {
        isUploading = false;
        wrap.classList.remove("active");
        showToast(`Failed to send ${file.name}`);
      }
    };
    xhr.onerror = () => {
      isUploading = false;
      wrap.classList.remove("active");
      showToast(`Network error sending ${file.name}`);
    };
    xhr.send(file);
  }

  nextFile();
}

async function sendHeartbeat() {
  if (document.getElementById("pinModal").classList.contains("open")) return;
  try {
    const res = await fetch("/api/direct/heartbeat", {
      method: "POST",
      headers: authHeaders({ "Content-Type": "application/json" }),
      body: JSON.stringify({
        id: getDeviceId(),
        name: getDeviceName(),
        kind: detectDeviceKind()
      })
    });
    if (res.status === 401) {
      await handleUnauthorized(res);
      return;
    }
    if (!res.ok) return;
    const data = await res.json();
    if (data.peer_id) localStorage.setItem("wifishare_peer_id", data.peer_id);
    if (data.device_token) localStorage.setItem("wifishare_device_token", data.device_token);
    directPeers = data.peers || [];
    renderPeers();
    renderTransferHistory(data.sent || [], data.received || []);
    showNextIncoming(data.incoming || []);
  } catch (e) {}
}

setInterval(() => {
  if (!document.hidden) sendHeartbeat();
}, 2500);

async function checkLiveUpdates() {
  if (isUploading || document.hidden || document.getElementById("pinModal").classList.contains("open")) return;
  try {
    const res = await fetch("/api/version", { headers: authHeaders({}) });
    if (res.status === 401) {
      await handleUnauthorized(res);
      return;
    }
    if (!res.ok) return;
    const data = await res.json();
    if (lastVersion !== null && data.version !== lastVersion) {
      if (activeTab === "files") loadFiles();
      else if (activeTab === "notes") loadNotes();
    }
    lastVersion = data.version;
  } catch (e) {}
}

// Live auto-refresh across devices (1.5s + instant on tab focus/visibility)
setInterval(checkLiveUpdates, 1500);
document.addEventListener("visibilitychange", () => {
  if (!document.hidden) {
    checkLiveUpdates();
    sendHeartbeat();
  }
});
window.addEventListener("focus", () => {
  checkLiveUpdates();
  sendHeartbeat();
});

// Glowing curved falling white light-rain streaks background (PC + Mobile, 100% offline)
(function initBackground() {
  const canvas = document.getElementById("bgCanvas");
  if (!canvas || !canvas.getContext) return;
  const ctx = canvas.getContext("2d", { alpha: false });

  let w = 0, h = 0, streaks = [];

  function spawnStreak(randomY) {
    const xNorm = Math.random(); // 0..1 across top
    const speed = 1.5 + Math.random() * 2.6;
    const len = 110 + Math.random() * 210;
    const width = 0.8 + Math.random() * 1.1;
    const curve = (xNorm - 0.5) * 0.42; // curve gently outward left/right
    return {
      x0: xNorm * w,
      y: randomY ? Math.random() * (h + len) - len : -Math.random() * h * 0.6 - 40,
      speed,
      len,
      width,
      curve,
      alpha: 0.45 + Math.random() * 0.55,
    };
  }

  function resize() {
    w = canvas.width = Math.max(1, Math.floor(window.innerWidth));
    h = canvas.height = Math.max(1, Math.floor(window.innerHeight));
    const count = w <= 768 ? 40 : 78;
    streaks = Array.from({ length: count }, () => spawnStreak(true));
  }

  function streakX(s, y) {
    const progress = Math.max(0, y / Math.max(1, h));
    return s.x0 + s.curve * progress * progress * w * 0.55;
  }

  function draw() {
    ctx.fillStyle = "#000000";
    ctx.fillRect(0, 0, w, h);

    const topGlow = ctx.createRadialGradient(w * 0.5, -h * 0.08, 10, w * 0.5, h * 0.05, Math.max(w, h) * 0.52);
    topGlow.addColorStop(0, "rgba(180, 195, 220, 0.22)");
    topGlow.addColorStop(0.45, "rgba(90, 100, 120, 0.07)");
    topGlow.addColorStop(1, "rgba(0, 0, 0, 0)");
    ctx.fillStyle = topGlow;
    ctx.fillRect(0, 0, w, h);

    for (let i = 0; i < streaks.length; i++) {
      const s = streaks[i];
      const yHead = s.y;
      const yTail = yHead - s.len;
      const xHead = streakX(s, yHead);
      const xTail = streakX(s, yTail);
      const yMid = (yHead + yTail) * 0.5;
      const xMid = streakX(s, yMid);

      const grad = ctx.createLinearGradient(xTail, yTail, xHead, yHead);
      grad.addColorStop(0, "rgba(255, 255, 255, 0)");
      grad.addColorStop(0.55, `rgba(215, 225, 240, ${(s.alpha * 0.35).toFixed(3)})`);
      grad.addColorStop(1, `rgba(255, 255, 255, ${(s.alpha * 0.92).toFixed(3)})`);

      ctx.beginPath();
      ctx.moveTo(xTail, yTail);
      ctx.quadraticCurveTo(xMid, yMid, xHead, yHead);
      ctx.strokeStyle = grad;
      ctx.lineWidth = s.width;
      ctx.stroke();

      if (yHead >= -10 && yHead <= h + 10) {
        const dotGlow = ctx.createRadialGradient(xHead, yHead, 0, xHead, yHead, 7.5);
        dotGlow.addColorStop(0, `rgba(255, 255, 255, ${s.alpha.toFixed(3)})`);
        dotGlow.addColorStop(0.35, `rgba(230, 240, 255, ${(s.alpha * 0.55).toFixed(3)})`);
        dotGlow.addColorStop(1, "rgba(255, 255, 255, 0)");
        ctx.fillStyle = dotGlow;
        ctx.beginPath();
        ctx.arc(xHead, yHead, 7.5, 0, Math.PI * 2);
        ctx.fill();

        ctx.fillStyle = `rgba(255, 255, 255, ${s.alpha.toFixed(3)})`;
        ctx.beginPath();
        ctx.arc(xHead, yHead, 1.8, 0, Math.PI * 2);
        ctx.fill();
      }

      s.y += s.speed;
      if (yTail > h + 40) streaks[i] = spawnStreak(false);
    }
  }

  function loop() {
    if (!document.hidden) draw();
    requestAnimationFrame(loop);
  }

  window.addEventListener("resize", resize);
  resize();
  draw();
  requestAnimationFrame(loop);
})();


</script>
</body>
</html>
"""


def make_handler(
    share_dir: Path,
    pin: str | None,
    notes_store: NotesStore,
    direct_mgr: DirectTransferManager,
    primary_url: str = "http://localhost:8000",
    use_https: bool = False,
    ca_cert_path: Path | None = None,
    allowed_hosts: set[str] | None = None,
    min_free_bytes: int = 100 * 1024 * 1024,
):
    version_lock = threading.Lock()
    upload_lock = threading.Lock()
    state = {"version": 1}
    boot_id = uuid.uuid4().hex[:12]
    sessions = SessionManager()
    rate_limiter = PinRateLimiter()
    valid_hosts = allowed_hosts or {"localhost", "127.0.0.1", "::1"}

    def has_enough_disk(path: Path, incoming_bytes: int = 0) -> bool:
        if min_free_bytes <= 0:
            return True
        try:
            free = shutil.disk_usage(path).free
            return (free - incoming_bytes) >= min_free_bytes
        except OSError:
            return True

    def bump_version():
        with version_lock:
            state["version"] += 1

    def compute_live_version() -> str:
        with version_lock:
            v = state["version"]
        count = 0
        max_mtime = 0
        total_size = 0
        try:
            for root_dir, dirs, files in os.walk(share_dir):
                dirs[:] = [d for d in dirs if not d.startswith(".")]
                for d in dirs:
                    count += 1
                    try:
                        st = os.stat(os.path.join(root_dir, d))
                        if st.st_mtime_ns > max_mtime:
                            max_mtime = st.st_mtime_ns
                    except OSError:
                        pass
                for f in files:
                    if f.endswith(".uploading"):
                        continue
                    count += 1
                    try:
                        st = os.stat(os.path.join(root_dir, f))
                        total_size += st.st_size
                        if st.st_mtime_ns > max_mtime:
                            max_mtime = st.st_mtime_ns
                    except OSError:
                        pass
        except OSError:
            pass
        return f"{v}:{count}:{total_size}:{max_mtime}"

    class WiFiShareHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        _last_tls_notice = 0.0
        _tls_failed = False

        def setup(self):
            self.connection = self.request
            self._tls_failed = False
            try:
                self.connection.settimeout(30.0)
            except OSError:
                pass
            if use_https and isinstance(self.connection, ssl.SSLSocket):
                try:
                    self.connection.do_handshake()
                except (ssl.SSLError, OSError, TimeoutError) as exc:
                    if "HTTP_REQUEST" in str(exc):
                        now = time.time()
                        if now - WiFiShareHandler._last_tls_notice > 2.0:
                            WiFiShareHandler._last_tls_notice = now
                            ts = f"\033[90m[{time.strftime('%H:%M:%S')}]\033[0m"
                            ip = f"\033[37m{self.address_string():<15}\033[0m"
                            sys.stdout.write(f"  {ts} {ip} \033[91m[!] Browser used HTTP -> open {primary_url}\033[0m\n")
                            sys.stdout.flush()
                    self._tls_failed = True
                    return
            super().setup()

        def handle(self):
            if self._tls_failed:
                return
            try:
                super().handle()
            except (ConnectionResetError, ConnectionAbortedError, BrokenPipeError, ssl.SSLError, TimeoutError):
                pass

        def finish(self):
            if self._tls_failed:
                return
            try:
                super().finish()
            except (ConnectionResetError, ConnectionAbortedError, BrokenPipeError, ssl.SSLError, TimeoutError, OSError):
                pass

        def handle_one_request(self):
            # Cleanly detect accidental HTTPS (TLS ClientHello starts with 0x16 0x03)
            # instead of spamming garbage bytes and 400 Bad request version logs.
            if not use_https:
                try:
                    peeked = self.connection.recv(2, socket.MSG_PEEK)
                    if len(peeked) >= 2 and peeked[0] == 0x16 and peeked[1] == 0x03:
                        now = time.time()
                        if now - WiFiShareHandler._last_tls_notice > 2.0:
                            WiFiShareHandler._last_tls_notice = now
                            sys.stdout.write(
                                f"[{time.strftime('%H:%M:%S')}] {self.address_string()} "
                                f"- Tried HTTPS on HTTP server. Open {primary_url} (or restart with --https)\n"
                            )
                            sys.stdout.flush()
                        self.close_connection = True
                        return
                except OSError:
                    self.close_connection = True
                    return
            try:
                super().handle_one_request()
            except ssl.SSLError as exc:
                if "HTTP_REQUEST" in str(exc):
                    now = time.time()
                    if now - WiFiShareHandler._last_tls_notice > 2.0:
                        WiFiShareHandler._last_tls_notice = now
                        ts = f"\033[90m[{time.strftime('%H:%M:%S')}]\033[0m"
                        ip = f"\033[37m{self.address_string():<15}\033[0m"
                        sys.stdout.write(f"  {ts} {ip} \033[91m[!] Browser used HTTP -> open {primary_url}\033[0m\n")
                        sys.stdout.flush()
                self.close_connection = True
            except (ConnectionResetError, ConnectionAbortedError, BrokenPipeError, TimeoutError):
                # Normal when a mobile browser closes an idle keep-alive connection.
                self.close_connection = True

        def log_message(self, format, *args):
            msg = format % args
            # Suppress noisy TLS handshake errors & routine background polling
            if "\x16\x03" in msg:
                return
            if ("/api/version " in msg or "/api/direct/heartbeat " in msg or "/api/list" in msg or "/api/qr " in msg or "/api/notes " in msg) and (" 200 " in msg or " 401 " in msg):
                return
            if "/favicon.ico" in msg:
                return
            ts = f"\033[90m[{time.strftime('%H:%M:%S')}]\033[0m"
            ip = f"\033[37m{self.address_string():<15}\033[0m"

            if " 40" in msg or " 50" in msg:
                sys.stdout.write(f"  {ts} {ip} \033[91m[!] {msg}\033[0m\n")
            elif '"/api/upload' in msg:
                sys.stdout.write(f"  {ts} {ip} \033[97m[UP]\033[0m \033[37mUploaded file\033[0m\n")
            elif '"/api/direct/upload' in msg:
                sys.stdout.write(f"  {ts} {ip} \033[97m[>>]\033[0m \033[37mDirect send file\033[0m\n")
            elif '"/api/direct/respond' in msg:
                sys.stdout.write(f"  {ts} {ip} \033[97m[>>]\033[0m \033[37mDirect transfer response\033[0m\n")
            elif '"/api/file' in msg or '"/api/direct/file' in msg:
                sys.stdout.write(f"  {ts} {ip} \033[97m[DN]\033[0m \033[37mDownloaded file\033[0m\n")
            elif '"/api/zip' in msg or '"/api/direct/zip' in msg:
                sys.stdout.write(f"  {ts} {ip} \033[97m[DN]\033[0m \033[37mDownloaded ZIP\033[0m\n")
            elif '"/api/clear' in msg or '"/api/delete' in msg:
                sys.stdout.write(f"  {ts} {ip} \033[90m[DEL] Deleted item(s)\033[0m\n")
            elif '"GET / ' in msg and " 200 " in msg:
                sys.stdout.write(f"  {ts} {ip} \033[97m[OK]\033[0m \033[37mOpened WiFiShare UI\033[0m\n")
            else:
                sys.stdout.write(f"  {ts} {ip} \033[90m{msg}\033[0m\n")
            sys.stdout.flush()

        def send_json(self, payload: dict, status: int = HTTPStatus.OK, cookies: list[str] | None = None, extra_headers: dict[str, str] | None = None):
            body = json.dumps(payload).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            if cookies:
                for c in cookies:
                    self.send_header("Set-Cookie", c)
            if extra_headers:
                for k, v in extra_headers.items():
                    self.send_header(k, v)
            if self.close_connection:
                self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)

        def _parse_cookies(self) -> SimpleCookie:
            cookie = SimpleCookie()
            raw = self.headers.get("Cookie", "")
            if raw:
                try:
                    cookie.load(raw)
                except Exception:
                    pass
            return cookie

        def _cookie_str(self, name: str, value: str, max_age: int | None = None) -> str:
            parts = [f"{name}={value}", "HttpOnly", "SameSite=Strict", "Path=/"]
            if use_https:
                parts.append("Secure")
            if max_age is not None:
                parts.append(f"Max-Age={max_age}")
            return "; ".join(parts)

        def _extract_host(self, raw_host: str) -> str:
            h = (raw_host or "").strip().lower()
            if h.startswith("["):
                end = h.find("]")
                return h[1:end] if end != -1 else h
            return h.split(":", 1)[0]

        def check_host_and_origin(self, require_same_origin: bool = False) -> bool:
            host_hdr = self.headers.get("Host", "")
            hostname = self._extract_host(host_hdr)
            if hostname and hostname not in valid_hosts:
                self.close_connection = True
                self.send_json({"error": "Forbidden Host"}, HTTPStatus.FORBIDDEN)
                return False
            if require_same_origin:
                origin = self.headers.get("Origin", "").strip()
                if origin:
                    parsed_o = urllib.parse.urlparse(origin)
                    origin_host = (parsed_o.hostname or "").lower()
                    if not origin_host or origin_host not in valid_hosts or (hostname and origin_host != hostname):
                        self.close_connection = True
                        self.send_json({"error": "Forbidden Origin"}, HTTPStatus.FORBIDDEN)
                        return False
            return True

        def is_authorized(self) -> bool:
            if not pin:
                return True
            header_boot = self.headers.get("X-Boot-Id", "")
            if header_boot and header_boot != boot_id:
                return False
            cookies = self._parse_cookies()
            morsel = cookies.get("wifishare_session")
            token = morsel.value if morsel else None
            return sessions.verify(token)

        def require_auth(self) -> bool:
            if self.is_authorized():
                return True
            # Close keep-alive socket so an unread POST body cannot corrupt the next request
            self.close_connection = True
            self.send_json({"error": "Authentication required", "boot_id": boot_id}, HTTPStatus.UNAUTHORIZED)
            return False

        def get_direct_peer_id(self) -> str | None:
            hdr_tok = self.headers.get("X-Device-Token", "").strip()
            if hdr_tok:
                verified = direct_mgr.verify_device_token(hdr_tok)
                if verified:
                    return verified
            cookies = self._parse_cookies()
            morsel = cookies.get("wifishare_device")
            if morsel:
                return direct_mgr.verify_device_token(morsel.value)
            return None

        def read_json_body(self) -> dict | None:
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                return None
            if length > 5 * 1024 * 1024:
                return None
            raw = self.rfile.read(length) if length > 0 else b"{}"
            try:
                return json.loads(raw.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                return None

        def do_GET(self):
            if not self.check_host_and_origin(require_same_origin=False):
                return
            parsed = urllib.parse.urlparse(self.path)
            query = urllib.parse.parse_qs(parsed.query)
            route = parsed.path

            if route == "/favicon.ico":
                self.send_response(HTTPStatus.NO_CONTENT)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return

            if route in ("/", "/index.html"):
                body = INDEX_HTML.replace("__BOOT_ID__", boot_id, 1).encode("utf-8")
                self.send_response(HTTPStatus.OK)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(body)
                return

            if route == "/api/auth-status":
                self.send_json({
                    "pin_required": bool(pin),
                    "authenticated": self.is_authorized(),
                    "boot_id": boot_id,
                })
                return

            if route == "/api/qr":
                svg = ""
                if make_qr_svg is not None:
                    try:
                        svg = make_qr_svg(primary_url, box_size=210)
                    except ValueError:
                        svg = ""
                self.send_json({"url": primary_url, "svg": svg})
                return

            if route == "/api/ca.pem":
                if not ca_cert_path or not ca_cert_path.exists():
                    self.send_json({"error": "No Root CA certificate available (run with --https)"}, HTTPStatus.NOT_FOUND)
                    return
                data = ca_cert_path.read_bytes()
                self.send_response(HTTPStatus.OK)
                self.send_header("Content-Type", "application/x-pem-file")
                self.send_header("Content-Length", str(len(data)))
                self.send_header("Content-Disposition", 'attachment; filename="WiFiShare-Root-CA.pem"')
                self.end_headers()
                self.wfile.write(data)
                return

            if route == "/api/version":
                if not self.require_auth():
                    return
                self.send_json({"version": compute_live_version()})
                return

            if route == "/api/zip":
                if not self.require_auth():
                    return
                rel = (query.get("path") or [""])[0]
                target = resolve_safe_path(share_dir, rel)
                if not target or not target.exists() or not target.is_dir():
                    self.send_json({"error": "Folder not found"}, HTTPStatus.NOT_FOUND)
                    return
                zip_name = (sanitize_filename(target.name) if target != share_dir.resolve() else "shared_files") + ".zip"
                tmp_fd, tmp_path = tempfile.mkstemp(prefix="wifishare_", suffix=".zip")
                os.close(tmp_fd)
                try:
                    with zipfile.ZipFile(tmp_path, "w", compression=zipfile.ZIP_DEFLATED, allowZip64=True) as zf:
                        for root_dir, dirs, files in os.walk(target):
                            dirs[:] = [d for d in dirs if not d.startswith(".")]
                            for fname in files:
                                if fname.endswith(".uploading"):
                                    continue
                                fpath = Path(root_dir) / fname
                                arcname = fpath.relative_to(target)
                                zf.write(fpath, arcname=str(arcname))
                    file_size = os.path.getsize(tmp_path)
                    encoded_name = urllib.parse.quote(zip_name)
                    self.send_response(HTTPStatus.OK)
                    self.send_header("Content-Type", "application/zip")
                    self.send_header("Content-Length", str(file_size))
                    self.send_header("Content-Disposition", f"attachment; filename*=UTF-8''{encoded_name}")
                    self.end_headers()
                    with open(tmp_path, "rb") as f:
                        while True:
                            chunk = f.read(CHUNK_SIZE)
                            if not chunk:
                                break
                            self.wfile.write(chunk)
                except (BrokenPipeError, ConnectionResetError):
                    pass
                finally:
                    try:
                        os.unlink(tmp_path)
                    except OSError:
                        pass
                return

            if route == "/api/tree":
                if not self.require_auth():
                    return
                rel = (query.get("path") or [""])[0]
                target = resolve_safe_path(share_dir, rel)
                if not target or not target.exists() or not target.is_dir():
                    self.send_json({"error": "Folder not found"}, HTTPStatus.NOT_FOUND)
                    return
                root_resolved = share_dir.resolve()
                files_list = []
                for root_dir, dirs, files in os.walk(target):
                    dirs[:] = sorted(d for d in dirs if not d.startswith("."))
                    for fname in sorted(files):
                        if fname.startswith(".") or fname.endswith(".uploading"):
                            continue
                        fpath = Path(root_dir) / fname
                        rel_file = fpath.relative_to(root_resolved).as_posix()
                        files_list.append({"path": rel_file, "name": fname})
                self.send_json({"path": rel, "files": files_list})
                return

            if route == "/api/list":
                if not self.require_auth():
                    return
                rel = (query.get("path") or [""])[0]
                target = resolve_safe_path(share_dir, rel)
                if not target or not target.exists() or not target.is_dir():
                    self.send_json({"error": "Folder not found"}, HTTPStatus.NOT_FOUND)
                    return

                items = []
                try:
                    for entry in os.scandir(target):
                        try:
                            stat = entry.stat()
                            is_dir = entry.is_dir()
                            items.append({
                                "name": entry.name,
                                "is_dir": is_dir,
                                "size": 0 if is_dir else stat.st_size,
                                "size_human": "" if is_dir else format_size(stat.st_size),
                                "modified": time.strftime("%Y-%m-%d %H:%M", time.localtime(stat.st_mtime)),
                            })
                        except OSError:
                            continue
                except OSError as exc:
                    self.send_json({"error": str(exc)}, HTTPStatus.INTERNAL_SERVER_ERROR)
                    return

                items.sort(key=lambda x: (not x["is_dir"], x["name"].lower()))
                free_bytes = shutil.disk_usage(share_dir).free
                self.send_json({
                    "path": rel,
                    "items": items,
                    "free_space": format_size(free_bytes),
                })
                return

            if route == "/api/file":
                if not self.require_auth():
                    return
                rel = (query.get("path") or [""])[0]
                download = (query.get("download") or ["0"])[0] == "1"
                target = resolve_safe_path(share_dir, rel)
                if not target or not target.exists() or not target.is_file():
                    self.send_json({"error": "File not found"}, HTTPStatus.NOT_FOUND)
                    return

                file_size = target.stat().st_size
                mime_type, _ = mimetypes.guess_type(str(target))
                if not mime_type:
                    mime_type = "application/octet-stream"

                # Support HTTP Range requests for video/audio scrubbing on mobile
                range_header = self.headers.get("Range")
                start = 0
                end = file_size - 1
                status = HTTPStatus.OK

                if range_header and range_header.startswith("bytes=") and file_size > 0:
                    spec = range_header[6:].split(",")[0].strip()
                    if "-" in spec:
                        s_part, e_part = spec.split("-", 1)
                        try:
                            if s_part:
                                start = int(s_part)
                            if e_part:
                                end = min(int(e_part), file_size - 1)
                            if 0 <= start <= end < file_size:
                                status = HTTPStatus.PARTIAL_CONTENT
                            else:
                                self.send_response(HTTPStatus.REQUESTED_RANGE_NOT_SATISFIABLE)
                                self.send_header("Content-Range", f"bytes */{file_size}")
                                self.send_header("Content-Length", "0")
                                self.end_headers()
                                return
                        except ValueError:
                            start, end = 0, file_size - 1

                content_length = max(0, end - start + 1) if file_size > 0 else 0
                encoded_name = urllib.parse.quote(target.name)
                disposition = "attachment" if download else "inline"

                self.send_response(status)
                self.send_header("Content-Type", mime_type)
                self.send_header("Content-Length", str(content_length))
                self.send_header("Accept-Ranges", "bytes")
                self.send_header(
                    "Content-Disposition",
                    f"{disposition}; filename*=UTF-8''{encoded_name}",
                )
                if status == HTTPStatus.PARTIAL_CONTENT:
                    self.send_header("Content-Range", f"bytes {start}-{end}/{file_size}")
                self.end_headers()

                try:
                    with open(target, "rb") as f:
                        f.seek(start)
                        remaining = content_length
                        while remaining > 0:
                            chunk = f.read(min(CHUNK_SIZE, remaining))
                            if not chunk:
                                break
                            self.wfile.write(chunk)
                            remaining -= len(chunk)
                except (BrokenPipeError, ConnectionResetError):
                    pass
                return

            if route == "/api/direct/zip":
                if not self.require_auth():
                    return
                peer_id = self.get_direct_peer_id()
                if not peer_id:
                    self.send_json({"error": "Missing or invalid device token"}, HTTPStatus.FORBIDDEN)
                    return
                offer_id = (query.get("offer_id") or [""])[0]
                info = direct_mgr.get_offer_zip_info(offer_id, peer_id)
                if not info:
                    self.send_json({"error": "Direct folder not found, not accepted, or unauthorized"}, HTTPStatus.FORBIDDEN)
                    return
                zip_name, entries = info
                tmp_fd, tmp_path = tempfile.mkstemp(prefix="wifishare_direct_", suffix=".zip")
                os.close(tmp_fd)
                stream_ok = False
                try:
                    with zipfile.ZipFile(tmp_path, "w", compression=zipfile.ZIP_DEFLATED, allowZip64=True) as zf:
                        for fpath, arcname in entries:
                            zf.write(fpath, arcname=arcname)
                    file_size = os.path.getsize(tmp_path)
                    encoded_name = urllib.parse.quote(zip_name)
                    self.send_response(HTTPStatus.OK)
                    self.send_header("Content-Type", "application/zip")
                    self.send_header("Content-Length", str(file_size))
                    self.send_header("Content-Disposition", f"attachment; filename*=UTF-8''{encoded_name}")
                    self.end_headers()
                    with open(tmp_path, "rb") as f:
                        while True:
                            chunk = f.read(CHUNK_SIZE)
                            if not chunk:
                                break
                            self.wfile.write(chunk)
                    stream_ok = True
                except (BrokenPipeError, ConnectionResetError):
                    pass
                finally:
                    try:
                        os.unlink(tmp_path)
                    except OSError:
                        pass
                    if stream_ok:
                        direct_mgr.cleanup(offer_id, peer_id)
                return

            if route == "/api/direct/file":
                if not self.require_auth():
                    return
                peer_id = self.get_direct_peer_id()
                if not peer_id:
                    self.send_json({"error": "Missing or invalid device token"}, HTTPStatus.FORBIDDEN)
                    return
                offer_id = (query.get("offer_id") or [""])[0]
                file_id = (query.get("file_id") or [""])[0]
                found = direct_mgr.get_file(offer_id, file_id, peer_id)
                if not found:
                    self.send_json({"error": "Direct file not found, not accepted, or unauthorized"}, HTTPStatus.FORBIDDEN)
                    return
                fpath, fname = found
                file_size = fpath.stat().st_size
                mime_type, _ = mimetypes.guess_type(fname)
                encoded_name = urllib.parse.quote(fname)
                self.send_response(HTTPStatus.OK)
                self.send_header("Content-Type", mime_type or "application/octet-stream")
                self.send_header("Content-Length", str(file_size))
                self.send_header("Content-Disposition", f"attachment; filename*=UTF-8''{encoded_name}")
                self.end_headers()
                stream_ok = False
                try:
                    with open(fpath, "rb") as f:
                        while True:
                            chunk = f.read(CHUNK_SIZE)
                            if not chunk:
                                break
                            self.wfile.write(chunk)
                    stream_ok = True
                except (BrokenPipeError, ConnectionResetError):
                    pass
                if stream_ok:
                    direct_mgr.mark_file_sent(offer_id, file_id)
                return

            if route == "/api/notes":
                if not self.require_auth():
                    return
                self.send_json({"notes": notes_store.list()})
                return

            self.send_json({"error": "Not found"}, HTTPStatus.NOT_FOUND)

        def do_POST(self):
            if not self.check_host_and_origin(require_same_origin=True):
                return
            parsed = urllib.parse.urlparse(self.path)
            query = urllib.parse.parse_qs(parsed.query)
            route = parsed.path

            if route == "/api/login":
                client_ip = self.address_string()
                wait_sec = rate_limiter.check_allowed(client_ip)
                if wait_sec > 0:
                    self.close_connection = True
                    self.send_json(
                        {"error": f"Too many wrong PIN attempts. Try again in {wait_sec}s.", "retry_after": wait_sec},
                        HTTPStatus.TOO_MANY_REQUESTS,
                        extra_headers={"Retry-After": str(wait_sec)},
                    )
                    return
                data = self.read_json_body()
                if not data:
                    self.send_json({"error": "Invalid JSON"}, HTTPStatus.BAD_REQUEST)
                    return
                submitted = str(data.get("pin", ""))
                if not pin or hmac.compare_digest(submitted, pin):
                    rate_limiter.reset(client_ip)
                    tok = sessions.create()
                    self.send_json(
                        {"ok": True, "boot_id": boot_id},
                        cookies=[self._cookie_str("wifishare_session", tok)],
                    )
                else:
                    lock_sec = rate_limiter.record_failure(client_ip)
                    self.close_connection = True
                    if lock_sec > 0:
                        self.send_json(
                            {"error": f"Too many wrong PIN attempts. Try again in {lock_sec}s.", "retry_after": lock_sec},
                            HTTPStatus.TOO_MANY_REQUESTS,
                            extra_headers={"Retry-After": str(lock_sec)},
                        )
                    else:
                        self.send_json({"error": "Incorrect PIN"}, HTTPStatus.UNAUTHORIZED)
                return

            if route == "/api/logout":
                cookies = self._parse_cookies()
                morsel = cookies.get("wifishare_session")
                if morsel:
                    sessions.revoke(morsel.value)
                self.send_json(
                    {"ok": True},
                    cookies=[self._cookie_str("wifishare_session", "", max_age=0)],
                )
                return

            if not self.require_auth():
                return

            if route == "/api/upload":
                q_name = (query.get("name") or [""])[0]
                q_path = (query.get("path") or [""])[0]
                raw_name = urllib.parse.unquote(self.headers.get("X-Filename") or q_name or "upload.bin")
                raw_path = self.headers.get("X-Path") if self.headers.get("X-Path") is not None else q_path
                filename = sanitize_filename(raw_name)
                target_dir = resolve_safe_path(share_dir, raw_path)
                if not target_dir:
                    self.send_json({"error": "Invalid target folder"}, HTTPStatus.BAD_REQUEST)
                    return
                try:
                    target_dir.mkdir(parents=True, exist_ok=True)
                except OSError as exc:
                    self.send_json({"error": f"Could not create folder: {exc}"}, HTTPStatus.INTERNAL_SERVER_ERROR)
                    return
                if not target_dir.is_dir():
                    self.send_json({"error": "Target path is not a folder"}, HTTPStatus.BAD_REQUEST)
                    return

                # Reply to Expect: 100-continue if a mobile browser sends it
                if self.headers.get("Expect", "").lower() == "100-continue":
                    self.send_response_only(HTTPStatus.CONTINUE)
                    self.end_headers()

                is_chunked = "chunked" in self.headers.get("Transfer-Encoding", "").lower()
                length = None
                if not is_chunked:
                    try:
                        length = int(self.headers.get("Content-Length", "0"))
                    except ValueError:
                        self.send_json({"error": "Invalid Content-Length"}, HTTPStatus.BAD_REQUEST)
                        return

                if not has_enough_disk(target_dir, length or 0):
                    self.close_connection = True
                    self.send_json({"error": "Insufficient free disk space"}, HTTPStatus.INSUFFICIENT_STORAGE)
                    return

                # Reserve unique destination atomically + write to unique temp file
                tmp_dest = target_dir / f".uploading_{uuid.uuid4().hex}"
                dest = None
                with upload_lock:
                    while True:
                        candidate = unique_target_path(target_dir, filename)
                        try:
                            with open(candidate, "xb"):
                                pass
                            dest = candidate
                            break
                        except FileExistsError:
                            continue

                read_chunk_size = 64 * 1024  # 64 KB for smooth SSL reads on mobile
                try:
                    written = 0
                    with open(tmp_dest, "wb") as f:
                        if is_chunked:
                            while True:
                                line = self.rfile.readline(65536).strip()
                                if not line:
                                    break
                                size_token = line.split(b";", 1)[0]
                                chunk_len = int(size_token, 16)
                                if chunk_len == 0:
                                    self.rfile.readline(65536)
                                    break
                                left = chunk_len
                                while left > 0:
                                    data = self.rfile.read(min(read_chunk_size, left))
                                    if not data:
                                        raise ConnectionResetError("Incomplete chunked upload")
                                    written += len(data)
                                    if written % (1024 * 1024) < read_chunk_size and not has_enough_disk(target_dir):
                                        raise OSError("Low disk space threshold reached")
                                    f.write(data)
                                    left -= len(data)
                                self.rfile.readline(65536)
                        else:
                            remaining = length or 0
                            while remaining > 0:
                                chunk = self.rfile.read(min(read_chunk_size, remaining))
                                if not chunk:
                                    raise ConnectionResetError("Upload ended early")
                                written += len(chunk)
                                if written % (1024 * 1024) < read_chunk_size and not has_enough_disk(target_dir):
                                    raise OSError("Low disk space threshold reached")
                                f.write(chunk)
                                remaining -= len(chunk)
                    os.replace(tmp_dest, dest)
                except (OSError, ValueError, ssl.SSLError) as exc:
                    for p_del in (tmp_dest, dest):
                        if p_del and p_del.exists():
                            try:
                                p_del.unlink()
                            except OSError:
                                pass
                    sys.stdout.write(
                        f"[{time.strftime('%H:%M:%S')}] {self.address_string()} "
                        f"- Upload error for '{filename}': {exc}\n"
                    )
                    sys.stdout.flush()
                    self.close_connection = True
                    status_code = HTTPStatus.INSUFFICIENT_STORAGE if "disk space" in str(exc).lower() else HTTPStatus.INTERNAL_SERVER_ERROR
                    try:
                        self.send_json({"error": f"Upload failed: {exc}"}, status_code)
                    except OSError:
                        pass
                    return

                bump_version()
                self.close_connection = True
                self.send_json({"ok": True, "name": dest.name, "size": dest.stat().st_size})
                return

            if route == "/api/mkdir":
                data = self.read_json_body()
                if not data:
                    self.send_json({"error": "Invalid JSON"}, HTTPStatus.BAD_REQUEST)
                    return
                parent = resolve_safe_path(share_dir, data.get("path", ""))
                folder_name = sanitize_filename(data.get("name", ""))
                if not parent or not parent.is_dir():
                    self.send_json({"error": "Parent folder not found"}, HTTPStatus.NOT_FOUND)
                    return
                new_dir = parent / folder_name
                if new_dir.exists():
                    self.send_json({"error": "Folder already exists"}, HTTPStatus.CONFLICT)
                    return
                try:
                    new_dir.mkdir(parents=False)
                except OSError as exc:
                    self.send_json({"error": str(exc)}, HTTPStatus.INTERNAL_SERVER_ERROR)
                    return
                bump_version()
                self.send_json({"ok": True, "name": folder_name})
                return

            if route == "/api/delete":
                data = self.read_json_body()
                if not data:
                    self.send_json({"error": "Invalid JSON"}, HTTPStatus.BAD_REQUEST)
                    return
                target = resolve_safe_path(share_dir, data.get("path", ""))
                if not target or target == share_dir.resolve() or not target.exists():
                    self.send_json({"error": "Item not found"}, HTTPStatus.NOT_FOUND)
                    return
                try:
                    if target.is_dir():
                        shutil.rmtree(target)
                    else:
                        target.unlink()
                except OSError as exc:
                    self.send_json({"error": str(exc)}, HTTPStatus.INTERNAL_SERVER_ERROR)
                    return
                bump_version()
                self.send_json({"ok": True})
                return

            if route == "/api/direct/heartbeat":
                data = self.read_json_body()
                if not data or not data.get("id"):
                    self.send_json({"error": "Missing device id"}, HTTPStatus.BAD_REQUEST)
                    return
                token_peer = self.get_direct_peer_id()
                info, issued_token = direct_mgr.heartbeat(
                    peer_id=str(data.get("id")),
                    name=str(data.get("name", "Device")),
                    kind=str(data.get("kind", "desktop")),
                    ip=self.address_string(),
                    token_peer_id=token_peer,
                )
                cookies = [self._cookie_str("wifishare_device", issued_token)] if issued_token else None
                self.send_json(info, cookies=cookies)
                return

            if route == "/api/direct/upload":
                token_peer = self.get_direct_peer_id()
                offer_id = (query.get("offer_id") or [""])[0]
                from_id = (query.get("from_id") or [""])[0]
                from_name = urllib.parse.unquote((query.get("from_name") or ["Device"])[0])
                to_id = (query.get("to_id") or [""])[0]
                file_id = (query.get("file_id") or ["f_0"])[0]
                filename = sanitize_filename(urllib.parse.unquote((query.get("name") or ["file.bin"])[0]))
                rel_path = urllib.parse.unquote((query.get("rel_path") or [""])[0])
                is_folder = (query.get("is_folder") or ["0"])[0] == "1"
                is_last = (query.get("is_last") or ["1"])[0] == "1"

                if not token_peer or sanitize_filename(from_id)[:48] != token_peer:
                    self.close_connection = True
                    self.send_json({"error": "Invalid or missing device token"}, HTTPStatus.FORBIDDEN)
                    return
                if not direct_mgr.can_add_file(offer_id, from_id):
                    self.close_connection = True
                    self.send_json({"error": "Only the offer sender can add files"}, HTTPStatus.FORBIDDEN)
                    return

                if not offer_id or not from_id or not to_id:
                    self.send_json({"error": "Missing direct transfer params"}, HTTPStatus.BAD_REQUEST)
                    return
                try:
                    length = int(self.headers.get("Content-Length", "0"))
                except ValueError:
                    self.send_json({"error": "Invalid Content-Length"}, HTTPStatus.BAD_REQUEST)
                    return

                if not has_enough_disk(direct_mgr.temp_dir, length):
                    self.close_connection = True
                    self.send_json({"error": "Insufficient free disk space"}, HTTPStatus.INSUFFICIENT_STORAGE)
                    return

                offer_dir = direct_mgr.temp_dir / sanitize_filename(offer_id)[:48]
                offer_dir.mkdir(parents=True, exist_ok=True)
                dest = offer_dir / f"{sanitize_filename(file_id)[:32]}_{filename}"
                try:
                    remaining = length
                    written = 0
                    with open(dest, "wb") as f:
                        while remaining > 0:
                            chunk = self.rfile.read(min(64 * 1024, remaining))
                            if not chunk:
                                raise ConnectionResetError("Direct upload ended early")
                            written += len(chunk)
                            if written % (1024 * 1024) < 64 * 1024 and not has_enough_disk(direct_mgr.temp_dir):
                                raise OSError("Low disk space threshold reached")
                            f.write(chunk)
                            remaining -= len(chunk)
                except (OSError, ssl.SSLError) as exc:
                    if dest.exists():
                        try:
                            dest.unlink()
                        except OSError:
                            pass
                    self.close_connection = True
                    status_code = HTTPStatus.INSUFFICIENT_STORAGE if "disk space" in str(exc).lower() else HTTPStatus.INTERNAL_SERVER_ERROR
                    self.send_json({"error": f"Direct upload failed: {exc}"}, status_code)
                    return

                ok_reg = direct_mgr.register_file(
                    offer_id=offer_id,
                    from_id=from_id,
                    from_name=from_name,
                    to_id=to_id,
                    file_id=file_id,
                    filename=filename,
                    size=dest.stat().st_size,
                    file_path=dest,
                    is_last=is_last,
                    rel_path=rel_path,
                    is_folder=is_folder,
                )
                if not ok_reg:
                    if dest.exists():
                        try:
                            dest.unlink()
                        except OSError:
                            pass
                    self.close_connection = True
                    self.send_json({"error": "Only the offer sender can add files"}, HTTPStatus.FORBIDDEN)
                    return
                self.close_connection = True
                self.send_json({"ok": True})
                return

            if route == "/api/direct/respond":
                token_peer = self.get_direct_peer_id()
                data = self.read_json_body()
                if not data:
                    self.send_json({"error": "Invalid JSON"}, HTTPStatus.BAD_REQUEST)
                    return
                if not token_peer or sanitize_filename(str(data.get("peer_id", "")))[:48] != token_peer:
                    self.send_json({"error": "Invalid or missing device token"}, HTTPStatus.FORBIDDEN)
                    return
                res = direct_mgr.respond(
                    offer_id=str(data.get("offer_id", "")),
                    peer_id=token_peer,
                    action=str(data.get("action", "")),
                )
                if not res:
                    self.send_json({"error": "Transfer not found or unauthorized"}, HTTPStatus.FORBIDDEN)
                    return
                self.send_json(res)
                return

            if route == "/api/direct/cleanup":
                token_peer = self.get_direct_peer_id()
                data = self.read_json_body()
                if not token_peer:
                    self.send_json({"error": "Invalid or missing device token"}, HTTPStatus.FORBIDDEN)
                    return
                if data and data.get("offer_id"):
                    if not direct_mgr.cleanup(str(data["offer_id"]), token_peer):
                        self.send_json({"error": "Transfer not found or unauthorized"}, HTTPStatus.FORBIDDEN)
                        return
                self.send_json({"ok": True})
                return

            if route == "/api/clear":
                data = self.read_json_body()
                if data is None:
                    self.send_json({"error": "Invalid JSON"}, HTTPStatus.BAD_REQUEST)
                    return
                target = resolve_safe_path(share_dir, data.get("path", ""))
                if not target or not target.exists() or not target.is_dir():
                    self.send_json({"error": "Folder not found"}, HTTPStatus.NOT_FOUND)
                    return
                deleted = 0
                for entry in list(os.scandir(target)):
                    try:
                        p = Path(entry.path)
                        if entry.is_dir():
                            shutil.rmtree(p)
                        else:
                            p.unlink()
                        deleted += 1
                    except OSError:
                        continue
                bump_version()
                self.send_json({"ok": True, "deleted": deleted})
                return

            if route == "/api/notes":
                data = self.read_json_body()
                if not data:
                    self.send_json({"error": "Invalid JSON"}, HTTPStatus.BAD_REQUEST)
                    return
                entry = notes_store.add(data.get("text", ""))
                if not entry:
                    self.send_json({"error": "Note cannot be empty"}, HTTPStatus.BAD_REQUEST)
                    return
                bump_version()
                self.send_json({"ok": True, "note": entry})
                return

            self.send_json({"error": "Not found"}, HTTPStatus.NOT_FOUND)

        def do_DELETE(self):
            if not self.check_host_and_origin(require_same_origin=True):
                return
            parsed = urllib.parse.urlparse(self.path)
            query = urllib.parse.parse_qs(parsed.query)
            if not self.require_auth():
                return
            if parsed.path == "/api/notes":
                note_id = (query.get("id") or [""])[0]
                notes_store.delete(note_id)
                bump_version()
                self.send_json({"ok": True})
                return
            self.send_json({"error": "Not found"}, HTTPStatus.NOT_FOUND)

    return WiFiShareHandler


def main():
    cfg = load_config()
    parser = argparse.ArgumentParser(description="Personal Wi-Fi file sharing server")
    parser.add_argument("--port", type=int, default=int(cfg.get("port", 8000)), help="Port to listen on")
    parser.add_argument("--dir", type=str, default=str(cfg.get("dir", "shared_files")), help="Folder to share")
    parser.add_argument("--pin", type=str, default=None, help="Optional PIN to protect access (overrides config.json)")
    parser.add_argument("--https", action="store_true", help="Enable HTTPS with a local Root CA certificate")
    parser.add_argument("--no-https", action="store_true", help="Force HTTP mode even if config.json enables HTTPS")
    parser.add_argument("--clear-on-start", action="store_true", help="Empty the shared folder automatically on startup")
    parser.add_argument("--no-clear-on-start", action="store_true", help="Keep shared files on startup even if config.json enables clear_on_start")
    parser.add_argument("--min-free-mb", type=int, default=int(cfg.get("min_free_mb", 100)), help="Minimum free disk space in MB to preserve (default: 100)")
    args = parser.parse_args()

    raw_dir = Path(args.dir)
    share_dir = raw_dir.resolve() if raw_dir.is_absolute() else (BASE_DIR / raw_dir).resolve()
    share_dir.mkdir(parents=True, exist_ok=True)
    clear_on_start = False if args.no_clear_on_start else (args.clear_on_start or bool(cfg.get("clear_on_start", False)))
    if clear_on_start:
        for entry in list(os.scandir(share_dir)):
            try:
                p = Path(entry.path)
                if entry.is_dir():
                    shutil.rmtree(p)
                else:
                    p.unlink()
            except OSError:
                pass
    notes_store = NotesStore(NOTES_FILE)
    direct_mgr = DirectTransferManager(DIRECT_TEMP_DIR)

    pin = args.pin if args.pin is not None else (str(cfg.get("pin") or "").strip() or None)
    use_https = False if args.no_https else (True if args.https else bool(cfg.get("https", True)))
    min_free_bytes = max(0, int(args.min_free_mb)) * 1024 * 1024

    ips = get_local_ips()
    allowed_hosts = {"localhost", "127.0.0.1", "::1"} | set(ips)
    ca_cert_path = None
    cert_path = None
    key_path = None
    if use_https:
        try:
            ca_cert_path, cert_path, key_path = ensure_local_ca_and_cert(ips)
        except RuntimeError as exc:
            if pin:
                print(f"\n  [!] ERROR: {exc}")
                print("  [!] Refusing to fall back to unencrypted HTTP while PIN protection is enabled.")
                print("  [!] Install 'cryptography' (pip install -r requirements.txt) or pass --no-https explicitly.\n")
                sys.exit(1)
            print(f"\n  [!] {exc}")
            print("  [!] Falling back to HTTP mode so Wifi File Share can still run.\n")
            use_https = False

    scheme = "https" if use_https else "http"
    primary_url = f"{scheme}://{ips[0]}:{args.port}"

    handler = make_handler(
        share_dir,
        pin,
        notes_store,
        direct_mgr,
        primary_url=primary_url,
        use_https=use_https,
        ca_cert_path=ca_cert_path,
        allowed_hosts=allowed_hosts,
        min_free_bytes=min_free_bytes,
    )
    class WiFiShareServer(ThreadingHTTPServer):
        daemon_threads = True
        allow_reuse_address = True

        def handle_error(self, request, client_address):
            exc = sys.exc_info()[1]
            if isinstance(exc, (ConnectionResetError, ConnectionAbortedError, BrokenPipeError, ssl.SSLError, TimeoutError)):
                return
            super().handle_error(request, client_address)

    server = WiFiShareServer(("0.0.0.0", args.port), handler)

    if use_https and cert_path and key_path:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))
        server.socket = context.wrap_socket(server.socket, server_side=True, do_handshake_on_connect=False)

    try:
        PID_FILE.write_text(str(os.getpid()), encoding="utf-8")
    except OSError:
        pass

    # Enable ANSI colors & UTF-8 box/QR characters on Windows terminals
    if os.name == "nt":
        os.system("")
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

    B = "\033[1m"
    S = "\033[37m"
    D = "\033[90m"
    W = "\033[97m"
    PILL = "\033[47;30;1m"
    R = "\033[0m"

    box_w = 74
    title_plain = "Wifi File Share  |  Personal Wi-Fi File Server"
    badge_plain = f" {scheme.upper()} ONLINE "
    inner_gap = max(2, box_w - 6 - len(title_plain) - len(badge_plain))

    print()
    print(f"  {D}╭{'─' * (box_w - 2)}╮{R}")
    print(f"  {D}│{R}  {W}{B}Wifi File Share{R}  {D}|{R}  {S}Personal Wi-Fi File Server{R}{' ' * inner_gap}{PILL}{badge_plain}{R}  {D}│{R}")
    print(f"  {D}╰{'─' * (box_w - 2)}╯{R}")

    # Side-by-side monochrome dashboard: QR code on the left, connection info on the right
    info_lines = [
        f"{W}{B}Connect Phone / Other Devices{R}",
        f"{D}Mobile URL    :{R}  {W}{B}{scheme}://{ips[0]}:{args.port}{R}",
        f"{D}This PC       :{R}  {S}{scheme}://localhost:{args.port}{R}",
        "",
        f"{D}Shared Folder :{R}  {S}{share_dir}{R}",
        f"{D}PIN Lock      :{R}  {W + B + 'ON (' + pin + ')' + R if pin else D + 'OFF (set \"pin\" in config.json)' + R}",
        f"{D}Clear on Start:{R}  {W + 'ON' + R if clear_on_start else D + 'OFF' + R}",
        "",
        f"{D}Tip: Tap 'QR / Setup' -> 'Download Trust Certificate' once.{R}",
        f"{D}Press Ctrl+C to stop the server.{R}",
    ]

    qr_lines: list[str] = []
    if make_qr_terminal is not None:
        try:
            qr_lines = make_qr_terminal(primary_url, border=1).splitlines()
        except Exception:
            qr_lines = []

    if qr_lines:
        rows = max(len(qr_lines), len(info_lines))
        pad_width = len(qr_lines[0])
        for idx in range(rows):
            left = qr_lines[idx] if idx < len(qr_lines) else (" " * pad_width)
            right = info_lines[idx] if idx < len(info_lines) else ""
            print(f"{left}    {right}")
    else:
        for line in info_lines:
            print(f"  {line}")

    print(f"\n  {D}── Live Activity {'─' * (box_w - 19)}{R}")
    sys.stdout.flush()

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down WiFiShare...")
        server.server_close()
    finally:
        direct_mgr.reset_storage()
        try:
            if PID_FILE.exists():
                PID_FILE.unlink()
        except OSError:
            pass


if __name__ == "__main__":
    main()
