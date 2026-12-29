#!/usr/bin/env python3
"""
Bitaid Home Node Desktop App — local PC control plane for Bitaid-prototype.

Runs on Windows (managing scripts/home_node.sh in WSL) or directly on Linux/WSL.
Binds strictly to 127.0.0.1 and opens a standalone desktop window (Edge/Chrome --app)
or default browser. Zero external Python dependencies (stdlib only).
"""

import argparse
import base64
import hashlib
import hmac
import json
import os
import platform
import re
import secrets
import shlex
import shutil
import subprocess
import sys
import threading
import time
import urllib.parse
import urllib.request
import webbrowser
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

IS_WINDOWS = platform.system() == "Windows"
SCRIPT_DIR = Path(__file__).resolve().parent
REPO_DIR = SCRIPT_DIR.parent
DEFAULT_PORT = 8787

ALLOWED_CHAINS = {"signet", "regtest", "public"}
ALLOWED_LOG_ROLES = {
    "core": "core.log",
    "caller": "caller.log",
    "pool1": "pool1.log",
    "pool2": "pool2.log",
    "pool3": "pool3.log",
    "pool4": "pool4.log",
    "archivist": "archivist.log",
    "arb1": "arb1.log",
    "arb2": "arb2.log",
    "arb3": "arb3.log",
    "block_producer": "block_producer.log",
}

MILESTONE_RE = re.compile(
    r"ALERT case|sealed location|accepted by|declined|ROSTER|co-signed|"
    r"incident transaction|evidence|ballot|vote|attest|broadcast|settled|PASS|FAIL",
    re.IGNORECASE,
)


try:
    from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305 as _ChaCha20Poly1305
except Exception:
    _ChaCha20Poly1305 = None


def _xor_keystream(enc_key: bytes, nonce: bytes, data: bytes) -> bytes:
    out = bytearray(len(data))
    counter = 0
    pos = 0
    while pos < len(data):
        block = hmac.new(enc_key, nonce + counter.to_bytes(4, "big"), hashlib.sha256).digest()
        chunk = data[pos : pos + 32]
        for i, b in enumerate(chunk):
            out[pos + i] = b ^ block[i]
        pos += len(chunk)
        counter += 1
    return bytes(out)


def encrypt_payout_blob(descriptor: str, passphrase: str) -> Dict[str, Any]:
    # Memory-hard scrypt (N=2^17=131072, r=8, p=1, ~0.5s on PC).
    # Prefers standard ChaCha20-Poly1305 AEAD (version 2) when `cryptography` is installed;
    # falls back to stdlib HMAC-SHA256 CTR + Encrypt-then-MAC (version 1).
    salt = secrets.token_bytes(16)
    scrypt_n = 1 << 17
    dk = hashlib.scrypt(
        passphrase.encode("utf-8"),
        salt=salt,
        n=scrypt_n,
        r=8,
        p=1,
        maxmem=256 * 1024 * 1024,
        dklen=64,
    )
    if _ChaCha20Poly1305 is not None:
        nonce = secrets.token_bytes(12)
        ct = _ChaCha20Poly1305(dk[:32]).encrypt(nonce, descriptor.encode("utf-8"), b"bitaid-payout-v2")
        return {
            "version": 2,
            "kdf": "scrypt-131072-8-1",
            "aead": "chacha20poly1305",
            "scrypt_n": scrypt_n,
            "salt_b64": base64.b64encode(salt).decode("ascii"),
            "nonce_b64": base64.b64encode(nonce).decode("ascii"),
            "ct_b64": base64.b64encode(ct).decode("ascii"),
        }
    nonce = secrets.token_bytes(16)
    enc_key, mac_key = dk[:32], dk[32:]
    ct = _xor_keystream(enc_key, nonce, descriptor.encode("utf-8"))
    tag = hmac.new(mac_key, b"bitaid-payout-v1" + salt + nonce + ct, hashlib.sha256).digest()
    return {
        "version": 1,
        "kdf": "scrypt-131072-8-1",
        "aead": "hmac-sha256-ctr-etm",
        "scrypt_n": scrypt_n,
        "salt_b64": base64.b64encode(salt).decode("ascii"),
        "nonce_b64": base64.b64encode(nonce).decode("ascii"),
        "ct_b64": base64.b64encode(ct).decode("ascii"),
        "tag_b64": base64.b64encode(tag).decode("ascii"),
    }


def decrypt_payout_blob(env: Dict[str, Any], passphrase: str) -> Optional[str]:
    try:
        ver = int(env.get("version", 1))
        scrypt_n = int(env.get("scrypt_n", 32768 if "32768" in str(env.get("kdf", "")) else 131072))
        salt = base64.b64decode(env["salt_b64"])
        nonce = base64.b64decode(env["nonce_b64"])
        ct = base64.b64decode(env["ct_b64"])
    except Exception:
        return None
    dk = hashlib.scrypt(
        passphrase.encode("utf-8"),
        salt=salt,
        n=scrypt_n,
        r=8,
        p=1,
        maxmem=256 * 1024 * 1024,
        dklen=64,
    )
    if ver == 2:
        if _ChaCha20Poly1305 is None:
            return None
        try:
            return _ChaCha20Poly1305(dk[:32]).decrypt(nonce, ct, b"bitaid-payout-v2").decode("utf-8")
        except Exception:
            return None
    try:
        tag = base64.b64decode(env["tag_b64"])
    except Exception:
        return None
    enc_key, mac_key = dk[:32], dk[32:]
    expected = hmac.new(mac_key, b"bitaid-payout-v1" + salt + nonce + ct, hashlib.sha256).digest()
    if not hmac.compare_digest(tag, expected):
        return None
    try:
        return _xor_keystream(enc_key, nonce, ct).decode("utf-8")
    except UnicodeDecodeError:
        return None


def win_to_wsl_path(path: Path) -> str:
    resolved = str(path.resolve())
    if not IS_WINDOWS:
        return resolved
    # Convert C:\Users\... -> /mnt/c/Users/...
    if len(resolved) >= 2 and resolved[1] == ":":
        drive = resolved[0].lower()
        rest = resolved[2:].replace("\\", "/")
        return f"/mnt/{drive}{rest}"
    return resolved.replace("\\", "/")


def safe_is_file(path: Path) -> bool:
    try:
        return path.is_file()
    except OSError:
        return False


def safe_stat_mtime(path: Path) -> int:
    try:
        return int(path.stat().st_mtime) if path.is_file() else 0
    except OSError:
        return 0


def find_win_dir(explicit: Optional[str]) -> Path:
    if explicit:
        return Path(explicit).resolve()
    env_dir = os.environ.get("BITAID_WIN_DIR")
    if env_dir:
        return Path(env_dir).resolve()
    # Default sibling folder used by net_pc.sh: ../Files for Claude (next to Files for Neon)
    candidate = REPO_DIR.parent.parent / "Files for Claude"
    try:
        if candidate.exists():
            return candidate
    except OSError:
        pass
    fallback = SCRIPT_DIR / "runtime"
    fallback.mkdir(parents=True, exist_ok=True)
    return fallback


_B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_SLIP132_TO_STANDARD = {
    bytes.fromhex("04b24746"): bytes.fromhex("0488b21e"),  # zpub -> xpub
    bytes.fromhex("049d7cb2"): bytes.fromhex("0488b21e"),  # ypub -> xpub
    bytes.fromhex("045f1cf6"): bytes.fromhex("043587cf"),  # vpub -> tpub
    bytes.fromhex("044a5262"): bytes.fromhex("043587cf"),  # upub -> tpub
}


def _normalize_xpub_version(xpub: str) -> str:
    """Convert SLIP-132 (zpub/ypub/vpub/upub) to standard xpub/tpub so Bitcoin Core `rawtr()` accepts it."""
    if not xpub.startswith(("zpub", "ypub", "vpub", "upub")):
        return xpub
    try:
        n = 0
        for ch in xpub:
            n = n * 58 + _B58_ALPHABET.index(ch)
        raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
        pad = len(xpub) - len(xpub.lstrip("1"))
        raw = (b"\x00" * pad) + raw
        if len(raw) != 82:
            return xpub
        payload, cksum = raw[:-4], raw[-4:]
        if hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4] != cksum:
            return xpub
        new_ver = _SLIP132_TO_STANDARD.get(payload[:4])
        if not new_ver:
            return xpub
        new_payload = new_ver + payload[4:]
        new_raw = new_payload + hashlib.sha256(hashlib.sha256(new_payload).digest()).digest()[:4]
        val = int.from_bytes(new_raw, "big")
        chars: List[str] = []
        while val > 0:
            val, rem = divmod(val, 58)
            chars.append(_B58_ALPHABET[rem])
        lz = len(new_raw) - len(new_raw.lstrip(b"\x00"))
        return ("1" * lz) + "".join(reversed(chars))
    except Exception:
        return xpub


def parse_cold_key_descriptor_parts(descriptor: str, index: int = 0) -> Tuple[str, str]:
    """
    Build `(rawtr_desc, cold_origin)` on standard BIP-86 receive branch `/0/<index>` from a
    dedicated watch-only Taproot account (`m/86'/0'/M'` or `m/86'/1'/M'`). Hardware wallets
    routinely refuse non-standard branches like `/2/*`, so bond cold keys always use `/0/i`
    on their own separate Taproot account (never reusing the payout account).
    """
    if index < 0 or index >= (1 << 31):
        raise ValueError("Invalid unhardened child index")
    s = re.sub(r"#[0-9a-zA-Z]{8}$", "", descriptor.strip())
    if not s:
        raise ValueError("Empty Taproot account descriptor or xpub/tpub")
    low = s.lower()
    if any(low.startswith(p) for p in ("wpkh(", "sh(", "wsh(", "pkh(", "combo(")):
        raise ValueError(
            "Hardware wallets require a dedicated Taproot account (m/86'/0'/M' or m/86'/1'/M') "
            "on standard /0/i receive paths — do not paste a SegWit wpkh/sh descriptor."
        )
    while True:
        m = re.match(r"^(?:tr|rawtr)\((.+)\)$", s, re.IGNORECASE)
        if not m:
            break
        s = m.group(1).strip()
    origin_bracket = ""
    om = re.match(r"^(\[[^\]]+\])(.+)$", s)
    if om:
        origin_bracket = om.group(1).strip()
        s = om.group(2).strip()
    if origin_bracket and re.search(r"/(?:44|49|84)['h]", origin_bracket, re.IGNORECASE):
        raise ValueError(
            "Use a dedicated Taproot account (m/86'/c'/M'), not an m/84' or m/49' SegWit account."
        )
    # Strip wildcard suffixes (/0/*, /1/*, /<0;1>/*, /*, /0, /1).
    base_xpub = re.sub(r"(?:/(?:<[^>]+>|0|1|\*))?(?:/\*)?$", "", s).strip()
    if base_xpub.startswith(("zpub", "vpub", "ypub", "upub")):
        raise ValueError(
            "Hardware wallets require a Taproot account xpub/tpub (m/86'/c'/M'), not a SLIP-132 SegWit zpub/vpub/ypub."
        )
    if not base_xpub.startswith(("xpub", "tpub")):
        raise ValueError("Expected a Taproot watch-only xpub/tpub or tr(...) descriptor")
    cold_origin = f"[{origin_bracket[1:-1].strip()}/0/{index}]" if origin_bracket else ""
    rawtr_desc = f"rawtr({origin_bracket}{base_xpub}/0/{index})"
    return rawtr_desc, cold_origin


def empty_unknown_pool_health_report(epoch_blocks: int = 2016, window: int = 6) -> Dict[str, Any]:
    """Fail-closed Spec B.1 report when the node or RPC is offline or no watch file exists."""
    eb = max(1, int(epoch_blocks or 2016))
    win = max(1, int(window or 6))
    return {
        "schema": 1,
        "epoch_blocks": eb,
        "window_epochs": win,
        "current_height": None,
        "current_epoch": None,
        "has_data": False,
        "total_spends": 0,
        "backup_doors": {
            "preferred": "unknown",
            "preferred_detail": "Nothing received from the pool yet.",
            "fallback": "unknown",
            "fallback_detail": "Nothing received about the backup committee yet.",
            "stall_exit_state": "unknown",
            "stall_exit_label": "Not known yet",
            "committee_active": None,
            "committee_threshold": None,
            "committee_total": None,
            "committee_missing": None,
            "needs_refresh_before_next_alert": False,
            "ordinary_incident_intact": True,
            "recovery_fallback_height": None,
            "blocks_until_recovery": None,
            "recovery_note": (
                "Wallet recovery maturity unknown (no output descriptor loaded). "
                "Early cooperative withdrawal still requires the pool."
            ),
        },
        "rows": [],
        "generations": [],
        "caveats": [
            "Using the backup proves neither a fault in the pool nor a dishonest member.",
            "If the whole pool is down, there may be no payments to count.",
            "A pool taken over by dishonest members may give no warning here.",
            "Withdrawal tests are not counted here.",
            "Withdrawing early still needs the pool, until your wallet's own recovery time arrives.",
        ],
    }


def _cold_account_base_fp(descriptor: str) -> str:
    rawtr_desc, _ = parse_cold_key_descriptor_parts(descriptor, index=0)
    # rawtr([fp/path]xpub/0/0) -> strip wrapper and /0/0 so descriptor formatting variants match.
    inner = rawtr_desc[len("rawtr("):-1]
    base = re.sub(r"/0/0$", "", inner)
    return hashlib.sha256(base.encode("utf-8")).hexdigest()[:16]


def compute_fallback_status(
    fallback_height: int,
    tip_height: int,
    hold_blocks: int = 12_960,
    warn_window_blocks: int = 4_320,
) -> Dict[str, Any]:
    """Compute 365-day fallback / 90-day cutoff reminder metrics matching `relock::fallback_status`."""
    fb = max(0, int(fallback_height or 0))
    tip = max(0, int(tip_height or 0))
    if fb <= 0:
        return {
            "active": False,
            "fallback_height": 0,
            "tip_height": tip,
            "cutoff_height": 0,
            "blocks_until_cutoff": 0,
            "days_until_cutoff": 0.0,
            "relock_recommended": False,
            "expired_for_new_cases": False,
        }
    cutoff = max(0, fb - hold_blocks)
    until_cutoff = max(0, cutoff - tip)
    return {
        "active": True,
        "fallback_height": fb,
        "tip_height": tip,
        "cutoff_height": cutoff,
        "blocks_until_cutoff": until_cutoff,
        "days_until_cutoff": round(until_cutoff / 144.0, 1),
        "relock_recommended": until_cutoff <= warn_window_blocks,
        "expired_for_new_cases": tip >= cutoff,
    }


class CoreController:
    def __init__(self, repo_dir: Path, win_dir: Path, wsl_repo: Optional[str] = None):
        self.repo_dir = repo_dir
        self.win_dir = win_dir
        self.wsl_repo = wsl_repo or os.environ.get("BITAID_WSL_REPO", "").strip()
        self.log_dir = win_dir / "pc_logs"
        self.lock = threading.Lock()
        self.action_state = "idle"
        self.action_name = ""
        self.action_lines: List[str] = []
        self.action_started_at: float = 0.0
        self.action_exit_code: Optional[int] = None
        self.active_proc: Optional[subprocess.Popen] = None
        self.last_chain = "signet"
        self.last_block = 20
        self.keep_awake_active = False
        self.started_at = time.time()

    def _wrap_repo_cmd(self, cmd: str) -> str:
        fallback_wsl = win_to_wsl_path(self.repo_dir)
        if self.wsl_repo:
            return f'cd "{self.wsl_repo}" && {cmd}'
        # Prefer ~/Bitaid-prototype if it holds the compiled release binary (matches PC_20.bat)
        return (
            f'if [ -x "$HOME/Bitaid-prototype/target/release/bitaid-node" ]; then '
            f'cd "$HOME/Bitaid-prototype"; else cd "{fallback_wsl}"; fi && {cmd}'
        )

    def _run_sh(self, cmd: str, timeout: int = 12) -> Tuple[int, str]:
        # Pass UTF-8 LF-only bytes via stdin (`bash -l -s`) so Windows never injects CR (\r) or mangles quotes.
        full_bytes = ("set -o pipefail\n" + self._wrap_repo_cmd(cmd) + "\n").replace("\r\n", "\n").encode("utf-8")
        if IS_WINDOWS:
            argv = ["wsl.exe", "bash", "-l", "-s"]
            creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        else:
            argv = ["bash", "-l", "-s"]
            creationflags = 0
        try:
            res = subprocess.run(
                argv,
                input=full_bytes,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                timeout=timeout,
                creationflags=creationflags,
            )
            return res.returncode, res.stdout.decode("utf-8", errors="replace")
        except subprocess.TimeoutExpired:
            return 124, "Timed out waiting for shell command"
        except FileNotFoundError as exc:
            return 127, f"Shell runtime not found: {exc}"
        except Exception as exc:
            return 1, f"Command error: {exc}"

    def start_async_action(self, name: str, cmd: str) -> Tuple[bool, str]:
        with self.lock:
            if self.action_state == "running":
                return False, f"Another action ({self.action_name}) is already running"
            self.action_state = "running"
            self.action_name = name
            self.action_lines = [f"$ {name}", ""]
            self.action_started_at = time.time()
            self.action_exit_code = None

        def worker() -> None:
            full_bytes = ("set -o pipefail\n" + self._wrap_repo_cmd(cmd) + "\n").replace("\r\n", "\n").encode("utf-8")
            if IS_WINDOWS:
                argv = ["wsl.exe", "bash", "-l", "-s"]
                creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
            else:
                argv = ["bash", "-l", "-s"]
                creationflags = 0
            try:
                proc = subprocess.Popen(
                    argv,
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT,
                    creationflags=creationflags,
                )
                assert proc.stdin is not None
                proc.stdin.write(full_bytes)
                proc.stdin.close()
                with self.lock:
                    self.active_proc = proc
                assert proc.stdout is not None
                for raw_line in proc.stdout:
                    cleaned = raw_line.decode("utf-8", errors="replace").rstrip("\r\n")
                    with self.lock:
                        self.action_lines.append(cleaned)
                        if len(self.action_lines) > 600:
                            self.action_lines = self.action_lines[-500:]
                rc = proc.wait()
                with self.lock:
                    self.action_exit_code = rc
                    self.action_state = "done" if rc == 0 else "error"
                    self.active_proc = None
                    self.action_lines.append(f"\n[exit code {rc}]")
            except Exception as exc:
                with self.lock:
                    self.action_lines.append(f"[error: {exc}]")
                    self.action_exit_code = 1
                    self.action_state = "error"
                    self.active_proc = None

        threading.Thread(target=worker, daemon=True).start()
        return True, f"Started {name}"

    def read_app_light_txt(self) -> Dict[str, str]:
        info: Dict[str, str] = {}
        txt_path = self.win_dir / "app_light.txt"
        if not safe_is_file(txt_path):
            return info
        try:
            for raw in txt_path.read_text(encoding="utf-8", errors="replace").splitlines():
                if ":" in raw:
                    k, v = raw.split(":", 1)
                    info[k.strip().lower().replace(" ", "_")] = v.strip()
        except OSError:
            pass
        return info

    def probe_wsl_runtime(self) -> Dict[str, Any]:
        # Single fast shell probe for running processes, paired keys, pending tokens, and block height.
        probe_script = r"""
echo "===PROCS==="
ps -eo args 2>/dev/null | grep -E 'bitaid-node|bitcoind|tor -f|block_producer\.sh' | grep -v grep || true
echo "===OWNKEYS==="
cat "$HOME/bitaid-light/own.keys" 2>/dev/null || true
echo "===PENDING==="
wc -l < "$HOME/bitaid-light/pending_pair.tok" 2>/dev/null || echo 0
echo "===CHAIN==="
B="$HOME/bitcoin-31.1/bin/bitcoin-cli"
if [ -x "$B" ]; then
  if H=$("$B" -signet -signetchallenge=51 -datadir="$HOME/bitaid-signet" -rpcuser=bitaid -rpcpassword=regtest -rpcport=18443 getblockcount 2>/dev/null); then
    echo "signet:$H"
  elif H=$("$B" -regtest -datadir="$HOME/bitaid-regtest" -rpcuser=bitaid -rpcpassword=regtest -rpcport=18443 getblockcount 2>/dev/null); then
    echo "regtest:$H"
  else
    echo "offline:0"
  fi
else
  echo "offline:0"
fi
"""
        rc, out = self._run_sh(probe_script, timeout=8)
        result: Dict[str, Any] = {
            "wsl_ok": rc == 0,
            "services": {
                "bitcoind": False,
                "tor": False,
                "core": False,
                "pool1": False,
                "pool2": False,
                "pool3": False,
                "pool4": False,
                "archivist": False,
                "arb1": False,
                "arb2": False,
                "arb3": False,
                "block_producer": False,
                "caller": False,
            },
            "paired_keys": [],
            "pending_tokens": 0,
            "chain": "offline",
            "block_height": 0,
        }
        if rc != 0:
            result["probe_error"] = out.strip()[:240]
            return result

        section = ""
        for line in out.splitlines():
            s = line.strip()
            if s in ("===PROCS===", "===OWNKEYS===", "===PENDING===", "===CHAIN==="):
                section = s
                continue
            if not s:
                continue
            if section == "===PROCS===":
                if "bitcoind" in s:
                    result["services"]["bitcoind"] = True
                if "tor -f" in s:
                    result["services"]["tor"] = True
                if "block_producer.sh" in s:
                    result["services"]["block_producer"] = True
                if "--name core-pc" in s or "--role core" in s:
                    result["services"]["core"] = True
                for i in (1, 2, 3, 4):
                    if f"--name pool{i}-pc" in s:
                        result["services"][f"pool{i}"] = True
                if "--role archivist" in s:
                    result["services"]["archivist"] = True
                for i in (1, 2, 3):
                    if f"--name arb{i}-pc" in s:
                        result["services"][f"arb{i}"] = True
                if "--role caller" in s:
                    result["services"]["caller"] = True
            elif section == "===OWNKEYS===":
                if re.fullmatch(r"[0-9a-fA-F]{64}", s):
                    result["paired_keys"].append(s.lower())
            elif section == "===PENDING===":
                try:
                    result["pending_tokens"] = int(s)
                except ValueError:
                    pass
            elif section == "===CHAIN===":
                if ":" in s:
                    ch, h = s.split(":", 1)
                    result["chain"] = ch
                    try:
                        result["block_height"] = int(h)
                    except ValueError:
                        pass
        return result

    def get_status(self) -> Dict[str, Any]:
        probe = self.probe_wsl_runtime()
        light = self.read_app_light_txt()
        qr_path = self.win_dir / "app_light_qr.png"
        qr_available = safe_is_file(qr_path)
        qr_mtime = safe_stat_mtime(qr_path)
        onion = ""
        onion_file = self.log_dir / "onion.txt"
        if safe_is_file(onion_file):
            try:
                onion = onion_file.read_text(encoding="utf-8", errors="replace").strip()
            except OSError:
                pass
        if not onion and light.get("core_peer"):
            onion = light["core_peer"].split(":")[0]

        with self.lock:
            action = {
                "state": self.action_state,
                "name": self.action_name,
                "exit_code": self.action_exit_code,
                "tail": self.action_lines[-40:],
            }

        svcs = probe["services"]
        online = bool(svcs["core"] and svcs["bitcoind"])
        return {
            "online": online,
            "platform": platform.system(),
            "repo_dir": str(self.repo_dir),
            "win_dir": str(self.win_dir),
            "chain": probe["chain"],
            "block_height": probe["block_height"],
            "onion": onion,
            "light": light,
            "qr_available": qr_available,
            "qr_mtime": qr_mtime,
            "services": svcs,
            "paired_keys": probe["paired_keys"],
            "pending_tokens": probe["pending_tokens"],
            "wsl_ok": probe["wsl_ok"],
            "probe_error": probe.get("probe_error", ""),
            "action": action,
            "timestamp": int(time.time()),
        }

    def read_log(self, role: str, max_lines: int = 200) -> Dict[str, Any]:
        max_lines = max(20, min(max_lines, 1000))
        if role == "action":
            with self.lock:
                lines = self.action_lines[-max_lines:]
            return {"role": "action", "lines": lines, "milestones": []}

        fname = ALLOWED_LOG_ROLES.get(role)
        if not fname:
            return {"role": role, "lines": [f"Unknown log role: {role}"], "milestones": []}
        path = self.log_dir / fname
        if not safe_is_file(path):
            return {"role": role, "lines": [f"(no log file yet: {path.name})"], "milestones": []}
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
            all_lines = text.splitlines()
            tail = all_lines[-max_lines:]
            milestones = [ln for ln in all_lines if MILESTONE_RE.search(ln)][-80:] if role == "caller" else []
            return {"role": role, "lines": tail, "milestones": milestones}
        except OSError as exc:
            return {"role": role, "lines": [f"Could not read {path.name}: {exc}"], "milestones": []}

    # --- Standalone Home Node (no simulation) ---

    def _home_script_cmd(self, subcmd: str, env_vars: Optional[Dict[str, str]] = None) -> str:
        # Use local repo's home_node.sh if ~/Bitaid-prototype hasn't pulled it yet,
        # while preferring the compiled release binary from ~/Bitaid-prototype.
        # Strip CR (\r) via `tr -d '\r'` so Windows CRLF checkouts never break WSL sh.
        local_script_wsl = win_to_wsl_path(self.repo_dir / "scripts" / "home_node.sh")
        env_prefix = ""
        if env_vars:
            parts = [f"{k}={shlex.quote(str(v))}" for k, v in env_vars.items() if v is not None and str(v) != ""]
            if parts:
                env_prefix = " ".join(parts) + " "
        return (
            f'HS={shlex.quote(local_script_wsl)}; [ -f "$HS" ] || HS="scripts/home_node.sh"; '
            f'NB="target/release/bitaid-node"; '
            f'[ -x "$HOME/Bitaid-prototype/target/release/bitaid-node" ] && NB="$HOME/Bitaid-prototype/target/release/bitaid-node"; '
            f'tr -d "\\r" < "$HS" | BITAID_NODE_BIN="$NB" {env_prefix}sh -s -- {subcmd}'
        )

    def get_home_status(self) -> Dict[str, Any]:
        rc, out = self._run_sh(self._home_script_cmd("status"), timeout=10)
        with self.lock:
            action = {
                "state": self.action_state,
                "name": self.action_name,
                "exit_code": self.action_exit_code,
                "tail": self.action_lines[-30:],
            }
        if rc == 0:
            for line in reversed(out.splitlines()):
                line = line.strip()
                if line.startswith("{") and line.endswith("}"):
                    try:
                        data = json.loads(line)
                        data["wsl_ok"] = True
                        data["action"] = action
                        data["system"] = self.get_system_health()
                        act = self.parse_home_activity()
                        data["last_seen"] = act["last_seen"]
                        data["cosign_events"] = act["cosign_events"]
                        return data
                    except json.JSONDecodeError:
                        pass
        return {
            "wsl_ok": False,
            "probe_error": out.strip()[:240],
            "bitcoind_ok": False,
            "chain": "offline",
            "blocks": 0,
            "headers": 0,
            "bestblockhash": "",
            "ibd": False,
            "verificationprogress": 0.0,
            "pruned": False,
            "core_running": False,
            "tor_running": False,
            "onion": "",
            "core_pubkey": "",
            "anchor": "",
            "paired_keys": [],
            "pending_tokens": 0,
            "qr_mtime": 0,
            "configured_chain": "public",
            "wallet": "bitaid",
            "tip_sources": "",
            "action": action,
            "system": self.get_system_health(),
            "last_seen": "",
            "cosign_events": [],
            "pending_pair_requests": [],
        }

    def get_home_wallet(self) -> Dict[str, Any]:
        rc, out = self._run_sh(self._home_script_cmd("wallet"), timeout=10)
        if rc == 0:
            for line in reversed(out.splitlines()):
                line = line.strip()
                if line.startswith("{") and line.endswith("}"):
                    try:
                        data = json.loads(line)
                        data["ok"] = True
                        return data
                    except json.JSONDecodeError:
                        pass
        return {"ok": False, "error": out.strip()[:240], "confirmed": 0.0, "unconfirmed": 0.0, "immature": 0.0, "utxos": []}

    def get_home_newaddress(self) -> Dict[str, Any]:
        rc, out = self._run_sh(self._home_script_cmd("newaddress"), timeout=10)
        addr = ""
        for line in out.splitlines():
            s = line.strip()
            if s and not s.startswith(("NO_", "BITCOIN_", "error")):
                addr = s
        if rc == 0 and addr:
            return {"ok": True, "address": addr}
        return {"ok": False, "message": out.strip()[:240] or "Could not generate address"}

    def get_home_qr_bytes(self, filename: str) -> Optional[bytes]:
        if filename not in ("home_pair_qr.png", "receive_qr.png"):
            return None
        rc, out = self._run_sh(f'base64 -w 0 "$HOME/.bitaid-home/{filename}" 2>/dev/null || true', timeout=6)
        b64 = out.strip()
        if rc == 0 and b64:
            try:
                return base64.b64decode(b64)
            except Exception:
                return None
        return None

    def read_home_log(self, max_lines: int = 200) -> Dict[str, Any]:
        max_lines = max(20, min(max_lines, 1000))
        rc, out = self._run_sh(f'tail -n {max_lines} "$HOME/.bitaid-home/home_core.log" 2>/dev/null || true', timeout=6)
        lines = out.splitlines() if rc == 0 and out.strip() else ["(no home_core.log yet — start Home Node)"]
        proofs = [ln for ln in lines if re.search(r"light|pair|link up|link down|checkpoint|anchor|proof", ln, re.I)][-60:]
        return {"lines": lines, "proofs": proofs}

    def get_home_prereqs(self) -> Dict[str, Any]:
        probe = r"""
python3 - <<'PY'
import json, os, shutil, subprocess
home = os.path.expanduser("~")
paths_file = os.path.join(home, ".bitaid-home", "paths.json")
overrides = {}
if os.path.isfile(paths_file):
    try:
        loaded = json.load(open(paths_file, encoding="utf-8"))
        if isinstance(loaded, dict):
            overrides = {k: str(v).strip() for k, v in loaded.items() if v}
    except Exception:
        pass

def resolve_bin(key, exe_name, defaults):
    ov = overrides.get(key, "")
    candidates = []
    if ov:
        ov_exp = os.path.expanduser(ov)
        if os.path.isdir(ov_exp):
            candidates.append(os.path.join(ov_exp, exe_name))
        candidates.append(ov_exp)
    candidates.extend(defaults)
    for c in candidates:
        if c and os.path.isfile(c) and os.access(c, os.X_OK):
            return os.path.abspath(c)
    return ""

def run_ver(cmd):
    try:
        out = subprocess.check_output(cmd, stderr=subprocess.STDOUT, text=True, timeout=4)
        return out.splitlines()[0].strip() if out.strip() else "ok"
    except Exception:
        return ""

btc = resolve_bin("bitcoind", "bitcoind", [os.path.join(home, "bitcoin-31.1/bin/bitcoind"), shutil.which("bitcoind") or ""])
btc_ver = run_ver([btc, "-version"]) if btc else ""
tor = resolve_bin("tor", "tor", [shutil.which("tor") or ""])
tor_ver = run_ver([tor, "--version"]) if tor else ""
qr = resolve_bin("qrencode", "qrencode", [shutil.which("qrencode") or ""])
qr_ver = run_ver([qr, "--version"]) if qr else ""
node_bin = resolve_bin("bitaid_node", "bitaid-node", [
    os.path.join(home, "Bitaid-prototype/target/release/bitaid-node"),
    "target/release/bitaid-node",
    "target/debug/bitaid-node",
])
cargo = shutil.which("cargo") or (os.path.join(home, ".cargo/bin/cargo") if os.path.isfile(os.path.join(home, ".cargo/bin/cargo")) else "")
print(json.dumps({
    "wsl_ok": True,
    "bitcoind": {"ok": bool(btc), "path": btc, "override": overrides.get("bitcoind", ""), "detail": btc_ver or "Not installed (Bitcoin Core 31.1)", "can_install": True},
    "tor": {"ok": bool(tor), "path": tor, "override": overrides.get("tor", ""), "detail": tor_ver or "Not installed — run: sudo apt-get install -y tor", "can_install": False},
    "qrencode": {"ok": bool(qr), "path": qr, "override": overrides.get("qrencode", ""), "detail": qr_ver or "Not installed — run: sudo apt-get install -y qrencode", "can_install": False},
    "bitaid_node": {"ok": bool(node_bin), "path": node_bin, "override": overrides.get("bitaid_node", ""), "detail": (os.path.basename(node_bin) + " ready") if node_bin else "Not built yet", "can_install": bool(cargo)},
}))
PY
"""
        rc, out = self._run_sh(probe, timeout=10)
        if rc == 0:
            for line in reversed(out.splitlines()):
                s = line.strip()
                if s.startswith("{") and s.endswith("}"):
                    try:
                        return json.loads(s)
                    except json.JSONDecodeError:
                        pass
        return {
            "wsl_ok": False,
            "error": out.strip()[:240] or "WSL / bash not available",
            "bitcoind": {"ok": False, "path": "", "detail": "Requires WSL / Linux", "can_install": False},
            "tor": {"ok": False, "path": "", "detail": "Requires WSL / Linux", "can_install": False},
            "qrencode": {"ok": False, "path": "", "detail": "Requires WSL / Linux", "can_install": False},
            "bitaid_node": {"ok": False, "path": "", "detail": "Requires WSL / Linux", "can_install": False},
        }

    def save_prereq_path(self, key: str, path_val: str) -> Tuple[bool, str]:
        if key not in ("bitcoind", "tor", "qrencode", "bitaid_node"):
            return False, "Invalid prerequisite key"
        cleaned = path_val.strip()
        if cleaned and not re.match(r"^[~a-zA-Z0-9_./:\\ -]+$", cleaned):
            return False, "Invalid characters in path"
        # Convert Windows C:\... path to /mnt/c/... if user pasted a Windows path
        if len(cleaned) >= 2 and cleaned[1] == ":":
            cleaned = f"/mnt/{cleaned[0].lower()}" + cleaned[2:].replace("\\", "/")
        payload_b64 = base64.b64encode(json.dumps({"key": key, "path": cleaned}).encode("utf-8")).decode("ascii")
        cmd = (
            f'mkdir -p "$HOME/.bitaid-home" && python3 - {shlex.quote(payload_b64)} <<\'PY\'\n'
            'import base64, json, os, sys\n'
            'req = json.loads(base64.b64decode(sys.argv[1]).decode("utf-8"))\n'
            'p = os.path.expanduser("~/.bitaid-home/paths.json")\n'
            'data = {}\n'
            'if os.path.isfile(p):\n'
            '    try: data = json.load(open(p, encoding="utf-8"))\n'
            '    except Exception: data = {}\n'
            'if req["path"]: data[req["key"]] = req["path"]\n'
            'else: data.pop(req["key"], None)\n'
            'json.dump(data, open(p, "w", encoding="utf-8"), indent=2)\n'
            'print("SAVED")\n'
            'PY'
        )
        rc, out = self._run_sh(cmd, timeout=8)
        if rc == 0 and "SAVED" in out:
            return True, f"Updated location for {key}" if cleaned else f"Cleared custom path for {key}"
        return False, out.strip()[:200] or "Failed to save path"

    def install_prereq(self, target: str) -> Tuple[bool, str]:
        if target == "bitcoind":
            cmd = r"""
set -e
V=31.1
F="bitcoin-$V-x86_64-linux-gnu.tar.gz"
T=$(mktemp -d)
echo "Downloading Bitcoin Core $V + SHA256SUMS..."
curl -fSL "https://bitcoincore.org/bin/bitcoin-core-$V/$F" -o "$T/$F"
curl -fSL "https://bitcoincore.org/bin/bitcoin-core-$V/SHA256SUMS" -o "$T/SHA256SUMS"
echo "Verifying SHA-256 checksum..."
(cd "$T" && grep " $F$" SHA256SUMS | sha256sum -c -)
echo "Extracting to $HOME/bitcoin-$V ..."
python3 -c "import tarfile,sys; tarfile.open(sys.argv[1]).extractall(sys.argv[2])" "$T/$F" "$HOME"
chmod +x "$HOME/bitcoin-$V/bin/"* "$HOME/bitcoin-$V/libexec/"* 2>/dev/null || true
rm -rf "$T"
"$HOME/bitcoin-$V/bin/bitcoind" -version | head -1
echo "BITCOIN_CORE_INSTALLED"
"""
            return self.start_async_action("Install Bitcoin Core 31.1", cmd)
        if target == "bitaid_node":
            cmd = r"""
set -e
. "$HOME/.cargo/env" 2>/dev/null || true
echo "Building bitaid-node (release)..."
cargo build --release -p bitaid-node
echo "BITAID_NODE_BUILT"
"""
            return self.start_async_action("Build bitaid-node (release)", cmd)
        return False, f"Unknown prerequisite: {target}"

    def get_home_policy(self) -> Dict[str, Any]:
        default_policy = {
            "cosign_mode": "auto_within_limits",
            "caller_key_policy": "2of3",  # single | 2of2 | 2of3
            "max_open_cases": 1,
            "max_24h_noshow_sats": 1000000,
            "min_offer_sats": 0,
            "max_amount_sats": 1000000,  # caller per-alert escrow ceiling
            "area_lat": 13.6929,
            "area_lon": -89.2182,
            "area_radius_km": 15.0,
            "hours_start": "00:00",
            "hours_end": "23:59",
            "require_log_match": True,
        }
        rc, out = self._run_sh('cat "$HOME/.bitaid-home/policy.json" 2>/dev/null || true', timeout=6)
        if rc == 0 and out.strip():
            try:
                loaded = json.loads(out.strip())
                if isinstance(loaded, dict):
                    default_policy.update(loaded)
            except json.JSONDecodeError:
                pass
        return default_policy

    def save_home_policy(self, body: Dict[str, Any]) -> Tuple[bool, str, Dict[str, Any]]:
        try:
            mode = str(body.get("cosign_mode", "auto_within_limits"))
            if mode not in ("auto_within_limits", "manual_confirm"):
                mode = "auto_within_limits"
            ckp = str(body.get("caller_key_policy", "2of3")).strip().lower()
            if ckp not in ("single", "2of2", "2of3"):
                ckp = "2of3"
            policy = {
                "cosign_mode": mode,
                "caller_key_policy": ckp,
                "max_open_cases": max(1, min(int(body.get("max_open_cases", 1)), 10)),
                "max_24h_noshow_sats": max(10000, min(int(body.get("max_24h_noshow_sats", 1000000)), 500_000_000)),
                "min_offer_sats": max(0, min(int(body.get("min_offer_sats", 0)), 100_000_000)),
                "max_amount_sats": max(1000, min(int(body.get("max_amount_sats", 1000000)), 100_000_000)),
                "area_lat": max(-90.0, min(float(body.get("area_lat", 13.6929)), 90.0)),
                "area_lon": max(-180.0, min(float(body.get("area_lon", -89.2182)), 180.0)),
                "area_radius_km": max(0.5, min(float(body.get("area_radius_km", 15.0)), 250.0)),
                "hours_start": str(body.get("hours_start", "00:00"))[:5],
                "hours_end": str(body.get("hours_end", "23:59"))[:5],
                "require_log_match": bool(body.get("require_log_match", True)),
            }
        except (TypeError, ValueError):
            return False, "Invalid policy values", {}
        raw = json.dumps(policy, indent=2)
        b64 = base64.b64encode(raw.encode("utf-8")).decode("ascii")
        rc, out = self._run_sh(
            f'mkdir -p "$HOME/.bitaid-home" && printf %s {shlex.quote(b64)} | base64 -d > "$HOME/.bitaid-home/policy.json"',
            timeout=6,
        )
        if rc == 0:
            return True, "Saved 2-of-2 co-sign policy (~/.bitaid-home/policy.json)", policy
        return False, out.strip()[:200] or "Failed to save policy", policy

    def _derive_queue_via_bitcoind(self, descriptor: str, start_index: int = 0, count: int = 20, script_type: str = "p2wpkh") -> List[str]:
        # Derives real BIP-84/BIP-86 addresses via local bitcoin-cli (stdin only — descriptor never in argv/ps).
        # Accepts bare xpub/tpub/vpub/zpub (auto-wrapping based on script_type / derivation path) OR full descriptors.
        d = descriptor.strip()
        if not ("(" in d and ")" in d):
            st = (script_type or "p2wpkh").strip().lower()
            is_taproot = (st == "p2tr") or ("86'" in d) or ("86h" in d)
            if d.startswith(("zpub", "vpub")) or "84'" in d or "84h" in d:
                is_taproot = False
            fn = "tr" if is_taproot else "wpkh"
            d = f"{fn}({d})" if "/0/*" in d else f"{fn}({d}/0/*)"
        req_json = json.dumps({"desc": d, "start": start_index, "end": start_index + count - 1})
        py_code = (
            'import json, os, subprocess, sys\n'
            'req = json.loads(sys.stdin.read())\n'
            'desc = req["desc"]\n'
            'home = os.path.expanduser("~")\n'
            'conf = {}\n'
            'cf = os.path.join(home, ".bitaid-home", "config.env")\n'
            'if os.path.isfile(cf):\n'
            '    for ln in open(cf, encoding="utf-8", errors="replace"):\n'
            '        if "=" in ln:\n'
            '            k, v = ln.strip().split("=", 1)\n'
            '            conf[k] = v\n'
            'chain = conf.get("CHAIN", "regtest")\n'
            'cli = os.path.join(home, "bitcoin-31.1/bin/bitcoin-cli")\n'
            'if not os.path.isfile(cli): cli = "bitcoin-cli"\n'
            'base = [cli, "-stdin"]\n'
            'if chain == "public": base += ["-signet", "-rpcconnect=127.0.0.1", "-rpcport=38332", "-rpcuser=bitaid"]\n'
            'elif chain == "signet": base += ["-signet", "-signetchallenge=51", "-rpcconnect=127.0.0.1", "-rpcport=18443", "-rpcuser=bitaid", "-rpcpassword=regtest"]\n'
            'else: base += ["-regtest", "-rpcconnect=127.0.0.1", "-rpcport=18443", "-rpcuser=bitaid", "-rpcpassword=regtest"]\n'
            'try:\n'
            '    r1 = subprocess.run(base + ["getdescriptorinfo"], input=desc + "\\n", stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=6)\n'
            '    if r1.returncode != 0: sys.exit(0)\n'
            '    info = json.loads(r1.stdout)\n'
            '    full_desc = info.get("descriptor", desc)\n'
            '    is_range = bool(info.get("isrange", False))\n'
            '    inp = f"{full_desc}\\n[{req[\'start\']},{req[\'end\']}]\\n" if is_range else f"{full_desc}\\n"\n'
            '    r2 = subprocess.run(base + ["deriveaddresses"], input=inp, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=6)\n'
            '    if r2.returncode == 0:\n'
            '        addrs = json.loads(r2.stdout)\n'
            '        if isinstance(addrs, list):\n'
            '            print("DERIVED_JSON:" + json.dumps(addrs))\n'
            'except Exception:\n'
            '    pass\n'
        )
        cmd = f"python3 -c {shlex.quote(py_code)} <<'BITAID_DESC_EOF'\n{req_json}\nBITAID_DESC_EOF"
        rc, out = self._run_sh(cmd, timeout=10)
        if rc == 0:
            for line in reversed(out.splitlines()):
                if line.startswith("DERIVED_JSON:"):
                    try:
                        addrs = json.loads(line[len("DERIVED_JSON:"):])
                        if isinstance(addrs, list):
                            return [str(a) for a in addrs if isinstance(a, str)]
                    except json.JSONDecodeError:
                        pass
        return []

    def _derive_cold_key_via_bitcoind(self, descriptor: str, index: int = 0) -> Tuple[Dict[str, Any], str]:
        # Derives un-tweaked x-only P_cold on standard BIP-86 branch /0/<index> via Bitcoin Core `rawtr(...)`.
        try:
            rawtr_desc, cold_origin = parse_cold_key_descriptor_parts(descriptor, index=index)
        except ValueError as exc:
            return {}, str(exc)
        req_json = json.dumps({"desc": rawtr_desc})
        py_code = (
            'import json, os, subprocess, sys\n'
            'req = json.loads(sys.stdin.read())\n'
            'desc = req["desc"]\n'
            'home = os.path.expanduser("~")\n'
            'conf = {}\n'
            'cf = os.path.join(home, ".bitaid-home", "config.env")\n'
            'if os.path.isfile(cf):\n'
            '    for ln in open(cf, encoding="utf-8", errors="replace"):\n'
            '        if "=" in ln:\n'
            '            k, v = ln.strip().split("=", 1)\n'
            '            conf[k] = v\n'
            'chain = conf.get("CHAIN", "regtest")\n'
            'cli = os.path.join(home, "bitcoin-31.1/bin/bitcoin-cli")\n'
            'if not os.path.isfile(cli): cli = "bitcoin-cli"\n'
            'base = [cli, "-stdin"]\n'
            'if chain == "public": base += ["-signet", "-rpcconnect=127.0.0.1", "-rpcport=38332", "-rpcuser=bitaid"]\n'
            'elif chain == "signet": base += ["-signet", "-signetchallenge=51", "-rpcconnect=127.0.0.1", "-rpcport=18443", "-rpcuser=bitaid", "-rpcpassword=regtest"]\n'
            'else: base += ["-regtest", "-rpcconnect=127.0.0.1", "-rpcport=18443", "-rpcuser=bitaid", "-rpcpassword=regtest"]\n'
            'try:\n'
            '    r1 = subprocess.run(base + ["getdescriptorinfo"], input=desc + "\\n", stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=6)\n'
            '    if r1.returncode != 0:\n'
            '        print("COLD_ERR:" + (r1.stderr.strip() or "getdescriptorinfo failed"))\n'
            '        sys.exit(0)\n'
            '    full_desc = json.loads(r1.stdout).get("descriptor", desc)\n'
            '    r2 = subprocess.run(base + ["deriveaddresses"], input=full_desc + "\\n", stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=6)\n'
            '    if r2.returncode != 0:\n'
            '        print("COLD_ERR:" + (r2.stderr.strip() or "deriveaddresses failed"))\n'
            '        sys.exit(0)\n'
            '    addrs = json.loads(r2.stdout)\n'
            '    if not addrs: sys.exit(0)\n'
            '    r3 = subprocess.run(base + ["validateaddress"], input=str(addrs[0]) + "\\n", stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=6)\n'
            '    if r3.returncode != 0: sys.exit(0)\n'
            '    spk = str(json.loads(r3.stdout).get("scriptPubKey", ""))\n'
            '    if spk.startswith("5120") and len(spk) == 68:\n'
            '        print("COLD_JSON:" + json.dumps({"p_cold": spk[4:], "address": addrs[0]}))\n'
            'except Exception as exc:\n'
            '    print("COLD_ERR:" + str(exc))\n'
        )
        cmd = f"python3 -c {shlex.quote(py_code)} <<'BITAID_COLD_EOF'\n{req_json}\nBITAID_COLD_EOF"
        rc, out = self._run_sh(cmd, timeout=10)
        err_msg = "Bitcoin Core node must be running to derive P_cold from descriptor"
        if rc == 0:
            for line in reversed(out.splitlines()):
                if line.startswith("COLD_JSON:"):
                    try:
                        parsed = json.loads(line[len("COLD_JSON:"):])
                        p_cold = str(parsed.get("p_cold", "")).lower()
                        if re.fullmatch(r"[0-9a-f]{64}", p_cold):
                            return {
                                "p_cold": p_cold,
                                "cold_origin": cold_origin,
                                "branch": f"0/{index}",
                                "index": index,
                            }, ""
                    except json.JSONDecodeError:
                        pass
                elif line.startswith("COLD_ERR:"):
                    err_msg = line[len("COLD_ERR:"):].strip() or err_msg
        return {}, err_msg

    def save_home_bond_cold_key(self, body: Dict[str, Any]) -> Tuple[bool, str, Dict[str, Any]]:
        desc = str(body.get("descriptor", "")).strip()
        if not desc:
            return False, "Paste a dedicated watch-only Taproot account descriptor or xpub/tpub (m/86'/c'/M').", {}
        if any(bad in desc.lower() for bad in ("xprv", "tprv", "zprv", "vprv", "uprv", "yprv")) or re.search(
            r"(?<![1-9A-HJ-NP-Za-km-z])[5KLc9][1-9A-HJ-NP-Za-km-z]{50,51}(?![1-9A-HJ-NP-Za-km-z])", desc
        ):
            return False, "Refused: never enter a private key (xprv/tprv/WIF) — use a watch-only Taproot xpub/tpub descriptor.", {}
        if not re.match(r"^[a-zA-Z0-9\[\]/'()*#<>;,_-]{20,260}$", desc):
            return False, "Invalid Taproot descriptor format", {}
        try:
            index = int(body.get("index", 0))
        except (TypeError, ValueError):
            return False, "Bond child index i must be an integer (0..1000)", {}
        if index < 0 or index > 1000:
            return False, "Bond child index i must be between 0 and 1000", {}
        try:
            acct_fp = _cold_account_base_fp(desc)
        except ValueError as exc:
            return False, str(exc), {}

        # Never allow reusing the exact same xpub/account as the payout descriptor!
        payout_cur = self.get_home_payout()
        payout_desc_fp = str(payout_cur.get("desc_fp", "")).strip()
        raw_desc_fp = hashlib.sha256(desc.encode("utf-8")).hexdigest()[:16]
        rc_p, out_p = self._run_sh('cat "$HOME/.bitaid-home/payout.enc" 2>/dev/null || true', timeout=5)
        payout_base_fp = ""
        if rc_p == 0 and out_p.strip():
            try:
                payout_base_fp = str(json.loads(out_p.strip()).get("base_fp", "")).strip()
            except Exception:
                pass
        if (payout_desc_fp and payout_desc_fp == raw_desc_fp) or (payout_base_fp and payout_base_fp == acct_fp):
            return (
                False,
                "Refused: use a separate Taproot account (e.g. m/86'/0'/2') for your bond cold key, not the same xpub as your payout account.",
                {},
            )

        derived, err = self._derive_cold_key_via_bitcoind(desc, index=index)
        if not derived.get("p_cold"):
            return False, err or "Failed to derive bond cold key via Bitcoin Core", {}
        payload = {
            "p_cold": derived["p_cold"],
            "cold_origin": derived.get("cold_origin", ""),
            "branch": derived.get("branch", f"0/{index}"),
            "index": index,
            "account_fp": acct_fp,
            "updated_at": int(time.time()),
        }
        c_b64 = base64.b64encode(json.dumps(payload, indent=2).encode("utf-8")).decode("ascii")
        rc, _ = self._run_sh(
            f'mkdir -p "$HOME/.bitaid-home" && '
            f'(umask 077; printf %s {shlex.quote(c_b64)} | base64 -d > "$HOME/.bitaid-home/cold_key.json")',
            timeout=6,
        )
        if rc != 0:
            return False, "Failed to save ~/.bitaid-home/cold_key.json", {}
        return (
            True,
            f"Derived bond cold key ({payload['branch']}): {payload['p_cold'][:14]}… (zero xpub written to disk).",
            payload,
        )

    def get_home_payout(self) -> Dict[str, Any]:
        # Reads ~/.bitaid-home/payout.enc metadata + unused payout_queue.json ONLY (zero xpub in plaintext!).
        default_data: Dict[str, Any] = {
            "has_descriptor": False,
            "encrypted": False,
            "kdf": "",
            "account_index": 0,
            "next_index": 0,
            "queue_left": 0,
            "next_address": "",
            "updated_at": 0,
        }
        rc, out = self._run_sh('cat "$HOME/.bitaid-home/payout.enc" 2>/dev/null || true', timeout=6)
        if rc == 0 and out.strip():
            try:
                loaded = json.loads(out.strip())
                if isinstance(loaded, dict):
                    has_ct = bool(loaded.get("ct_b64") and loaded.get("tag_b64"))
                    default_data.update({
                        "has_descriptor": has_ct,
                        "encrypted": has_ct,
                        "kdf": str(loaded.get("kdf", "")),
                        "account_index": int(loaded.get("account_index", 0)),
                        "next_index": int(loaded.get("next_index", 0)),
                        "desc_fp": str(loaded.get("desc_fp", "")),
                        "updated_at": int(loaded.get("updated_at", 0)),
                    })
            except Exception:
                pass
        if default_data["has_descriptor"]:
            rc2, out2 = self._run_sh('cat "$HOME/.bitaid-home/payout_queue.json" 2>/dev/null || true', timeout=5)
            if rc2 == 0 and out2.strip():
                try:
                    qd = json.loads(out2.strip())
                    addrs = qd.get("addresses", []) if isinstance(qd, dict) else []
                    default_data["queue_left"] = len(addrs)
                    default_data["next_address"] = str(addrs[0]) if addrs else ""
                except Exception:
                    pass
        return default_data

    def save_home_payout(self, body: Dict[str, Any]) -> Tuple[bool, str, Dict[str, Any]]:
        action = str(body.get("action", "save")).strip().lower()
        if action == "rotate":
            # Clears encrypted descriptor and increments account_index (N+1) so the user supplies the fresh account descriptor.
            cur = self.get_home_payout()
            next_acc = int(cur.get("account_index", 0)) + 1
            data = {"version": 1, "account_index": next_acc, "next_index": 0, "updated_at": int(time.time())}
            b64 = base64.b64encode(json.dumps(data, indent=2).encode("utf-8")).decode("ascii")
            rc, _ = self._run_sh(
                f'mkdir -p "$HOME/.bitaid-home" && rm -f "$HOME/.bitaid-home/payout.json" && '
                f'(umask 077; printf %s {shlex.quote(b64)} | base64 -d > "$HOME/.bitaid-home/payout.enc")',
                timeout=6,
            )
            if rc == 0:
                return True, f"Rotated to payout account #{next_acc} — paste its fresh descriptor + passphrase below (and CoinJoin past receipts before merging into savings).", self.get_home_payout()
            return False, "Failed to rotate payout account", cur

        if action == "unlock":
            passphrase = str(body.get("passphrase", ""))
            if not passphrase:
                return False, "Enter your passphrase to unlock", {}
            rc, out = self._run_sh('cat "$HOME/.bitaid-home/payout.enc" 2>/dev/null || true', timeout=6)
            if rc != 0 or not out.strip():
                return False, "No encrypted descriptor stored yet", {}
            try:
                env = json.loads(out.strip())
            except json.JSONDecodeError:
                return False, "Corrupt payout.enc envelope", {}
            plain = decrypt_payout_blob(env, passphrase)
            if plain is None:
                return False, "Wrong passphrase (authentication failed)", {}
            preview = (plain[:18] + "…" + plain[-8:]) if len(plain) > 30 else plain
            res = self.get_home_payout()
            res["unlocked_preview"] = preview
            return True, f"Unlocked in memory: {preview}", res

        desc = str(body.get("descriptor", "")).strip()
        passphrase = str(body.get("passphrase", ""))
        if not desc:
            return False, "Paste a dedicated Bitaid account descriptor (e.g. tr([fp/86'/0'/1']xpub.../0/*))", {}
        if len(passphrase) < 12 and len(passphrase.split()) < 4:
            return False, "Local lock password must be at least 12 characters (or 4 words) to resist offline brute force.", {}
        # Accept standard Taproot/SegWit descriptor or extended pubkey (xpub/tpub/vpub/zpub); reject private keys (xprv/tprv/WIF)!
        if any(bad in desc.lower() for bad in ("xprv", "tprv", "zprv", "vprv", "uprv", "yprv")) or re.search(
            r"(?<![1-9A-HJ-NP-Za-km-z])[5KLc9][1-9A-HJ-NP-Za-km-z]{50,51}(?![1-9A-HJ-NP-Za-km-z])", desc
        ):
            return False, "Refused: never enter a private key (xprv/tprv/WIF) — use a watch-only xpub/tpub descriptor.", {}
        if not re.match(r"^[a-zA-Z0-9\[\]/'()*#,_-]{20,260}$", desc):
            return False, "Invalid descriptor format", {}

        cur = self.get_home_payout()
        # Hash the normalized descriptor so re-saving the SAME xpub preserves next_index (no address reuse!),
        # while saving a DIFFERENT xpub starts fresh at index 0.
        desc_fp = hashlib.sha256(desc.encode("utf-8")).hexdigest()[:16]
        same_xpub = bool(cur.get("has_descriptor")) and cur.get("desc_fp") == desc_fp
        start_idx = int(cur.get("next_index", 0)) if same_xpub else 0
        # Encrypt directly in Python memory; ONLY ciphertext ever crosses to WSL/disk (never write plaintext first!).
        envelope = encrypt_payout_blob(desc, passphrase)
        envelope["desc_fp"] = desc_fp
        base_expr = re.sub(r"#[0-9a-zA-Z]{8}$", "", desc.strip())
        while True:
            bm = re.match(r"^(?:sh|wsh|wpkh|tr|rawtr|pkh|combo)\((.+)\)$", base_expr, re.IGNORECASE)
            if not bm:
                break
            base_expr = bm.group(1).strip()
        base_expr = re.sub(r"(?:/(?:<[^>]+>|0|1|\*))?(?:/\*)?$", "", base_expr).strip()
        envelope["base_fp"] = hashlib.sha256(base_expr.encode("utf-8")).hexdigest()[:16]
        envelope["account_index"] = int(body.get("account_index", 0))
        envelope["next_index"] = start_idx
        envelope["updated_at"] = int(time.time())
        b64 = base64.b64encode(json.dumps(envelope, indent=2).encode("utf-8")).decode("ascii")
        # Derive a fresh batch of 20 unused payout addresses (/0/*) via local bitcoind (zero xpub stored in queue!).
        # Bond cold keys stay cleanly isolated on their own Taproot account via /api/home/bond/cold-key.
        script_type = str(body.get("script_type", "p2wpkh")).strip().lower()
        derived = self._derive_queue_via_bitcoind(desc, start_idx, 20, script_type=script_type)
        q_b64 = base64.b64encode(json.dumps({"addresses": derived, "start_index": start_idx}, indent=2).encode("utf-8")).decode("ascii")
        rc, _ = self._run_sh(
            f'mkdir -p "$HOME/.bitaid-home" && rm -f "$HOME/.bitaid-home/payout.json" && '
            f'(umask 077; printf %s {shlex.quote(b64)} | base64 -d > "$HOME/.bitaid-home/payout.enc"; '
            f'printf %s {shlex.quote(q_b64)} | base64 -d > "$HOME/.bitaid-home/payout_queue.json")',
            timeout=6,
        )
        if rc == 0:
            extra = f" Derived {len(derived)} real unused addresses ({derived[0][:14]}…)." if derived else ""
            return True, f"Encrypted & saved locally (~/.bitaid-home/payout.enc).{extra}", self.get_home_payout()
        return False, "Failed to save encrypted payout descriptor", {}

    def _startup_bat_path(self) -> Optional[Path]:
        if not IS_WINDOWS:
            return None
        appdata = os.environ.get("APPDATA", "")
        if not appdata:
            return None
        return Path(appdata) / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Startup" / "BitaidHomeNode.bat"

    def get_system_health(self) -> Dict[str, Any]:
        sleep_mins: Optional[int] = None
        if IS_WINDOWS and not self.keep_awake_active:
            try:
                creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
                res = subprocess.run(
                    ["powercfg", "/q", "SCHEME_CURRENT", "SUB_SLEEP", "STANDBYIDLE"],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.DEVNULL,
                    timeout=3,
                    creationflags=creationflags,
                )
                txt = res.stdout.decode("utf-8", errors="replace")
                m = re.search(r"Current AC Power Setting Index:\s*0x([0-9a-fA-F]+)", txt)
                if m:
                    secs = int(m.group(1), 16)
                    sleep_mins = secs // 60 if secs > 0 else 0
            except Exception:
                pass
        startup_path = self._startup_bat_path()
        starts_with_windows = bool(startup_path and safe_is_file(startup_path))
        return {
            "is_windows": IS_WINDOWS,
            "sleep_warning": bool(sleep_mins and sleep_mins > 0 and not self.keep_awake_active),
            "sleep_minutes": sleep_mins,
            "keep_awake_active": self.keep_awake_active,
            "starts_with_windows": starts_with_windows,
            "uptime_secs": int(time.time() - self.started_at),
        }

    def set_keep_awake(self, enabled: bool) -> Tuple[bool, str]:
        if not IS_WINDOWS:
            self.keep_awake_active = enabled
            return True, "Keep-awake toggled"
        try:
            import ctypes
            ES_CONTINUOUS = 0x80000000
            ES_SYSTEM_REQUIRED = 0x00000001
            flags = (ES_CONTINUOUS | ES_SYSTEM_REQUIRED) if enabled else ES_CONTINUOUS
            ctypes.windll.kernel32.SetThreadExecutionState(flags)
            self.keep_awake_active = enabled
            return True, "Keeping PC awake while Home Node is open" if enabled else "Restored normal Windows sleep policy"
        except Exception as exc:
            return False, f"Could not update keep-awake state: {exc}"

    def set_autostart(self, enabled: bool) -> Tuple[bool, str]:
        sp = self._startup_bat_path()
        if not sp:
            return False, "Auto-start with Windows is only available on Windows"
        try:
            if enabled:
                sp.parent.mkdir(parents=True, exist_ok=True)
                launcher = SCRIPT_DIR / "START_Core_App.bat"
                sp.write_text(f'@echo off\nstart "" /min "{launcher}" --no-browser\n', encoding="utf-8")
                return True, "Home Node will now start automatically with Windows"
            else:
                if safe_is_file(sp):
                    sp.unlink()
                return True, "Removed Home Node from Windows Startup"
        except OSError as exc:
            return False, f"Could not update Startup folder: {exc}"

    def lost_phone_sweep(self, passphrase: str, role: str = "responder") -> Tuple[bool, str]:
        # Requires passphrase verification when encrypted payout descriptor is armed (prevents PC malware griefing).
        rc, out = self._run_sh('cat "$HOME/.bitaid-home/payout.enc" 2>/dev/null || true', timeout=6)
        if rc == 0 and out.strip():
            try:
                env = json.loads(out.strip())
                if env.get("ct_b64") and env.get("tag_b64"):
                    if not passphrase or decrypt_payout_blob(env, passphrase) is None:
                        return False, "Local lock password verification failed — enter your local lock password to authorize unpair."
            except Exception:
                pass
        is_caller = str(role).strip().lower() == "caller"
        if is_caller:
            log_msg = "LOST_PHONE_UNPAIRED (caller): phone unpaired; withdraw idle funding output with your cold wallet once no case is open"
            reply = "Phone unpaired immediately. Withdraw any idle funding output with your cold wallet once no case is open."
        else:
            log_msg = "LOST_PHONE_UNPAIRED (responder): phone unpaired; bond stays locked under cold key — withdraw with cold wallet after 90-day hold and fund fresh bond with replacement device"
            reply = "Phone unpaired immediately. Hot devices cannot exit your bond alone: withdraw with your cold wallet after the 90-day hold (and open a fresh bond with your replacement device)."
        # Clear all paired keys in own.keys and log a loud LOST_PHONE event for audit & online phone notification.
        cmd = (
            'mkdir -p "$HOME/.bitaid-home" && : > "$HOME/.bitaid-home/own.keys" && '
            ': > "$HOME/.bitaid-home/pending_pair.tok" && '
            f'printf "[%s] {log_msg}\\n" '
            '"$(date -u +%Y-%m-%dT%H:%M:%SZ)" >> "$HOME/.bitaid-home/home_core.log" && echo "LOST_PHONE_DONE"'
        )
        rc2, out2 = self._run_sh(cmd, timeout=8)
        if rc2 == 0 and "LOST_PHONE_DONE" in out2:
            return True, reply
        return False, out2.strip()[:200] or "Failed to unpair phone"

    def get_home_bond(self) -> Dict[str, Any]:
        # Watch-only external Taproot bond status (never reads Bitcoin Core hot-wallet balances!).
        out: Dict[str, Any] = {
            "address": "",
            "confirmed_btc": 0.0,
            "unconfirmed_btc": 0.0,
            "p_home": "",
            "p_phone": "",
            "p_cold": "",
            "cold_origin": "",
            "cold_branch": "",
            "p_oracle": "",
            "fallback_height": 0,
            "fallback_descriptor": "",
            "fallback_status": compute_fallback_status(0, 0),
        }
        rc, txt = self._run_sh(
            'printf "HOME=%s\\n" "$(cat "$HOME/.bitaid-home/core.pub" 2>/dev/null || true)"; '
            'printf "PHONE=%s\\n" "$(head -n 1 "$HOME/.bitaid-home/own.keys" 2>/dev/null || true)"; '
            'printf "COLD_JSON=%s\\n" "$(tr -d "\\n" < "$HOME/.bitaid-home/cold_key.json" 2>/dev/null || true)"; '
            'cat "$HOME/.bitaid-home/bond_external.json" 2>/dev/null || true',
            timeout=6,
        )
        cold_meta: Dict[str, Any] = {}
        if rc == 0 and txt.strip():
            json_lines = []
            for ln in txt.splitlines():
                if ln.startswith("HOME="):
                    out["p_home"] = ln[5:].strip()
                elif ln.startswith("PHONE="):
                    out["p_phone"] = ln[6:].strip()
                elif ln.startswith("COLD_JSON="):
                    raw_cm = ln[10:].strip()
                    if raw_cm.startswith("{"):
                        try:
                            cold_meta = json.loads(raw_cm)
                        except Exception:
                            cold_meta = {}
                else:
                    json_lines.append(ln)
            blob = "\n".join(json_lines).strip()
            if blob.startswith("{"):
                try:
                    bd = json.loads(blob)
                    if isinstance(bd, dict):
                        for k in ("address", "p_cold", "cold_origin", "p_oracle", "fallback_descriptor"):
                            if bd.get(k):
                                out[k] = str(bd[k])
                        if bd.get("fallback_height"):
                            out["fallback_height"] = int(bd["fallback_height"])
                except Exception:
                    pass
        if isinstance(cold_meta, dict):
            if not out["p_cold"] and cold_meta.get("p_cold"):
                out["p_cold"] = str(cold_meta["p_cold"])
            if not out["cold_origin"] and cold_meta.get("cold_origin"):
                out["cold_origin"] = str(cold_meta["cold_origin"])
            if cold_meta.get("branch"):
                out["cold_branch"] = str(cold_meta["branch"])
        # Watch external Taproot bond address via scantxoutset and read tip height for fallback_status
        addr = out["address"]
        need_chain = (bool(addr) and bool(re.fullmatch(r"[a-zA-Z0-9]{20,90}", addr))) or (out["fallback_height"] > 0)
        if need_chain:
            scan_cmd = (
                'python3 - <<\'PY\'\n'
                f'import json, os, subprocess\n'
                f'addr = {json.dumps(addr)}\n'
                'home = os.path.expanduser("~")\n'
                'cli = os.path.join(home, "bitcoin-31.1/bin/bitcoin-cli")\n'
                'if not os.path.isfile(cli): cli = "bitcoin-cli"\n'
                'conf = {}\n'
                'cf = os.path.join(home, ".bitaid-home", "config.env")\n'
                'if os.path.isfile(cf):\n'
                '    for ln in open(cf, encoding="utf-8", errors="replace"):\n'
                '        if "=" in ln:\n'
                '            k, v = ln.strip().split("=", 1)\n'
                '            conf[k] = v\n'
                'chain = conf.get("CHAIN", "regtest")\n'
                'base = [cli]\n'
                'if chain == "public": base += ["-signet", "-rpcconnect=127.0.0.1", "-rpcport=38332", "-rpcuser=bitaid"]\n'
                'elif chain == "signet": base += ["-signet", "-signetchallenge=51", "-rpcconnect=127.0.0.1", "-rpcport=18443", "-rpcuser=bitaid", "-rpcpassword=regtest"]\n'
                'else: base += ["-regtest", "-rpcconnect=127.0.0.1", "-rpcport=18443", "-rpcuser=bitaid", "-rpcpassword=regtest"]\n'
                'rh = subprocess.run(base + ["getblockcount"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=6)\n'
                'if rh.returncode == 0:\n'
                '    print("TIP_HEIGHT:" + rh.stdout.strip())\n'
                'if addr:\n'
                '    r = subprocess.run(base + ["scantxoutset", "start", json.dumps([f"addr({addr})"])], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=8)\n'
                '    if r.returncode == 0:\n'
                '        d = json.loads(r.stdout)\n'
                '        print("SCAN_BTC:" + str(d.get("total_amount", 0.0)))\n'
                'PY'
            )
            rc_s, out_s = self._run_sh(scan_cmd, timeout=10)
            tip_h = 0
            if rc_s == 0:
                for ln in out_s.splitlines():
                    if ln.startswith("SCAN_BTC:"):
                        try:
                            out["confirmed_btc"] = float(ln[9:].strip())
                        except ValueError:
                            pass
                    elif ln.startswith("TIP_HEIGHT:"):
                        try:
                            tip_h = int(ln[11:].strip())
                        except ValueError:
                            pass
            out["fallback_status"] = compute_fallback_status(out["fallback_height"], tip_h)
        return out

    def get_bond_reclaim(self) -> Dict[str, Any]:
        rc, out = self._run_sh('cat "$HOME/.bitaid-home/reclaim_request.json" 2>/dev/null || true', timeout=5)
        if rc == 0 and out.strip():
            try:
                data = json.loads(out.strip())
                if isinstance(data, dict):
                    return data
            except json.JSONDecodeError:
                pass
        return {"pending": False}

    def get_home_pool_health(
        self,
        epoch_blocks: Optional[int] = None,
        window: Optional[int] = None,
    ) -> Dict[str, Any]:
        """Strictly read-only Spec B.1 backup door availability & pool health report."""
        eb = max(1, min(int(epoch_blocks), 100_000)) if epoch_blocks and epoch_blocks > 0 else None
        win = max(1, min(int(window), 1_000)) if window and window > 0 else None
        prefix = self._resolve_node_shell_prefix()
        extra_args = ""
        if eb is not None:
            extra_args += f" --epoch-blocks {eb}"
        if win is not None:
            extra_args += f" --window {win}"
        cmd = (
            prefix
            + '[ -x "$NB" ] || exit 127; '
            + 'BITAID_RPC="$RPC_URL" "$NB" --role pool-health --data-dir "$HOME_DIR"'
            + extra_args
        )
        rc, out = self._run_sh(cmd, timeout=12)
        if rc == 0 and out.strip():
            for ln in reversed(out.splitlines()):
                s = ln.strip()
                if s.startswith("{") and s.endswith("}"):
                    try:
                        parsed = json.loads(s)
                        if isinstance(parsed, dict) and "backup_doors" in parsed and "rows" in parsed:
                            return parsed
                    except json.JSONDecodeError:
                        pass
        return empty_unknown_pool_health_report(eb or 2016, win or 6)

    def _resolve_node_shell_prefix(self) -> str:
        # Resolve bitaid-node binary & ~/.bitaid-home/config.env RPC settings safely in WSL.
        local_repo_wsl = win_to_wsl_path(self.repo_dir)
        return (
            'HOME_DIR="${BITAID_HOME_DIR:-$HOME/.bitaid-home}"; '
            'CONF="$HOME_DIR/config.env"; [ -f "$CONF" ] && . "$CONF"; '
            'CHAIN="${CHAIN:-regtest}"; RPC_URL="${RPC_URL:-}"; TIP_SOURCES="${TIP_SOURCES:-}"; '
            'if [ -z "$RPC_URL" ]; then '
            '  if [ "$CHAIN" = "public" ]; then '
            '    WCONF="/mnt/c/Users/alber/bitaid-signet/bitcoin.conf"; '
            '    PASS=$(sed -n "s/^rpcpassword=//p" "$WCONF" 2>/dev/null | tr -d "\\r" | head -1); '
            '    USER=$(sed -n "s/^rpcuser=//p" "$WCONF" 2>/dev/null | tr -d "\\r" | head -1); '
            '    [ -z "$USER" ] && USER="bitaid"; '
            '    RPC_URL="http://$USER:$PASS@127.0.0.1:38332"; '
            '  else '
            '    RPC_URL="http://bitaid:regtest@127.0.0.1:18443"; '
            '  fi; '
            'fi; '
            f'NB={shlex.quote(local_repo_wsl)}/target/release/bitaid-node; '
            '[ -x "$NB" ] || NB="$HOME/Bitaid-prototype/target/release/bitaid-node"; '
            f'[ -x "$NB" ] || NB={shlex.quote(local_repo_wsl)}/target/debug/bitaid-node; '
            '[ -x "$NB" ] || NB="target/release/bitaid-node"; '
        )

    def request_bond_withdraw_psbt(self, body: Dict[str, Any]) -> Tuple[bool, str, Dict[str, Any]]:
        dest = str(body.get("dest", "")).strip()
        if not dest:
            po = self.get_home_payout()
            dest = str(po.get("next_address") or "").strip()
        if not dest or not re.fullmatch(r"[a-zA-Z0-9]{20,90}", dest):
            return False, "Enter a valid destination Bitcoin address (or save your payout xpub first).", {"ok": False}

        try:
            fee_sats = int(body.get("fee_sats", 500))
        except (TypeError, ValueError):
            return False, "fee_sats must be an integer", {"ok": False}
        if fee_sats < 200 or fee_sats > 500_000:
            return False, "fee_sats must be between 200 and 500,000 sats", {"ok": False}

        kind = str(body.get("kind", "bond")).strip().lower()
        if kind not in ("bond", "funding"):
            return False, "Invalid withdrawal kind", {"ok": False}

        pool_name = str(body.get("pool", "bitaid")).strip() or "bitaid"
        if not re.fullmatch(r"[a-zA-Z0-9_.-]{1,64}", pool_name):
            return False, "Invalid pool name", {"ok": False}

        rc_ora, out_ora = self._run_sh(
            'pgrep -f "bitaid-node --role (oracle|pool-member)" >/dev/null 2>&1 || '
            '[ -n "$(cat "$HOME/.bitaid-home/config.env" 2>/dev/null | grep TIP_SOURCES || true)" ] && echo "POOL_REACHABLE" || echo "NO_POOL"',
            timeout=5,
        )
        if rc_ora != 0 or "NO_POOL" in out_ora:
            msg = "No Oracle pool peers reachable — start your pool connection (or Test Lab PC_20) first."
            return False, msg, {"ok": False, "message": msg}

        prefix = self._resolve_node_shell_prefix()
        cmd = (
            prefix
            + '[ -f "$HOME_DIR/bond_external.json" ] || { echo \'{"ok":false,"message":"No bond_external.json found in ~/.bitaid-home/"}\'; exit 1; }; '
            '[ -x "$NB" ] || { echo \'{"ok":false,"message":"bitaid-node binary not built yet"}\'; exit 1; }; '
            'PEER_ARGS=""; '
            'if pgrep -f "bitaid-node --role core" >/dev/null 2>&1; then PEER_ARGS="$PEER_ARGS --peer 127.0.0.1:7700"; fi; '
            'for tp in $(echo "$TIP_SOURCES" | tr "," " "); do '
            '  case "$tp" in ws://*|wss://*) PEER_ARGS="$PEER_ARGS --relay $tp";; ?*) PEER_ARGS="$PEER_ARGS --peer $tp";; esac; '
            'done; '
            '[ -n "$PEER_ARGS" ] || PEER_ARGS="--peer 127.0.0.1:7700"; '
            'BITAID_RPC="$RPC_URL" BITAID_SECRET_FILE="$HOME_DIR/core.sec" '
            'BITAID_SOCKS="127.0.0.1:${TOR_SOCKS:-9160}" '
            f'"$NB" --role withdraw --action request --kind {shlex.quote(kind)} '
            f'--bond-file "$HOME_DIR/bond_external.json" --dest {shlex.quote(dest)} '
            f'--fee-sats {fee_sats} --pool {shlex.quote(pool_name)} $PEER_ARGS '
            '--out-psbt "$HOME_DIR/withdraw_req.psbt"'
        )
        rc, out = self._run_sh(cmd, timeout=90)
        parsed: Dict[str, Any] = {}
        for ln in reversed(out.splitlines()):
            s = ln.strip()
            if s.startswith("{") and s.endswith("}"):
                try:
                    parsed = json.loads(s)
                    break
                except json.JSONDecodeError:
                    pass
        if rc == 0 and parsed.get("ok"):
            meta_b64 = base64.b64encode(json.dumps({
                "txid": parsed.get("txid"),
                "outpoint": parsed.get("outpoint"),
                "dest": parsed.get("dest"),
                "amount_sats": parsed.get("amount_sats"),
                "fee_sats": parsed.get("fee_sats"),
                "requested_at": int(time.time()),
                "status": "oracle_cosigned_psbt",
            }, indent=2).encode("utf-8")).decode("ascii")
            self._run_sh(
                f'(umask 077; printf %s {shlex.quote(meta_b64)} | base64 -d > "$HOME/.bitaid-home/withdraw_psbt.json"); '
                f'printf "[%s] BOND_WITHDRAW_PSBT_ISSUED: txid=%s outpoint=%s dest=%s\\n" '
                f'"$(date -u +%Y-%m-%dT%H:%M:%SZ)" {shlex.quote(str(parsed.get("txid", "")))} '
                f'{shlex.quote(str(parsed.get("outpoint", "")))} {shlex.quote(dest)} >> "$HOME/.bitaid-home/home_core.log"',
                timeout=6,
            )
            return True, f"Oracle co-signed PSBT ready for {dest} ({parsed.get('amount_sats')} sats). Sign with your cold wallet.", parsed
        err_msg = str(parsed.get("message") or out.strip()[:240] or "Oracle refused withdrawal PSBT request")
        return False, err_msg, {"ok": False, "message": err_msg}

    def broadcast_bond_withdraw_psbt(self, body: Dict[str, Any]) -> Tuple[bool, str, Dict[str, Any]]:
        psbt_b64 = re.sub(r"\s+", "", str(body.get("psbt_b64", "")))
        if not psbt_b64 or len(psbt_b64) > 200_000 or not re.fullmatch(r"[A-Za-z0-9+/=]+", psbt_b64):
            return False, "Invalid base64 signed PSBT.", {"ok": False}
        kind = str(body.get("kind", "bond")).strip().lower()
        if kind not in ("bond", "funding"):
            return False, "Invalid withdrawal kind", {"ok": False}

        prefix = self._resolve_node_shell_prefix()
        cmd = (
            prefix
            + '[ -f "$HOME_DIR/bond_external.json" ] || { echo \'{"ok":false,"message":"No bond_external.json found in ~/.bitaid-home/"}\'; exit 1; }; '
            '[ -x "$NB" ] || { echo \'{"ok":false,"message":"bitaid-node binary not built yet"}\'; exit 1; }; '
            f'(umask 077; printf %s {shlex.quote(psbt_b64)} > "$HOME_DIR/pending_signed.psbt"); '
            'BITAID_RPC="$RPC_URL" '
            f'"$NB" --role withdraw --action finalize --kind {shlex.quote(kind)} '
            '--bond-file "$HOME_DIR/bond_external.json" --psbt-file "$HOME_DIR/pending_signed.psbt" --broadcast; '
            'rm -f "$HOME_DIR/pending_signed.psbt"'
        )
        rc, out = self._run_sh(cmd, timeout=30)
        parsed: Dict[str, Any] = {}
        for ln in reversed(out.splitlines()):
            s = ln.strip()
            if s.startswith("{") and s.endswith("}"):
                try:
                    parsed = json.loads(s)
                    break
                except json.JSONDecodeError:
                    pass
        if rc == 0 and parsed.get("ok"):
            txid = str(parsed.get("txid", ""))
            self._run_sh(
                f'printf "[%s] BOND_WITHDRAWN: txid=%s\\n" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" {shlex.quote(txid)} >> "$HOME/.bitaid-home/home_core.log"',
                timeout=6,
            )
            return True, f"Withdrawal broadcast cleanly! txid={txid}", parsed
        err_msg = str(parsed.get("message") or out.strip()[:240] or "Failed to finalize/broadcast signed PSBT")
        return False, err_msg, {"ok": False, "message": err_msg}

    def solicit_bond_reclaim(self, body: Dict[str, Any]) -> Tuple[bool, str, Dict[str, Any]]:
        return self.request_bond_withdraw_psbt(body)

    def parse_home_activity(self) -> Dict[str, Any]:
        rc, out = self._run_sh('tail -n 250 "$HOME/.bitaid-home/home_core.log" 2>/dev/null || true', timeout=5)
        last_seen = ""
        events: List[Dict[str, Any]] = []
        pending_pair_keys: List[str] = []
        if rc == 0 and out.strip():
            for ln in out.splitlines():
                low = ln.lower()
                if "lightask" in low or "light_ask" in low or "pair" in low or "link up" in low:
                    m = re.search(r"\[([^\]]+)\]", ln)
                    last_seen = m.group(1) if m else "recently"
                mp = re.search(r"pair request refused from ([0-9a-f]{64})\b", low)
                if mp:
                    pk = mp.group(1)
                    if pk not in pending_pair_keys:
                        pending_pair_keys.append(pk)
                if any(k in low for k in ("co-sign", "cosign", "refused", "outside", "lost_phone", "no-show", "cap reached", "1-case")):
                    refused = any(k in low for k in ("refused", "outside", "cap reached", "1-case", "denied"))
                    events.append({
                        "time": (re.search(r"\[([^\]]+)\]", ln).group(1) if re.search(r"\[([^\]]+)\]", ln) else "—"),
                        "case": (re.search(r"case[=: ]+([0-9a-f]{6,16})", low).group(1) if re.search(r"case[=: ]+([0-9a-f]{6,16})", low) else "—"),
                        "summary": ln.strip()[:140],
                        "refused": refused,
                        "result": "Refused" if refused else ("Lost-phone sweep" if "lost_phone" in low else "Co-signed"),
                    })
        return {"last_seen": last_seen, "cosign_events": events[-25:], "pending_pair_requests": pending_pair_keys[-5:]}

    def get_home_cameras(self) -> Dict[str, Any]:
        # Reads ONLY non-secret metadata (~/.bitaid-home/cameras_meta.json); credentials live encrypted in cameras.enc.
        rc, out = self._run_sh('cat "$HOME/.bitaid-home/cameras_meta.json" 2>/dev/null || true', timeout=6)
        if rc == 0 and out.strip():
            try:
                loaded = json.loads(out.strip())
                if isinstance(loaded, dict) and isinstance(loaded.get("cameras"), list):
                    return {
                        "cameras": loaded["cameras"],
                        "streaming_active": bool(loaded.get("streaming_active", False)),
                    }
            except Exception:
                pass
        return {"cameras": [], "streaming_active": False}

    def save_home_camera(self, body: Dict[str, Any]) -> Tuple[bool, str, Dict[str, Any]]:
        action = str(body.get("action", "add")).strip().lower()
        cur = self.get_home_cameras()
        cams: List[Dict[str, Any]] = list(cur.get("cameras", []))
        streaming_active = bool(cur.get("streaming_active", False))

        # Load existing encrypted credential map (id -> envelope) if present
        rc_enc, out_enc = self._run_sh('cat "$HOME/.bitaid-home/cameras.enc" 2>/dev/null || true', timeout=6)
        enc_map: Dict[str, Any] = {}
        if rc_enc == 0 and out_enc.strip():
            try:
                loaded_enc = json.loads(out_enc.strip())
                if isinstance(loaded_enc, dict):
                    enc_map = loaded_enc
            except Exception:
                pass

        if action == "remove":
            cid = str(body.get("id", "")).strip()
            cams = [c for c in cams if str(c.get("id", "")) != cid]
            enc_map.pop(cid, None)
            msg = "Removed camera"
        elif action == "toggle_share":
            cid = str(body.get("id", "")).strip()
            share = bool(body.get("share_on_home_alert", False))
            for c in cams:
                if str(c.get("id", "")) == cid:
                    c["share_on_home_alert"] = share
            msg = "Camera opted IN for near-home alerts (≤ 150 m)" if share else "Camera opted OUT of near-home alert sharing"
        elif action == "stop_streaming":
            streaming_active = False
            msg = "Stopped home camera streaming to BCAEN"
        else:
            name = re.sub(r"[^a-zA-Z0-9 _.-]", "", str(body.get("name", "Front Door")))[:40] or "Camera"
            url = str(body.get("url", "")).strip()
            passphrase = str(body.get("passphrase", ""))
            share_opt_in = bool(body.get("share_on_home_alert", False))
            if not re.match(r"^(rtsp|rtsps|http|https)://[^\s'\"`$;|&<>]{4,220}$", url):
                return False, "Enter a valid local camera URL (e.g. rtsp://192.168.1.50:554/stream1)", cur
            has_creds = "@" in url.split("://", 1)[1].split("/", 1)[0]
            if has_creds and len(passphrase) < 12 and len(passphrase.split()) < 4:
                return False, "Camera URL contains credentials — enter your encryption passphrase (≥ 12 chars or 4 words) so credentials are never stored in plaintext.", cur
            if len(cams) >= 8:
                return False, "Maximum 8 local cameras supported", cur
            cid = secrets.token_hex(4)
            redacted = re.sub(r"^((?:rtsps?|https?)://)([^/@]+@)", r"\1***@", url)
            if passphrase:
                enc_map[cid] = encrypt_payout_blob(url, passphrase)
            elif not has_creds:
                enc_map[cid] = {"plain_no_creds": url}
            cams.append({
                "id": cid,
                "name": name,
                "url_display": redacted,
                "encrypted": bool(passphrase),
                "share_on_home_alert": share_opt_in,
            })
            msg = (
                f"Added '{name}' (encrypted at rest; opted IN for ≤ 150 m home alerts)"
                if share_opt_in
                else f"Added '{name}' (encrypted at rest; opt-in sharing OFF by default)"
            )

        meta_b64 = base64.b64encode(
            json.dumps({"cameras": cams, "streaming_active": streaming_active}, indent=2).encode("utf-8")
        ).decode("ascii")
        enc_b64 = base64.b64encode(json.dumps(enc_map, indent=2).encode("utf-8")).decode("ascii")
        rc2, _ = self._run_sh(
            f'mkdir -p "$HOME/.bitaid-home" && rm -f "$HOME/.bitaid-home/cameras.json" && '
            f'(umask 077; printf %s {shlex.quote(meta_b64)} | base64 -d > "$HOME/.bitaid-home/cameras_meta.json"; '
            f'printf %s {shlex.quote(enc_b64)} | base64 -d > "$HOME/.bitaid-home/cameras.enc")',
            timeout=6,
        )
        if rc2 == 0:
            return True, msg, self.get_home_cameras()
        return False, "Failed to save camera list", cur


def make_handler(ctrl: CoreController, port: int):
    ui_path = SCRIPT_DIR / "ui.html"
    # Per-launch secret: every POST must carry it. Only the page this server serves (on an exact
    # 127.0.0.1/localhost Host) receives it, so a web page in the person's browser cannot drive the
    # node (CSRF), and a DNS-rebinding page is refused by the Host check before it can read anything
    # (pairing QR with the one-time token, wallet, logs).
    session_token = secrets.token_urlsafe(32)
    allowed_hosts = {f"127.0.0.1:{port}", f"localhost:{port}"}
    allowed_origins = {f"http://{h}" for h in allowed_hosts}

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: Any) -> None:
            # Keep terminal quiet unless debugging
            pass

        def _host_ok(self) -> bool:
            if (self.headers.get("Host") or "").strip().lower() in allowed_hosts:
                return True
            self.send_error(HTTPStatus.FORBIDDEN, "Bad Host")
            return False

        def _post_ok(self) -> bool:
            origin = (self.headers.get("Origin") or "").strip().lower()
            if not origin or origin not in allowed_origins:
                self.send_error(HTTPStatus.FORBIDDEN, "Missing or cross-origin Origin refused")
                return False
            if not secrets.compare_digest(self.headers.get("X-Bitaid-Token") or "", session_token):
                self.send_error(HTTPStatus.FORBIDDEN, "Missing or wrong app token")
                return False
            return True

        def _send_json(self, payload: Any, code: int = HTTPStatus.OK) -> None:
            body = json.dumps(payload).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _read_json_body(self) -> Dict[str, Any]:
            length = int(self.headers.get("Content-Length", "0") or "0")
            if length <= 0 or length > 65536:
                return {}
            raw = self.rfile.read(length)
            try:
                data = json.loads(raw.decode("utf-8"))
                return data if isinstance(data, dict) else {}
            except json.JSONDecodeError:
                return {}

        def do_GET(self) -> None:
            if not self._host_ok():
                return
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path
            qs = urllib.parse.parse_qs(parsed.query)

            if path in ("/", "/index.html"):
                if not ui_path.is_file():
                    self.send_error(HTTPStatus.NOT_FOUND, "ui.html missing")
                    return
                body = ui_path.read_bytes().replace(b"__BITAID_SESSION_TOKEN__", session_token.encode("ascii"))
                self.send_response(HTTPStatus.OK)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("X-Frame-Options", "DENY")
                self.send_header("Referrer-Policy", "no-referrer")
                self.send_header("Cache-Control", "no-store")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return

            if path == "/api/status":
                self._send_json(ctrl.get_status())
                return

            if path == "/api/logs":
                role = (qs.get("role") or ["core"])[0]
                try:
                    lines = int((qs.get("lines") or ["200"])[0])
                except ValueError:
                    lines = 200
                self._send_json(ctrl.read_log(role, lines))
                return

            if path == "/api/qr.png":
                qr_path = ctrl.win_dir / "app_light_qr.png"
                if not safe_is_file(qr_path):
                    self.send_error(HTTPStatus.NOT_FOUND, "QR not generated yet")
                    return
                body = qr_path.read_bytes()
                self.send_response(HTTPStatus.OK)
                self.send_header("Content-Type", "image/png")
                self.send_header("Cache-Control", "no-store")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return

            # --- Home Node GET endpoints ---
            if path == "/api/home/status":
                self._send_json(ctrl.get_home_status())
                return

            if path == "/api/home/wallet":
                self._send_json(ctrl.get_home_wallet())
                return

            if path == "/api/home/policy":
                self._send_json(ctrl.get_home_policy())
                return

            if path == "/api/home/payout":
                self._send_json(ctrl.get_home_payout())
                return

            if path == "/api/home/bond":
                self._send_json(ctrl.get_home_bond())
                return

            if path == "/api/home/bond/reclaim":
                self._send_json(ctrl.get_bond_reclaim())
                return

            if path == "/api/home/pool-health":
                try:
                    eb = int((qs.get("epoch_blocks") or ["0"])[0])
                except ValueError:
                    eb = 0
                try:
                    win = int((qs.get("window") or ["0"])[0])
                except ValueError:
                    win = 0
                self._send_json(
                    ctrl.get_home_pool_health(
                        epoch_blocks=eb if eb > 0 else None,
                        window=win if win > 0 else None,
                    )
                )
                return

            if path == "/api/home/cameras":
                self._send_json(ctrl.get_home_cameras())
                return

            if path == "/api/home/prereqs":
                self._send_json(ctrl.get_home_prereqs())
                return

            if path == "/api/home/logs":
                try:
                    lines = int((qs.get("lines") or ["200"])[0])
                except ValueError:
                    lines = 200
                self._send_json(ctrl.read_home_log(lines))
                return

            if path in ("/api/home/qr.png", "/api/home/receive_qr.png"):
                fname = "home_pair_qr.png" if path.endswith("/qr.png") else "receive_qr.png"
                img = ctrl.get_home_qr_bytes(fname)
                if not img:
                    self.send_error(HTTPStatus.NOT_FOUND, "QR not generated yet")
                    return
                self.send_response(HTTPStatus.OK)
                self.send_header("Content-Type", "image/png")
                self.send_header("Cache-Control", "no-store")
                self.send_header("Content-Length", str(len(img)))
                self.end_headers()
                self.wfile.write(img)
                return

            self.send_error(HTTPStatus.NOT_FOUND)

        def do_POST(self) -> None:
            if not self._host_ok() or not self._post_ok():
                return
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path
            body = self._read_json_body()

            # --- Home Node POST endpoints (standalone companion, no simulation) ---
            if path == "/api/home/start":
                chain = str(body.get("chain", "public")).strip().lower()
                if chain not in ALLOWED_CHAINS:
                    self._send_json({"ok": False, "message": "Invalid chain"}, HTTPStatus.BAD_REQUEST)
                    return
                wallet = re.sub(r"[^a-zA-Z0-9._-]", "", str(body.get("wallet", "bitaid"))) or "bitaid"
                rpc_url = str(body.get("rpc_url", "")).strip()
                if rpc_url and not re.match(r"^https?://[^\s'\"`$;|&<>]+$", rpc_url):
                    self._send_json({"ok": False, "message": "Invalid RPC URL format"}, HTTPStatus.BAD_REQUEST)
                    return
                tip_sources = str(body.get("tip_sources", "")).strip()
                if tip_sources and not re.match(r"^[0-9a-fA-F@.:,a-z0-9_-]+$", tip_sources):
                    self._send_json({"ok": False, "message": "Invalid tip sources format"}, HTTPStatus.BAD_REQUEST)
                    return
                auto_fund = "0" if body.get("manual_funding") else "1"
                cmd = ctrl._home_script_cmd(
                    "start",
                    {"CHAIN": chain, "WALLET": wallet, "RPC_URL": rpc_url, "TIP_SOURCES": tip_sources, "AUTO_FUND": auto_fund},
                )
                ok, msg = ctrl.start_async_action(f"Start Home Node ({chain})", cmd)
                self._send_json({"ok": ok, "message": msg}, HTTPStatus.OK if ok else HTTPStatus.CONFLICT)
                return

            if path == "/api/home/stop":
                cmd = ctrl._home_script_cmd("stop")
                ok, msg = ctrl.start_async_action("Stop Home Node", cmd)
                self._send_json({"ok": ok, "message": msg}, HTTPStatus.OK if ok else HTTPStatus.CONFLICT)
                return

            if path == "/api/home/newpair":
                cmd = ctrl._home_script_cmd("newpair")
                ok, msg = ctrl.start_async_action("Mint Home Node pairing QR", cmd)
                self._send_json({"ok": ok, "message": msg}, HTTPStatus.OK if ok else HTTPStatus.CONFLICT)
                return

            if path == "/api/home/pair":
                key = str(body.get("key", "")).strip().lower()
                if not re.fullmatch(r"[0-9a-f]{64}", key):
                    self._send_json(
                        {"ok": False, "message": "Expected a 64-character hex phone identity key"},
                        HTTPStatus.BAD_REQUEST,
                    )
                    return
                cmd = ctrl._home_script_cmd(f"pair {key}")
                ok, msg = ctrl.start_async_action(f"Pair phone {key[:8]}...", cmd)
                self._send_json({"ok": ok, "message": msg}, HTTPStatus.OK if ok else HTTPStatus.CONFLICT)
                return

            if path == "/api/home/unpair":
                key = str(body.get("key", "")).strip().lower()
                if not re.fullmatch(r"[0-9a-f]{64}", key):
                    self._send_json({"ok": False, "message": "Invalid key"}, HTTPStatus.BAD_REQUEST)
                    return
                cmd = ctrl._home_script_cmd(f"unpair {key}")
                ok, msg = ctrl.start_async_action(f"Unpair phone {key[:8]}...", cmd)
                self._send_json({"ok": ok, "message": msg}, HTTPStatus.OK if ok else HTTPStatus.CONFLICT)
                return

            if path == "/api/home/newaddress":
                self._send_json(ctrl.get_home_newaddress())
                return

            if path == "/api/home/policy":
                ok, msg, pol = ctrl.save_home_policy(body)
                self._send_json({"ok": ok, "message": msg, "policy": pol}, HTTPStatus.OK if ok else HTTPStatus.BAD_REQUEST)
                return

            if path == "/api/home/payout":
                ok, msg, po = ctrl.save_home_payout(body)
                self._send_json({"ok": ok, "message": msg, "payout": po}, HTTPStatus.OK if ok else HTTPStatus.BAD_REQUEST)
                return

            if path == "/api/home/bond/cold-key":
                ok, msg, data = ctrl.save_home_bond_cold_key(body)
                self._send_json({"ok": ok, "message": msg, "cold": data}, HTTPStatus.OK if ok else HTTPStatus.BAD_REQUEST)
                return

            if path == "/api/home/bond/reclaim":
                ok, msg, rec = ctrl.solicit_bond_reclaim(body)
                self._send_json({"ok": ok, "message": msg, "reclaim": rec}, HTTPStatus.OK if ok else HTTPStatus.BAD_REQUEST)
                return

            if path == "/api/home/bond/withdraw/psbt":
                ok, msg, data = ctrl.request_bond_withdraw_psbt(body)
                payload = dict(data)
                payload["ok"] = ok
                payload["message"] = msg
                self._send_json(payload, HTTPStatus.OK if ok else HTTPStatus.BAD_REQUEST)
                return

            if path == "/api/home/bond/withdraw/broadcast":
                ok, msg, data = ctrl.broadcast_bond_withdraw_psbt(body)
                payload = dict(data)
                payload["ok"] = ok
                payload["message"] = msg
                self._send_json(payload, HTTPStatus.OK if ok else HTTPStatus.BAD_REQUEST)
                return

            if path == "/api/home/system":
                act = str(body.get("action", "")).strip().lower()
                if act == "keep_awake":
                    ok, msg = ctrl.set_keep_awake(bool(body.get("enabled", True)))
                elif act == "autostart_on":
                    ok, msg = ctrl.set_autostart(True)
                elif act == "autostart_off":
                    ok, msg = ctrl.set_autostart(False)
                else:
                    self._send_json({"ok": False, "message": "Invalid system action"}, HTTPStatus.BAD_REQUEST)
                    return
                self._send_json({"ok": ok, "message": msg, "system": ctrl.get_system_health()}, HTTPStatus.OK if ok else HTTPStatus.BAD_REQUEST)
                return

            if path == "/api/home/lost-phone":
                ok, msg = ctrl.lost_phone_sweep(
                    str(body.get("passphrase", "")),
                    str(body.get("role", "responder")),
                )
                self._send_json({"ok": ok, "message": msg}, HTTPStatus.OK if ok else HTTPStatus.BAD_REQUEST)
                return

            if path == "/api/home/cameras":
                ok, msg, cams = ctrl.save_home_camera(body)
                self._send_json(
                    {"ok": ok, "message": msg, "cameras": cams.get("cameras", []), "streaming_active": bool(cams.get("streaming_active", False))},
                    HTTPStatus.OK if ok else HTTPStatus.BAD_REQUEST,
                )
                return

            if path == "/api/home/install":
                target = str(body.get("target", "")).strip()
                if target not in ("bitcoind", "bitaid_node"):
                    self._send_json({"ok": False, "message": "Invalid install target"}, HTTPStatus.BAD_REQUEST)
                    return
                ok, msg = ctrl.install_prereq(target)
                self._send_json({"ok": ok, "message": msg}, HTTPStatus.OK if ok else HTTPStatus.CONFLICT)
                return

            if path == "/api/home/prereq-path":
                key = str(body.get("id", "")).strip()
                pval = str(body.get("path", "")).strip()
                ok, msg = ctrl.save_prereq_path(key, pval)
                self._send_json({"ok": ok, "message": msg}, HTTPStatus.OK if ok else HTTPStatus.BAD_REQUEST)
                return

            self.send_error(HTTPStatus.NOT_FOUND)

    return Handler


def open_desktop_window(url: str) -> None:
    # Prefer standalone Edge/Chrome --app window so it feels like a native PC app.
    candidates: List[str] = []
    if IS_WINDOWS:
        candidates = [
            r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
            r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
            r"C:\Program Files\Google\Chrome\Application\chrome.exe",
            r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
        ]
    else:
        for exe in ("google-chrome", "chromium", "chromium-browser", "microsoft-edge"):
            found = shutil.which(exe)
            if found:
                candidates.append(found)

    for exe in candidates:
        if os.path.isfile(exe):
            try:
                subprocess.Popen([exe, f"--app={url}", "--window-size=1140,820"])
                return
            except OSError:
                continue
    webbrowser.open(url)


class AppServer(ThreadingHTTPServer):
    # On Windows, address reuse lets a second copy of the app take the same port without an error; the window
    # then talks to either copy, and closing one can cut it off. Elsewhere it only skips a wait after a restart.
    allow_reuse_address = not IS_WINDOWS


def already_open(url: str) -> bool:
    """Whether a copy of this app answers at url."""
    try:
        with urllib.request.urlopen(url, timeout=5) as r:
            return b"<title>Bitaid Home Node</title>" in r.read(4096)
    except (OSError, ValueError):
        return False


def main() -> None:
    parser = argparse.ArgumentParser(description="Bitaid Core PC App")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT)
    parser.add_argument("--win-dir", default=None, help="Path to Files for Claude (app_light_qr.png & pc_logs)")
    parser.add_argument("--wsl-repo", default=None, help="Explicit WSL path to Bitaid-prototype (default: ~/Bitaid-prototype if built)")
    parser.add_argument("--no-browser", action="store_true", help="Do not launch desktop window automatically")
    args = parser.parse_args()

    win_dir = find_win_dir(args.win_dir)
    ctrl = CoreController(REPO_DIR, win_dir, wsl_repo=args.wsl_repo)
    url = f"http://127.0.0.1:{args.port}/"
    try:
        server = AppServer(("127.0.0.1", args.port), make_handler(ctrl, args.port))
    except OSError as exc:
        if already_open(url):
            print("Bitaid Core App is already open; showing its window. Keep the first terminal window open.")
            if not args.no_browser:
                open_desktop_window(url)
            return
        sys.exit(f"Port {args.port} is taken by another program ({exc}).")
    print(f"Bitaid Core App listening at {url}")
    print(f"  Repo: {REPO_DIR}")
    print(f"  Logs/QR dir: {win_dir}")
    print("  Press Ctrl+C to quit.")

    if not args.no_browser:
        threading.Timer(0.4, lambda: open_desktop_window(url)).start()

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down Bitaid Core App.")
        server.server_close()


if __name__ == "__main__":
    main()
