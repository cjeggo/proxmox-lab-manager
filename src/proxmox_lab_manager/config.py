"""Load private runtime config. Secrets come from env vars named in the config, never from the file."""
import os
import re
import ssl
from dataclasses import dataclass
from pathlib import Path

import yaml

DEFAULT_CONFIG = Path("~/.config/proxmox-lab-manager/config.yaml").expanduser()


@dataclass(frozen=True)
class Endpoint:
    url: str
    auth: dict  # proxmox: {"token": "id=secret"}; opnsense: {"key":..., "secret":...}
    ca_file: str | None = None


@dataclass(frozen=True)
class Config:
    proxmox: Endpoint
    opnsense: Endpoint
    reports_dir: Path


def _from_shell_rc(name: str) -> str | None:
    """Fallback for sessions launched outside a shell that exported the credentials (IDE, desktop app): read ONLY the
    named plain `export NAME=value` line from the user's shell rc. Nothing is copied or stored anywhere else."""
    for rc in (os.environ.get("PLM_ENV_FILE"), "~/.zshrc", "~/.zprofile", "~/.bashrc"):
        try:
            text = Path(rc).expanduser().read_text() if rc else ""
        except OSError:
            continue
        m = re.search(rf"^\s*export\s+{re.escape(name)}=(?:\"([^\"]*)\"|'([^']*)'|(\S+))\s*$", text, re.M)
        if m:
            return next(g for g in m.groups() if g is not None)
    return None


def _env(name: str) -> str:
    val = os.environ.get(name) or _from_shell_rc(name)
    if not val:
        raise RuntimeError(f"environment variable {name} is not set")
    return val


def _expand(p: str | None) -> str | None:
    return str(Path(p).expanduser()) if p else None


def load(path: Path | str | None = None) -> Config:
    p = Path(path).expanduser() if path else Path(os.environ.get("PLM_CONFIG", DEFAULT_CONFIG))
    raw = yaml.safe_load(p.read_text())
    px, op = raw["proxmox"], raw["opnsense"]
    token = f"{_env(px['token_id_env'])}={_env(px['token_secret_env'])}"
    return Config(
        proxmox=Endpoint(px["url"].rstrip("/"), {"token": token}, _expand(px.get("ca_file"))),
        opnsense=Endpoint(
            op["url"].rstrip("/"),
            {"key": _env(op["key_env"]), "secret": _env(op["secret_env"])},
            _expand(op.get("ca_file")),
        ),
        reports_dir=Path(_expand(raw.get("paths", {}).get("reports", "~/.local/share/proxmox-lab-manager/reports"))),
    )


def tls_context(ca_file: str | None) -> ssl.SSLContext:
    """Verified TLS only. ca_file may be a CA bundle or a pinned node certificate."""
    ctx = ssl.create_default_context(cafile=ca_file)
    if ca_file:
        # lets a pinned leaf certificate act as trust anchor; hostname checking stays ON
        ctx.verify_flags |= ssl.VERIFY_X509_PARTIAL_CHAIN
    return ctx


def load_provisioning(path: Path | str | None = None) -> Endpoint:
    """Separate, restricted Proxmox identity used only for approved writes."""
    p = Path(path).expanduser() if path else Path(os.environ.get("PLM_CONFIG", DEFAULT_CONFIG))
    raw = yaml.safe_load(p.read_text())
    px = raw["proxmox"]
    pv = raw.get("proxmox_provisioning")
    if not pv:
        raise RuntimeError("no proxmox_provisioning identity configured")
    token = f"{_env(pv['token_id_env'])}={_env(pv['token_secret_env'])}"
    return Endpoint(px["url"].rstrip("/"), {"token": token}, _expand(px.get("ca_file")))
