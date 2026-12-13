"""3.42.0: install the portal's own TLS certificate from Administration -> Settings (no shell needed).

The portal reads and writes `/certs/portal.crt` (certificate + chain) and `/certs/portal.key` (the folder is mounted
writable for the portal); the `web` container (nginx) reloads itself within about 30 seconds when either file changes.
"""
from __future__ import annotations

import datetime as dt
import os
import re
import ssl
import tempfile
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519, rsa
from cryptography.x509.oid import ExtensionOID, NameOID

from .config import config

_PEM_CERT = re.compile(rb"-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----", re.S)
_PEM_KEY = re.compile(rb"-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----.+?-----END (?:[A-Z]+ )?PRIVATE KEY-----", re.S)


class CertError(ValueError):
    pass


def cert_dir() -> str:
    return os.path.dirname(config.agent_ca_file) or "/certs"


def _paths() -> tuple[str, str]:
    d = cert_dir()
    return os.path.join(d, "portal.crt"), os.path.join(d, "portal.key")


def _names(cert: x509.Certificate) -> list[str]:
    try:
        san = cert.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME).value
        out = [str(n) for n in san.get_values_for_type(x509.DNSName)] + [str(n) for n in san.get_values_for_type(x509.IPAddress)]
        if out:
            return out
    except x509.ExtensionNotFound:
        pass
    cn = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    return [cn[0].value] if cn else []


def covers(names: list[str], host: str) -> bool:
    host = host.lower()
    for n in names:
        n = n.lower()
        if n == host:
            return True
        if n.startswith("*.") and "." in host and host.split(".", 1)[1] == n[2:]:
            return True
    return False


def _pub(obj) -> bytes:
    return obj.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)


def _utc(d: dt.datetime) -> dt.datetime:
    return d if d.tzinfo else d.replace(tzinfo=dt.timezone.utc)


@dataclass
class Info:
    subject: str = ""
    issuer: str = ""
    names: list = field(default_factory=list)
    not_after: dt.datetime | None = None
    self_signed: bool = False
    chain_len: int = 0
    days_left: int = 0
    covers_portal: bool = True
    error: str = ""


def _cn(name: x509.Name) -> str:
    for oid in (NameOID.COMMON_NAME, NameOID.ORGANIZATION_NAME):
        v = name.get_attributes_for_oid(oid)
        if v:
            return str(v[0].value)
    return name.rfc4514_string()


def portal_host() -> str:
    return (urlsplit(config.public_url).hostname or "").lower()


def describe(path: str | None = None) -> Info:
    """What is installed now (the first certificate of portal.crt)."""
    path = path or _paths()[0]
    try:
        with open(path, "rb") as fh:
            pems = _PEM_CERT.findall(fh.read())
        if not pems:
            return Info(error="no certificate in " + path)
        c = x509.load_pem_x509_certificate(pems[0])
    except (OSError, ValueError) as e:
        return Info(error=f"cannot read the installed certificate ({e.__class__.__name__})")
    na = _utc(c.not_valid_after_utc if hasattr(c, "not_valid_after_utc") else c.not_valid_after)
    names = _names(c)
    host = portal_host()
    return Info(subject=_cn(c.subject), issuer=_cn(c.issuer), names=names, not_after=na, self_signed=c.issuer == c.subject,
                chain_len=len(pems), days_left=(na - dt.datetime.now(dt.timezone.utc)).days,
                covers_portal=(not host) or covers(names, host))


def _load_key(blob: bytes):
    m = _PEM_KEY.search(blob)
    if m is None:
        if b"ENCRYPTED" in blob:
            raise CertError("The private key is password protected. Remove the password first: "
                            "openssl rsa -in key.pem -out key-nopass.pem")
        raise CertError("The private key file has no PEM private key (it must start with -----BEGIN PRIVATE KEY----- or "
                        "-----BEGIN RSA PRIVATE KEY-----).")
    pem = m.group(0)
    if b"ENCRYPTED" in pem:
        raise CertError("The private key is password protected. Remove the password first: "
                        "openssl rsa -in key.pem -out key-nopass.pem")
    try:
        key = serialization.load_pem_private_key(pem, password=None)
    except (ValueError, TypeError) as e:
        raise CertError(f"The private key cannot be read ({e}).") from None
    if not isinstance(key, (rsa.RSAPrivateKey, ec.EllipticCurvePrivateKey, ed25519.Ed25519PrivateKey, ed448.Ed448PrivateKey)):
        raise CertError("Unsupported private key type (use RSA or EC).")
    return key, pem


def build(cert_blobs: list[bytes], key_blob: bytes, force: bool = False) -> dict:
    """Check the uploaded files. Returns {"crt": bytes, "key": bytes, "leaf": Certificate, "chain": [...], "warnings": [...]}.
    Any number of certificate files (certificate, intermediate, full chain, root); the one that matches the private key
    is the server certificate, the others are ordered behind it as its chain (a self-signed root is left out)."""
    key, key_pem = _load_key(key_blob)
    certs: list[x509.Certificate] = []
    for blob in cert_blobs:
        for pem in _PEM_CERT.findall(blob):
            try:
                c = x509.load_pem_x509_certificate(pem)
            except ValueError:
                raise CertError("A certificate file is damaged (not a PEM certificate).") from None
            if all(c.public_bytes(serialization.Encoding.DER) != o.public_bytes(serialization.Encoding.DER) for o in certs):
                certs.append(c)
    if not certs:
        raise CertError("No certificate found in the uploaded certificate file(s). Upload PEM files "
                        "(-----BEGIN CERTIFICATE-----), e.g. fullchain.pem or the .crt files.")
    kp = _pub(key.public_key())
    leaf = next((c for c in certs if _pub(c.public_key()) == kp), None)
    if leaf is None:
        raise CertError("The private key does not belong to any uploaded certificate. Use the key made together with the "
                        "certificate request (the *_private_key file), not the .csr.")
    chain: list[x509.Certificate] = []
    cur = leaf
    rest = [c for c in certs if c is not leaf]
    for _ in range(8):
        if cur.issuer == cur.subject:
            break
        # a cross-signed intermediate (e.g. Sectigo R46 signed by USERTrust) is preferred over the same name as a
        # self-signed root: old hosts only know the older root
        cands = sorted((c for c in rest if c.subject == cur.issuer), key=lambda c: c.issuer == c.subject)
        nxt = cands[0] if cands else None
        if nxt is None:
            break
        rest.remove(nxt)
        if nxt.subject == nxt.issuer:
            break               # the root is not sent: browsers already have it
        chain.append(nxt)
        cur = nxt
    now = dt.datetime.now(dt.timezone.utc)
    na = _utc(leaf.not_valid_after_utc if hasattr(leaf, "not_valid_after_utc") else leaf.not_valid_after)
    nb = _utc(leaf.not_valid_before_utc if hasattr(leaf, "not_valid_before_utc") else leaf.not_valid_before)
    if na < now:
        raise CertError(f"This certificate expired on {na:%Y-%m-%d}.")
    if nb > now + dt.timedelta(minutes=5):
        raise CertError(f"This certificate is not valid before {nb:%Y-%m-%d %H:%M} UTC (check the server clock).")
    warnings = []
    names = _names(leaf)
    host = portal_host()
    if host and not covers(names, host):
        warnings.append(f"The certificate does not cover {host} (it is for {', '.join(names) or 'no name'}): browsers will "
                        "warn until the portal address matches.")
    if leaf.issuer != leaf.subject and not chain and not any(c.subject == leaf.issuer for c in certs):
        warnings.append("Only the server certificate was uploaded, without its intermediate certificate(s): some clients "
                        "(Android, Java, old Linux) will not trust it. Add the intermediate .crt or the fullchain file.")
    for u in agent_url_warnings():
        h = (urlsplit(u).hostname or "").lower()
        if h and (h.replace(".", "").isdigit() or not covers(names, h)):
            warnings.append(f"Agents that connect to {u} will go offline: the certificate does not cover {h}. Point those "
                            "hosts to a covered name (reconfigure.sh --agent-url / re-enroll) or go back to the previous certificate.")
    if (na - now).days < 15:
        warnings.append(f"It expires in {(na - now).days} days.")
    problem = _verify(leaf, chain + [c for c in rest if c.issuer != c.subject], names, host)
    if problem and not force:
        raise CertError(problem)
    if problem:
        warnings.append("Installed without the public-trust check (company / private CA): every agent and browser must trust "
                        "that CA, otherwise the agents go offline.")
    pem = b"".join(c.public_bytes(serialization.Encoding.PEM) for c in [leaf] + chain)
    return {"crt": pem, "key": key_pem + b"\n", "leaf": leaf, "chain": chain, "warnings": warnings,
            "info": f"{_cn(leaf.subject)} ({', '.join(names[:4])}{'...' if len(names) > 4 else ''}), issued by {_cn(leaf.issuer)}, "
                    f"valid until {na:%Y-%m-%d}, {1 + len(chain)} certificate(s) in the chain"}


def _system_roots() -> list[x509.Certificate]:
    out: list[x509.Certificate] = []
    paths = ssl.get_default_verify_paths()
    for f in (paths.cafile, paths.openssl_cafile, "/etc/ssl/certs/ca-certificates.crt", "/etc/pki/tls/certs/ca-bundle.crt"):
        if f and os.path.isfile(f):
            try:
                with open(f, "rb") as fh:
                    for pem in _PEM_CERT.findall(fh.read()):
                        try:
                            out.append(x509.load_pem_x509_certificate(pem))
                        except ValueError:
                            pass
            except OSError:
                continue
            if out:
                break
    if not out:
        try:
            import certifi
            with open(certifi.where(), "rb") as fh:
                out = [x509.load_pem_x509_certificate(p) for p in _PEM_CERT.findall(fh.read())]
        except (ImportError, OSError, ValueError):
            pass
    return out


def _verify(leaf: x509.Certificate, chain: list, names: list[str], host: str) -> str:
    """The certificate must verify up to a public root with the chain we will send (what every agent and browser needs).
    Returns "" when fine or when this server has no CA store to check with."""
    from cryptography.x509 import verification as v
    roots = _system_roots()
    if not roots:
        return ""
    dns = host if host and covers(names, host) else next((n.replace("*.", "www.") for n in names if not n.replace(".", "").isdigit()), "")
    if not dns:
        return ""
    try:
        verifier = v.PolicyBuilder().store(v.Store(roots)).build_server_verifier(v.DNSName(dns))
        verifier.verify(leaf, list(chain))
    except (v.VerificationError, ValueError) as e:
        return ("This certificate does not verify against the public root certificates (%s). Agents and browsers would "
                "reject it, and the agents would go offline. Upload the intermediate certificate(s) too (the fullchain "
                "file), and check that it is a publicly trusted certificate." % str(e)[:160])
    return ""


def agent_url_warnings() -> list[str]:
    """Addresses the portal announces to agents (public address + extra ones): they must be covered by the certificate."""
    urls = [config.public_url] + list(getattr(config, "agent_urls_extra", []) or [])
    return [u for u in urls if u and u.startswith("https")]


def _write(path: str, data: bytes, mode: int) -> None:
    fd, tmp = tempfile.mkstemp(prefix=".new-", dir=os.path.dirname(path))
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    except OSError:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def install(built: dict) -> str:
    """Write the new certificate and key (the previous pair is kept as portal.crt.bak / portal.key.bak when readable).
    Returns a note about the backup."""
    crt, key = _paths()
    note = ""
    try:
        with open(crt, "rb") as fh:
            old_crt = fh.read()
        with open(key, "rb") as fh:
            old_key = fh.read()
        _write(crt + ".bak", old_crt, 0o644)
        _write(key + ".bak", old_key, 0o600)
    except OSError:
        note = " The previous pair could not be saved (no read access to the old key), so Revert is not available."
    try:
        _write(key, built["key"], 0o600)
        _write(crt, built["crt"], 0o644)
    except OSError as e:
        raise CertError("The portal cannot write to the certificate folder (%s). Run `sudo ./install.sh` once to apply "
                        "the 3.42.0 setup (it makes the folder writable for the portal)." % e.strerror) from None
    return note


def can_write() -> bool:
    return os.access(cert_dir(), os.W_OK)


def has_backup() -> bool:
    crt, key = _paths()
    return os.path.isfile(crt + ".bak") and os.path.isfile(key + ".bak")


def revert() -> None:
    crt, key = _paths()
    if not has_backup():
        raise CertError("There is no previous certificate to go back to.")
    with open(crt + ".bak", "rb") as fh:
        c = fh.read()
    with open(key + ".bak", "rb") as fh:
        k = fh.read()
    _write(key, k, 0o600)
    _write(crt, c, 0o644)
