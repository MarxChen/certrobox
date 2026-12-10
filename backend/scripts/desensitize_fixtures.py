"""Desensitize the API answers recorded in a lab run (M4 closing plan FX-b, approved 2026-12-10).

    uv run python scripts/desensitize_fixtures.py <raw dir> <output dir>

``<raw dir>`` is what ``CRX_LAB_RECORD`` wrote (``tests/lab_recorder.py``): one folder per device
with ``NNNN.json`` answers and ``_replace.json``. The output keeps the shape of every answer and
removes what ties it to the lab or could be a secret:

- the lab names in ``_replace.json`` (host, address, node, device name) become placeholders;
- other addresses in the lab networks become ``192.0.2.x``;
- values under keys that name a secret (private key, password, secret, token, PSK) become
  ``<removed>``; ``serial`` values and FortiGate serial numbers become a fixed placeholder;
- API token ids (``user@realm!name``) become ``crx@pve!certrobox``;
- every certificate becomes ``<<CERT:cert-N>>``; ``certs.json`` describes each one (CA or not,
  self-signed or not, which one issued it) so the replay tests can make stand-ins. No
  certificate leaves crx-dev, so neither do the names and serial numbers inside them;
- a private key block, which no answer should hold, is dropped.

The script checks its own output and exits with status 1, naming the files and the kind of
leftover (never the value), when anything that looks like lab data or a secret remains. It
prints nothing it reads.
"""

import hashlib
import ipaddress
import json
import re
import sys
from pathlib import Path
from typing import Any

from cryptography import x509

PEM_RE = re.compile(r"-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----\s*")
PRIVATE_RE = re.compile(
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----"
)
LAB_IP_RE = re.compile(r"\b(?:10\.16\.0|172\.16\.0)\.\d{1,3}\b")
SERIAL_RE = re.compile(r"\bF[A-Z0-9]{3,5}[A-Z]{2}\d{6,}\b")
TOKEN_ID_RE = re.compile(r"[A-Za-z0-9._-]+@[A-Za-z0-9._-]+![A-Za-z][A-Za-z0-9._-]*")
SECRET_KEY_RE = re.compile(r"(?i)(private[-_]?key|password|passwd|secret|token|psk)")
SERIAL_KEY_RE = re.compile(r"(?i)^serial$")

TOKEN_ID = "crx@pve!certrobox"  # noqa: S105 - the placeholder token id, not a secret
SERIAL = "FGVM00TM00000000"
REMOVED = "<removed>"


class Desensitizer:
    def __init__(self, replace: dict[str, str]) -> None:
        # Longest first, so an address is not cut inside a longer host name.
        self._replace = sorted(replace.items(), key=lambda kv: len(kv[0]), reverse=True)
        self._ips: dict[str, str] = {}
        self.certs: dict[str, dict[str, Any]] = {}
        self._labels: dict[str, str] = {}
        self._subjects: dict[bytes, str] = {}

    # --- certificates ---------------------------------------------------------------------

    def _cert(self, match: re.Match[str]) -> str:
        pem = match.group(0)
        try:
            cert = x509.load_pem_x509_certificate(pem.encode("ascii"))
        except ValueError:
            return "<<CERT:unparseable>>"
        digest = hashlib.sha256(cert.tbs_certificate_bytes).hexdigest()
        label = self._labels.get(digest)
        if label is None:
            label = f"cert-{len(self._labels) + 1}"
            self._labels[digest] = label
            self._subjects.setdefault(cert.subject.public_bytes(), label)
            try:
                ca = cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
            except x509.ExtensionNotFound:
                ca = False
            self.certs[label] = {
                "ca": ca,
                "self_signed": cert.issuer == cert.subject,
                "issuer_subject_of": None,
                "_issuer": cert.issuer.public_bytes(),
            }
        return f"<<CERT:{label}>>" + ("\n" if pem.endswith("\n") else "")

    def finish_certs(self) -> dict[str, dict[str, Any]]:
        out = {}
        for label, info in self.certs.items():
            issuer = self._subjects.get(info["_issuer"])
            out[label] = {
                "ca": info["ca"],
                "self_signed": info["self_signed"],
                # The label of the certificate in these answers whose subject issued it.
                "issuer": None if info["self_signed"] else issuer,
            }
        return out

    # --- text -----------------------------------------------------------------------------

    def _ip(self, match: re.Match[str]) -> str:
        ip = match.group(0)
        try:
            ipaddress.ip_address(ip)
        except ValueError:
            return ip
        return self._ips.setdefault(ip, f"192.0.2.{100 + len(self._ips)}")

    def text(self, value: str) -> str:
        value = PRIVATE_RE.sub(REMOVED, value)
        value = PEM_RE.sub(self._cert, value)
        for old, new in self._replace:
            value = value.replace(old, new)
        value = LAB_IP_RE.sub(self._ip, value)
        value = TOKEN_ID_RE.sub(TOKEN_ID, value)
        return SERIAL_RE.sub(SERIAL, value)

    def json(self, value: Any) -> Any:
        if isinstance(value, dict):
            out = {}
            for key, item in value.items():
                if SECRET_KEY_RE.search(str(key)) and item not in ("", None, [], {}):
                    out[self.text(str(key))] = REMOVED
                elif SERIAL_KEY_RE.search(str(key)) and isinstance(item, str) and item:
                    out[self.text(str(key))] = SERIAL
                else:
                    out[self.text(str(key))] = self.json(item)
            return out
        if isinstance(value, list):
            return [self.json(item) for item in value]
        if isinstance(value, str):
            return self.text(value)
        return value

    def entry(self, raw: dict[str, Any]) -> dict[str, Any]:
        body = raw.get("body", "")
        if "json" in str(raw.get("content_type", "")):
            try:
                body = json.dumps(self.json(json.loads(body)), ensure_ascii=False, indent=1)
            except ValueError:
                body = self.text(body)
        else:
            body = self.text(body)
        return {
            "seq": raw.get("seq"),
            "test": self.text(str(raw.get("test", ""))),
            "method": raw.get("method"),
            "path": self.text(str(raw.get("path", ""))),
            "query": self.text(str(raw.get("query", ""))),
            "status": raw.get("status"),
            "content_type": raw.get("content_type", ""),
            "body": body,
        }


def leftovers(text: str, replace: dict[str, str]) -> list[str]:
    """Kinds of lab data or secrets still in ``text`` (names of checks, not values)."""
    found = []
    if LAB_IP_RE.search(text):
        found.append("lab address")
    if "PRIVATE KEY" in text or "BEGIN CERTIFICATE" in text:
        found.append("PEM block")
    if SERIAL_RE.search(text.replace(SERIAL, "")):
        found.append("serial number")
    if TOKEN_ID_RE.search(text.replace(TOKEN_ID, "")):
        found.append("token id")
    if any(old and old in text for old in replace):
        found.append("lab name")
    return found


def run(raw_dir: Path, out_dir: Path) -> int:
    problems: list[str] = []
    for device in sorted(p for p in raw_dir.iterdir() if p.is_dir()):
        replace_file = device / "_replace.json"
        replace = json.loads(replace_file.read_text()) if replace_file.exists() else {}
        d = Desensitizer(replace)
        target = out_dir / device.name
        target.mkdir(parents=True, exist_ok=True)
        count = 0
        for file in sorted(device.glob("[0-9]*.json")):
            entry = d.entry(json.loads(file.read_text()))
            text = json.dumps(entry, ensure_ascii=False, indent=1)
            for kind in leftovers(text, replace):
                problems.append(f"{device.name}/{file.name}: {kind}")
            (target / file.name).write_text(text + "\n")
            count += 1
        (target / "certs.json").write_text(json.dumps(d.finish_certs(), indent=1) + "\n")
        print(f"{device.name}: {count} answers, {len(d.certs)} certificates")
    for problem in problems:
        print(f"LEFTOVER {problem}")
    return 1 if problems else 0


def main(argv: list[str]) -> int:
    if len(argv) != 3:
        print(__doc__.strip().splitlines()[2].strip())
        return 2
    return run(Path(argv[1]), Path(argv[2]))


if __name__ == "__main__":
    sys.exit(main(sys.argv))
