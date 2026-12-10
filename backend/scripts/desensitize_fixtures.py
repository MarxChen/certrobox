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
- a private key block, which no answer should hold, is dropped;
- the fingerprint listed beside a certificate becomes ``<<FP:cert-N>>``;
- account names under a ``user`` / ``username`` key become ``crx@pve``;
- DNS names in certificate subjects, issuers and SANs become ``<first label>.lab.example`` (the
  device's own domain is not in ``_replace.json``); every UUID becomes a fixed placeholder;
- a FortiGate ``cmdb/system/global`` answer keeps only the fields the Connector reads (the rest
  is the device's whole configuration).

Run on output it made before, the script applies only what is new and keeps ``certs.json``
(review of the first recording, 2026-12-11: the account name, the domain and the cluster UUID
were left).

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
USER_KEY_RE = re.compile(r"(?i)^(user|username)$")
NAME_KEY_RE = re.compile(r"(?i)^(san|subject|issuer)$")
# A "user" field inside an answer body, which the output holds as an escaped JSON string.
USER_VALUE_RE = re.compile(r'(?i)\\*"(?:user|username)\\*":\s*\\*"([^"\\]*)')
CERT_PLACEHOLDER_RE = re.compile(r"^<<CERT:(cert-\d+)>>\s*$")
FINGERPRINT_RE = re.compile(r"\b(?:[0-9A-Fa-f]{2}:){31}[0-9A-Fa-f]{2}\b")
UUID_RE = re.compile(
    r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"
)
DNS_NAME_RE = re.compile(r"(?<![\w.-])([A-Za-z0-9-]+)((?:\.[A-Za-z0-9-]+)+)(?![\w.-])")
INTERNAL_DOMAIN_RE = re.compile(
    r"(?i)\b[a-z0-9-]+(?:\.[a-z0-9-]+)*\.(?:local|lan|internal|intranet|corp|localdomain)\b"
)
# The fields a Connector reads from an answer that otherwise holds the device's configuration.
KEEP_FIELDS = {"/api/v2/cmdb/system/global": ("admin-server-cert", "admin-sport")}

TOKEN_ID = "crx@pve!certrobox"  # noqa: S105 - the placeholder token id, not a secret
SERIAL = "FGVM00TM00000000"
USER = "crx@pve"
DOMAIN = "lab.example"
REMOVED = "<removed>"
UUID_PREFIX = "00000000-0000-4000-8000-"


class Desensitizer:
    def __init__(self, replace: dict[str, str]) -> None:
        # Longest first, so an address is not cut inside a longer host name.
        self._replace = sorted(replace.items(), key=lambda kv: len(kv[0]), reverse=True)
        self._ips: dict[str, str] = {}
        self.certs: dict[str, dict[str, Any]] = {}
        self._labels: dict[str, str] = {}
        self._subjects: dict[bytes, str] = {}
        self._uuids: dict[str, str] = {}
        self._carried: dict[str, dict[str, Any]] = {}

    def carry(self, certs: dict[str, dict[str, Any]]) -> None:
        """Keep the certificates an earlier run described (re-run on its own output)."""
        self._carried = certs
        for label in certs:
            self._labels.setdefault(f"carried:{label}", label)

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
        out = dict(self._carried)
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

    def _uuid(self, match: re.Match[str]) -> str:
        value = match.group(0).lower()
        if value.startswith(UUID_PREFIX):
            return value
        return self._uuids.setdefault(value, f"{UUID_PREFIX}{len(self._uuids) + 1:012d}")

    def text(self, value: str) -> str:
        value = PRIVATE_RE.sub(REMOVED, value)
        value = PEM_RE.sub(self._cert, value)
        for old, new in self._replace:
            value = value.replace(old, new)
        value = LAB_IP_RE.sub(self._ip, value)
        value = TOKEN_ID_RE.sub(TOKEN_ID, value)
        value = UUID_RE.sub(self._uuid, value)
        return SERIAL_RE.sub(SERIAL, value)

    def names(self, value: Any) -> Any:
        """Certificate subject, issuer or SAN: DNS names onto the placeholder domain."""
        if isinstance(value, list):
            return [self.names(item) for item in value]
        if not isinstance(value, str):
            return value
        return DNS_NAME_RE.sub(_dns_name, self.text(value))

    def json(self, value: Any) -> Any:
        if isinstance(value, dict):
            out = {}
            for key, item in value.items():
                if SECRET_KEY_RE.search(str(key)) and item not in ("", None, [], {}):
                    out[self.text(str(key))] = REMOVED
                elif SERIAL_KEY_RE.search(str(key)) and isinstance(item, str) and item:
                    out[self.text(str(key))] = SERIAL
                elif USER_KEY_RE.search(str(key)) and isinstance(item, str) and item:
                    out[self.text(str(key))] = USER
                elif NAME_KEY_RE.search(str(key)):
                    out[self.text(str(key))] = self.names(item)
                else:
                    out[self.text(str(key))] = self.json(item)
            # The fingerprint listed beside a certificate names that certificate.
            labels = [
                m.group(1)
                for item in out.values()
                if isinstance(item, str) and (m := CERT_PLACEHOLDER_RE.match(item))
            ]
            if len(labels) == 1:
                for key, item in out.items():
                    if isinstance(item, str) and FINGERPRINT_RE.fullmatch(item):
                        out[key] = f"<<FP:{labels[0]}>>"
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
                parsed = _keep_fields(str(raw.get("path", "")), json.loads(body))
                body = json.dumps(self.json(parsed), ensure_ascii=False, indent=1)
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


def _dns_name(match: re.Match[str]) -> str:
    name = match.group(0)
    if all(label.isdigit() for label in name.split(".")):
        return name  # an IPv4 address (lab ones are already placeholders)
    if name.lower().endswith((f".{DOMAIN}", ".example", ".invalid")):
        return name
    return f"{match.group(1)}.{DOMAIN}"


def _keep_fields(path: str, body: Any) -> Any:
    keep = next((fields for suffix, fields in KEEP_FIELDS.items() if path.endswith(suffix)), None)
    if keep is None or not isinstance(body, dict):
        return body

    def trim(results: Any) -> Any:
        if isinstance(results, dict):
            return {key: value for key, value in results.items() if key in keep}
        if isinstance(results, list):
            return [trim(item) for item in results]
        return results

    return {**body, "results": trim(body.get("results"))}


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
    if FINGERPRINT_RE.search(text):
        found.append("fingerprint")
    if any(not m.group(0).lower().startswith(UUID_PREFIX) for m in UUID_RE.finditer(text)):
        found.append("uuid")
    if INTERNAL_DOMAIN_RE.search(text):
        found.append("internal domain")
    if any(m.group(1) != USER for m in USER_VALUE_RE.finditer(text)):
        found.append("account name")
    return found


def run(raw_dir: Path, out_dir: Path) -> int:
    problems: list[str] = []
    for device in sorted(p for p in raw_dir.iterdir() if p.is_dir()):
        replace_file = device / "_replace.json"
        replace = json.loads(replace_file.read_text()) if replace_file.exists() else {}
        d = Desensitizer(replace)
        earlier = device / "certs.json"
        if earlier.exists():
            d.carry(json.loads(earlier.read_text()))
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
