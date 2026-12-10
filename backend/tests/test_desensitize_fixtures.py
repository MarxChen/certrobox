"""The desensitizing script for recorded lab answers (M4 closing plan FX-b)."""

import json
from pathlib import Path

from cryptography.hazmat.primitives import serialization

from scripts.desensitize_fixtures import REMOVED, SERIAL, TOKEN_ID, USER, leftovers, run
from tests import cert_fixtures as cf


def _pem(cert: object) -> str:
    return cert.public_bytes(serialization.Encoding.PEM).decode("ascii")  # type: ignore[attr-defined]


def _raw(tmp_path: Path) -> Path:
    pki = cf.hierarchy()
    raw = tmp_path / "raw" / "fortigate"
    raw.mkdir(parents=True)
    (raw / "_replace.json").write_text(
        json.dumps({"fg-lab-1.corp.example": "fortigate.lab.example", "FG-LAB-1": "fglab"})
    )
    listing = {
        "http_method": "GET",
        "serial": "FGVM02TM24000123",
        "version": "v7.2.14",
        "results": [
            {
                "name": "Fortinet_GUI_Server",
                "comments": "FG-LAB-1 on 172.16.0.252",
                "private-key": "ENC 3q2+7w==",
                "password": "",
                "certificate": _pem(pki.leaf),
            }
        ],
    }
    entries = [
        {
            "seq": 1,
            "test": "tests/test_fortigate_lab.py::test_1 (call)",
            "method": "GET",
            "path": "/api/v2/cmdb/vpn.certificate/local",
            "query": "",
            "status": 200,
            "content_type": "application/json",
            "body": json.dumps(listing),
        },
        {
            "seq": 2,
            "test": "tests/test_fortigate_lab.py::test_2 (call)",
            "method": "GET",
            "path": "/api/v2/monitor/system/certificate/download",
            "query": "mkey=Fortinet_GUI_Server&type=local",
            "status": 200,
            "content_type": "application/octet-stream",
            "body": _pem(pki.leaf) + _pem(pki.inter),
        },
        {
            "seq": 3,
            "test": "x",
            "method": "POST",
            "path": "/api2/json/nodes/pve249/services/pveproxy/reload",
            "query": "",
            "status": 200,
            "content_type": "application/json",
            "body": json.dumps(
                {"data": "UPID:pve249:0001:0002:00000000:srvreload:pveproxy:marx@pam!lab:"}
            ),
        },
    ]
    for entry in entries:
        (raw / f"{entry['seq']:04d}.json").write_text(json.dumps(entry))
    return tmp_path / "raw"


def test_output_holds_no_lab_data_or_secrets(tmp_path: Path) -> None:
    out = tmp_path / "out"
    assert run(_raw(tmp_path), out) == 0
    text = "".join(p.read_text() for p in sorted((out / "fortigate").glob("*.json")))
    for leftover in (
        "172.16.0.252",
        "FGVM02TM24000123",
        "ENC 3q2+7w==",
        "marx@pam!lab",
        "FG-LAB-1",
        "BEGIN CERTIFICATE",
    ):
        assert leftover not in text
    listing = json.loads(json.loads((out / "fortigate" / "0001.json").read_text())["body"])
    entry = listing["results"][0]
    assert entry["private-key"] == REMOVED
    assert entry["password"] == ""  # empty values stay: they show the shape
    assert entry["certificate"] == "<<CERT:cert-1>>\n"
    assert entry["comments"] == "fglab on 192.0.2.100"
    assert listing["serial"] == SERIAL
    assert listing["version"] == "v7.2.14"
    download = json.loads((out / "fortigate" / "0002.json").read_text())["body"]
    assert download == "<<CERT:cert-1>>\n<<CERT:cert-2>>\n"
    assert TOKEN_ID in (out / "fortigate" / "0003.json").read_text()
    certs = json.loads((out / "fortigate" / "certs.json").read_text())
    # The leaf was issued by the intermediate, which was issued by a root not in the answers.
    assert certs["cert-1"] == {"ca": False, "self_signed": False, "issuer": "cert-2"}
    assert certs["cert-2"] == {"ca": True, "self_signed": False, "issuer": None}


def _pve_raw(tmp_path: Path) -> Path:
    """What the first recording left (review 2026-12-11): an account name, the node's domain,
    the cluster UUID, fingerprints beside certificates, and FortiGate's whole configuration."""
    pki = cf.hierarchy()
    raw = tmp_path / "raw"
    (raw / "proxmox").mkdir(parents=True)
    (raw / "fortigate").mkdir()
    (raw / "proxmox" / "_replace.json").write_text(json.dumps({"pve249": "pvelab"}))
    uuid = "c8a69390-41ac-46a7-b502-c565c2bc21c8"
    info = {
        "data": [
            {
                "filename": "pve-ssl.pem",
                "subject": f"/OU=PVE Cluster Node/CN=pve249.home.local/OU={uuid}",
                "issuer": f"/CN=Proxmox Virtual Environment/OU={uuid}",
                "san": ["127.0.0.1", "localhost", "pve249", "pve249.home.local"],
                "pem": _pem(pki.leaf),
                "fingerprint": ":".join(["AB"] * 32),
            }
        ]
    }
    task = {"data": {"user": "someone249local@pve", "node": "pve249", "status": "stopped"}}
    glob = {"results": {"admin-server-cert": "self-sign", "admin-sport": 443, "timezone": "x"}}
    for device, seq, path, body in (
        ("proxmox", 1, "/api2/json/nodes/pve249/certificates/info", info),
        ("proxmox", 2, "/api2/json/nodes/pve249/tasks/x/status", task),
        ("fortigate", 1, "/api/v2/cmdb/system/global", glob),
    ):
        entry = {
            "seq": seq,
            "test": "t",
            "method": "GET",
            "path": path,
            "query": "",
            "status": 200,
            "content_type": "application/json;charset=UTF-8",
            "body": json.dumps(body),
        }
        (raw / device / f"{seq:04d}.json").write_text(json.dumps(entry))
    return raw


def _body(out: Path, device: str, seq: int) -> dict[str, object]:
    return json.loads(json.loads((out / device / f"{seq:04d}.json").read_text())["body"])  # type: ignore[no-any-return]


def test_names_accounts_uuids_fingerprints_and_configuration(tmp_path: Path) -> None:
    out = tmp_path / "out"
    assert run(_pve_raw(tmp_path), out) == 0
    text = "".join(p.read_text() for p in sorted(out.rglob("*.json")))
    for leftover in ("home.local", "someone249local", "c8a69390", "AB:AB", "timezone"):
        assert leftover not in text
    entry = _body(out, "proxmox", 1)["data"][0]  # type: ignore[index]
    assert entry["fingerprint"] == "<<FP:cert-1>>"
    assert entry["san"] == ["127.0.0.1", "localhost", "pvelab", "pvelab.lab.example"]
    assert "CN=pvelab.lab.example" in entry["subject"]
    assert "OU=00000000-0000-4000-8000-000000000001" in entry["issuer"]
    assert _body(out, "proxmox", 2)["data"]["user"] == USER  # type: ignore[index]
    assert _body(out, "fortigate", 1)["results"] == {
        "admin-server-cert": "self-sign",
        "admin-sport": 443,
    }


def test_a_second_run_on_its_own_output_keeps_certs_json(tmp_path: Path) -> None:
    first, second = tmp_path / "first", tmp_path / "second"
    assert run(_pve_raw(tmp_path), first) == 0
    assert run(first, second) == 0
    for device in ("proxmox", "fortigate"):
        assert (second / device / "certs.json").read_text() == (
            first / device / "certs.json"
        ).read_text()
        for file in (first / device).glob("0*.json"):
            assert (second / device / file.name).read_text() == file.read_text()


def test_leftovers_are_reported_by_kind_only() -> None:
    found = leftovers('{"a": "10.16.0.249", "b": "FG100FTK19000001"}', {"pve249": "x"})
    assert found == ["lab address", "serial number"]
    assert leftovers("pve249 here", {"pve249": "x"}) == ["lab name"]
    assert leftovers('{"body": "{\\"user\\": \\"marx@pam\\", \\"cn\\": \\"a.corp\\"}"}', {}) == [
        "internal domain",
        "account name",
    ]
    assert leftovers(":".join(["0A"] * 32) + " c8a69390-41ac-46a7-b502-c565c2bc21c8", {}) == [
        "fingerprint",
        "uuid",
    ]
