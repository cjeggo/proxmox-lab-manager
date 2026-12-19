import json

import httpx
import pytest

from proxmox_lab_manager.config import Endpoint
from proxmox_lab_manager.discovery import discover
from proxmox_lab_manager.opnsense import OPNsenseClient
from proxmox_lab_manager.proxmox import ProxmoxClient

PX = Endpoint("https://pve.example.lan:8006", {"token": "u@pve!t=secret"})
OP = Endpoint("http://opn.example.lan", {"key": "k", "secret": "s"})


def px_handler(req: httpx.Request):
    assert req.method == "GET"
    assert req.headers["authorization"] == "PVEAPIToken=u@pve!t=secret"
    data = {
        "/api2/json/version": {"version": "9.0"},
        "/api2/json/nodes": [{"node": "n1"}],
    }.get(req.url.path)
    if data is None and req.url.path.endswith("/disks/list"):
        return httpx.Response(501, json={})  # unsupported endpoint
    return httpx.Response(200, json={"data": data if data is not None else []})


def op_handler(req: httpx.Request):
    if req.method == "POST":
        assert "/search" in req.url.path
    return httpx.Response(200, json={"rows": [], "status": "ok"})


def clients():
    return (ProxmoxClient(PX, httpx.MockTransport(px_handler)),
            OPNsenseClient(OP, httpx.MockTransport(op_handler)))


def test_discovery_records_failures_without_aborting():
    px, op = clients()
    r = discover(px, op)
    assert r["proxmox"]["version"]["data"] == {"version": "9.0"}
    assert r["proxmox"]["n1"]["disks"]["ok"] is False
    assert r["proxmox"]["n1"]["vms"]["ok"] is True
    assert r["opnsense"]["transport_insecure_http"] is True
    assert "secret" not in json.dumps(r)


def test_opnsense_refuses_non_search_post():
    _, op = clients()
    with pytest.raises(ValueError):
        op.search("/firewall/filter/apply")


def test_clients_expose_no_write_methods():
    px, op = clients()
    for c in (px, op):
        assert not any(m in dir(c) for m in ("post", "put", "delete", "patch"))


def test_wait_task_polling_and_failure():
    states = iter([{"status": "running"}, {"status": "running"}, {"status": "stopped", "exitstatus": "OK"}])
    px = ProxmoxClient(PX, httpx.MockTransport(lambda r: httpx.Response(200, json={"data": next(states)})))
    assert px.wait_task("n1", "UPID:x", sleep=lambda s: None)["exitstatus"] == "OK"
    bad = ProxmoxClient(PX, httpx.MockTransport(lambda r: httpx.Response(200, json={"data": {"status": "stopped", "exitstatus": "ERROR"}})))
    with pytest.raises(RuntimeError):
        bad.wait_task("n1", "UPID:x", sleep=lambda s: None)
    hung = ProxmoxClient(PX, httpx.MockTransport(lambda r: httpx.Response(200, json={"data": {"status": "running"}})))
    with pytest.raises(TimeoutError):
        hung.wait_task("n1", "UPID:x", timeout=0, sleep=lambda s: None)
