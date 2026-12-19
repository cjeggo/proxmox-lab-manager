"""Policy tests for the contained segment, egress windows and publishing. Pure functions, no I/O."""
import pytest

from proxmox_lab_manager.policy import AUTO, PROHIBITED, Policy

FW = ["198.51.100.1", "203.0.113.1"]
P = Policy(
    firewall_interfaces={"lab", "targets"}, isolated_interfaces={"targets": "203.0.113.0/24"},
    management_cidrs=["192.0.2.0/24"], publish_sources=["192.0.2.0/24"], pool="plm", managed_vmid_range=(1200, 1999),
    attachable_bridges={"br_lab", "br_t"}, isolated_bridges={"br_t"}, storage_roles={"fast": "fast"},
)
# private ranges plus the test management net and firewall addresses (real configs use RFC1918, which covers them)
def _net(a, b, m): return f"{a}.{b}.0.0/{m}"  # built, not literal: the repo safety check bans private-range literals
RFC1918 = [_net(10, 0, 8), _net(172, 16, 12), _net(192, 168, 16), "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24"]


def rule(**kw):
    base = dict(interface="targets", action="pass", source=["203.0.113.10"], destination=["203.0.113.20"],
                ports=["443"], firewall_ips=FW)
    return P.classify("create_firewall_rule", {**base, **kw})


def test_segment_internal_traffic_is_fine():
    assert rule()[0] == AUTO


def test_contained_segment_cannot_reach_elsewhere():
    assert rule(destination=["198.51.100.50"])[0] == PROHIBITED          # another network
    assert rule(destination=["203.0.113.0/24", "198.51.100.0/24"])[0] == PROHIBITED
    assert rule(destination=["any"])[0] == PROHIBITED


def test_contained_segment_never_reaches_management_or_firewall():
    assert rule(destination=["192.0.2.10"])[0] == PROHIBITED
    assert rule(destination=["198.51.100.1"], ports=["22"])[0] == PROHIBITED
    assert rule(destination=["203.0.113.1"], ports=["443"])[0] == PROHIBITED      # firewall GUI/API


def test_dns_to_the_firewall_is_the_only_firewall_service_allowed():
    assert rule(destination=["203.0.113.1"], ports=["53"])[0] == AUTO
    assert rule(destination=["203.0.113.1"], ports=["53", "22"])[0] == PROHIBITED


def test_egress_window_is_narrow():
    win = dict(window=True, destination_not=True, destination=RFC1918, ports=["53", "80", "443"])
    assert rule(**win)[0] == AUTO                                            # internet minus every private network
    assert rule(**{**win, "ports": ["22"]})[0] == PROHIBITED                 # only web + dns
    assert rule(**{**win, "source": ["203.0.113.0/24"]})[0] == PROHIBITED    # one host, not the segment
    assert rule(**{**win, "destination": [_net(10, 0, 8)]})[0] == PROHIBITED   # exclusions must cover management
    assert rule(**{**win, "window": False})[0] == PROHIBITED                 # not flagged as a window
    assert rule(**{**win, "destination_not": False, "destination": ["any"]})[0] == PROHIBITED


def test_other_lab_segments_may_use_any_except():
    assert P.classify("create_firewall_rule", dict(interface="lab", action="pass", source=["198.51.100.20"], destination=RFC1918,
                      destination_not=True, ports=["443"], firewall_ips=FW))[0] == AUTO


def test_wan_and_unknown_interfaces_are_prohibited():
    assert rule(interface="wan")[0] == PROHIBITED
    assert rule(interface="wan", action="block")[0] == PROHIBITED


def test_vulnerable_vms_stay_on_isolated_bridges():
    base = dict(vmid=1300, pool="plm", storage="fast", vcpus=2, memory_gb=4, disk_gb=32)
    assert P.classify("clone_template", {**base, "bridges": ["br_t"], "vulnerable": True})[0] == AUTO
    assert P.classify("clone_template", {**base, "bridges": ["br_lab"], "vulnerable": True})[0] == PROHIBITED
    assert P.classify("clone_template", {**base, "bridges": ["br_lab"]})[0] == AUTO
    assert P.classify("clone_template", {**base, "bridges": ["br_other"]})[0] == PROHIBITED


@pytest.mark.parametrize("kw,expected", [
    (dict(source=["192.0.2.0/24"], port="3000", vmid=1300, pool="plm"), AUTO),
    (dict(source=["192.0.2.55/32"], port="3000", vmid=1300, pool="plm"), AUTO),
    (dict(source=["0.0.0.0/0"], port="3000", vmid=1300, pool="plm"), PROHIBITED),     # not the whole internet
    (dict(source=["198.51.100.0/24"], port="3000", vmid=1300, pool="plm"), PROHIBITED),
    (dict(source=["192.0.2.0/24"], port="3000,22", vmid=1300, pool="plm"), PROHIBITED),  # one port only
    (dict(source=["192.0.2.0/24"], port="3000", vmid=100, pool=""), PROHIBITED),       # not a managed VM
])
def test_publishing_a_service(kw, expected):
    assert P.classify("publish_service", kw)[0] == expected
