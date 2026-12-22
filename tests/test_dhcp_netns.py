"""Opt-in wire tests; run as root with RUN_DHCP_NETNS_TESTS=1.

For example: sudo env RUN_DHCP_NETNS_TESTS=1 python -m unittest discover -s tests
Both ends of every veth live in disposable namespaces, never on a host interface.
This file also supplies the isolated client and Scapy server subprocess entrypoints.
"""

import importlib
import json
import os
from pathlib import Path
import select
import shutil
import subprocess
import sys
import threading
import time
import unittest
import uuid


ROOT = Path(__file__).resolve().parents[1]
CLIENT_MAC = "02:00:00:00:00:02"
SERVER_MAC = "02:00:00:00:00:01"


def _client(version, state_dir):
    sys.path.insert(0, str(ROOT))
    client_type = getattr(importlib.import_module("src.dhcp" + version),
                          "DhcpClient" + version)
    callbacks = []
    bound = threading.Event()

    def callback(command):
        callbacks.append(dict(command))
        if command.get("reason") == ("BOUND" if version == "4" else "BOUND6"):
            bound.set()

    client = client_type(state_dir, "wan0", callback)
    try:
        client.start()
        if not bound.wait(8):
            raise AssertionError("No BOUND callback: %r" % callbacks)
    finally:
        client.stop()
        client.shutdown()
    if client.thread is not None and client.thread.is_alive():
        raise AssertionError("DHCP client thread survived shutdown")
    print(json.dumps(callbacks), flush=True)


def _server(version):
    from scapy.all import BOOTP, DHCP, Ether, IP, IPv6, UDP, conf
    from scapy.layers.dhcp6 import (
        DHCP6_Advertise, DHCP6_Reply, DHCP6_Request, DHCP6_Solicit,
        DHCP6OptClientId, DHCP6OptDNSServers, DHCP6OptDNSDomains,
        DHCP6OptIA_PD, DHCP6OptIAPrefix, DHCP6OptServerId, DUID_LL,
    )

    conf.verb = 0
    exchanges = []
    transaction = None
    client_identity = None
    iaid = None
    server_duid = DUID_LL(lladdr=SERVER_MAC)
    wire = conf.L2socket(iface="fixture0")
    try:
        print("READY", flush=True)
        deadline = time.monotonic() + 12
        while time.monotonic() < deadline:
            remaining = max(0, min(0.2, deadline - time.monotonic()))
            if not select.select([wire], [], [], remaining)[0]:
                continue
            packet = wire.recv()
            if packet is None or Ether not in packet or packet[Ether].src != CLIENT_MAC:
                continue
            if version == "4":
                if BOOTP not in packet or DHCP not in packet or UDP not in packet:
                    continue
                assert (packet[UDP].sport, packet[UDP].dport) == (68, 67)
                options = {item[0]: item[1] for item in packet[DHCP].options
                           if isinstance(item, tuple)}
                message_type = options.get("message-type")
                if message_type == 1:
                    transaction = packet[BOOTP].xid
                    exchanges.append("DISCOVER")
                    response_type = "offer"
                elif message_type == 3:
                    assert exchanges and exchanges[0] == "DISCOVER", exchanges
                    assert packet[BOOTP].xid == transaction
                    assert options.get("requested_addr") == "192.0.2.10", options
                    assert options.get("server_id") == "192.0.2.1", options
                    exchanges.append("REQUEST")
                    response_type = "ack"
                else:
                    continue
                response = (
                    Ether(src=SERVER_MAC, dst="ff:ff:ff:ff:ff:ff")
                    / IP(src="192.0.2.1", dst="255.255.255.255")
                    / UDP(sport=67, dport=68)
                    / BOOTP(op=2, xid=transaction, yiaddr="192.0.2.10",
                            siaddr="192.0.2.1", chaddr=packet[BOOTP].chaddr,
                            flags=packet[BOOTP].flags)
                    / DHCP(options=[
                        ("message-type", response_type), ("server_id", "192.0.2.1"),
                        ("subnet_mask", "255.255.255.0"), ("router", "192.0.2.1"),
                        ("name_server", "192.0.2.53", "192.0.2.54"),
                        ("lease_time", 600), ("renewal_time", 300),
                        ("rebinding_time", 525), "end",
                    ])
                )
                wire.send(response)
                exchanges.append(response_type.upper())
                if response_type == "ack":
                    break
            else:
                if IPv6 not in packet or UDP not in packet:
                    continue
                if (packet[UDP].sport, packet[UDP].dport) != (546, 547):
                    continue
                assert packet[IPv6].src == "fe80::2"
                assert packet[IPv6].dst == "ff02::1:2"
                assert DHCP6OptIA_PD in packet, packet.summary()
                if DHCP6_Solicit in packet:
                    request = packet[DHCP6_Solicit]
                    client_identity = bytes(packet[DHCP6OptClientId].duid)
                    iaid = packet[DHCP6OptIA_PD].iaid
                    exchanges.append("SOLICIT")
                    response = DHCP6_Advertise(trid=request.trid)
                elif DHCP6_Request in packet:
                    assert exchanges and exchanges[0] == "SOLICIT", exchanges
                    request = packet[DHCP6_Request]
                    assert bytes(packet[DHCP6OptClientId].duid) == client_identity
                    assert bytes(packet[DHCP6OptServerId].duid) == bytes(server_duid)
                    assert packet[DHCP6OptIA_PD].iaid == iaid
                    exchanges.append("REQUEST")
                    response = DHCP6_Reply(trid=request.trid)
                else:
                    continue
                response = (
                    Ether(src=SERVER_MAC, dst=CLIENT_MAC)
                    / IPv6(src="fe80::1", dst=packet[IPv6].src)
                    / UDP(sport=547, dport=546) / response
                    / DHCP6OptServerId(duid=server_duid)
                    / DHCP6OptClientId(duid=packet[DHCP6OptClientId].duid)
                    / DHCP6OptIA_PD(
                        iaid=packet[DHCP6OptIA_PD].iaid, T1=300, T2=480,
                        iapdopt=[DHCP6OptIAPrefix(
                            prefix="2001:db8:1234::", plen=56,
                            preflft=600, validlft=1200)])
                    / DHCP6OptDNSServers(dnsservers=["2001:db8::53", "2001:db8::54"])
                    / DHCP6OptDNSDomains(dnsdomains=["example.test"])
                )
                wire.send(response)
                final = DHCP6_Reply in response
                exchanges.append("REPLY" if final else "ADVERTISE")
                if final:
                    break
        else:
            raise AssertionError("Fixture timed out after exchanges: %r" % exchanges)
        print(json.dumps(exchanges), flush=True)
    finally:
        wire.close()


@unittest.skipUnless(
    os.environ.get("RUN_DHCP_NETNS_TESTS") == "1"
    and hasattr(os, "geteuid") and os.geteuid() == 0 and shutil.which("ip"),
    "requires RUN_DHCP_NETNS_TESTS=1, root, and iproute2",
)
class DhcpNamespaceTests(unittest.TestCase):
    def _ip(self, *args):
        return subprocess.run(
            ["ip", *args], check=True, capture_output=True, text=True, timeout=3,
        )

    @staticmethod
    def _delete_namespace(name):
        subprocess.run(["ip", "netns", "del", name], check=False,
                       capture_output=True, timeout=3)

    @staticmethod
    def _stop_process(process):
        if process.poll() is None:
            process.terminate()
        try:
            process.communicate(timeout=1)
        except subprocess.TimeoutExpired:
            process.kill()
            process.communicate(timeout=2)

    def setUp(self):
        suffix = uuid.uuid4().hex[:12]
        self.client_ns = "dhcp-client-" + suffix
        self.server_ns = "dhcp-server-" + suffix
        self.state_dir = ROOT / "tests" / (".dhcp-state-" + suffix)
        self.state_dir.mkdir()
        self.addCleanup(shutil.rmtree, self.state_dir)
        for namespace in (self.client_ns, self.server_ns):
            self.addCleanup(self._delete_namespace, namespace)
            self._ip("netns", "add", namespace)
            self._ip("-n", namespace, "link", "set", "lo", "up")
        self._ip("netns", "exec", self.client_ns, "ip", "link", "add",
                 "wan0", "type", "veth", "peer", "name", "fixture0",
                 "netns", self.server_ns)
        for namespace, interface, mac, address in (
            (self.client_ns, "wan0", CLIENT_MAC, "fe80::2"),
            (self.server_ns, "fixture0", SERVER_MAC, "fe80::1"),
        ):
            self._ip("-n", namespace, "link", "set", interface, "address", mac, "up")
            self._ip("-n", namespace, "-6", "addr", "flush", "dev", interface, "scope", "link")
            self._ip("-n", namespace, "-6", "addr", "add", address + "/64",
                     "dev", interface, "nodad")
        self._ip("-n", self.server_ns, "addr", "add", "192.0.2.1/24", "dev", "fixture0")

    def _command(self, namespace, mode, version):
        return ["ip", "netns", "exec", namespace, sys.executable,
                str(Path(__file__).resolve()), mode, version, str(self.state_dir)]

    def _exchange(self, version, expected_exchanges):
        server = subprocess.Popen(
            self._command(self.server_ns, "--server", version),
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, cwd=ROOT,
        )
        self.addCleanup(self._stop_process, server)
        self.assertTrue(select.select([server.stdout], [], [], 4)[0],
                        "Scapy fixture did not become ready")
        ready = server.stdout.readline().strip()
        if ready != "READY":
            output, errors = server.communicate(timeout=2)
            self.fail("Fixture failed to start: %s %s %s" % (ready, output, errors))
        client = subprocess.run(
            self._command(self.client_ns, "--client", version),
            capture_output=True, text=True, timeout=15, cwd=ROOT,
        )
        try:
            output, errors = server.communicate(timeout=3)
        except subprocess.TimeoutExpired:
            server.terminate()
            output, errors = server.communicate(timeout=2)
            self.fail("Fixture timed out: %s %s; client: %s %s" %
                      (output, errors, client.stdout, client.stderr))
        self.assertEqual(server.returncode, 0, "Fixture: " + output + errors)
        self.assertEqual(client.returncode, 0, "Client: " + client.stdout + client.stderr)
        self.assertEqual(json.loads(output), expected_exchanges)
        return json.loads(client.stdout)

    def test_dhcp4_discover_offer_request_ack(self):
        callbacks = self._exchange("4", ["DISCOVER", "OFFER", "REQUEST", "ACK"])
        bound = [item for item in callbacks if item["reason"] == "BOUND"]
        self.assertEqual(len(bound), 1, callbacks)
        self.assertEqual(bound[0], {
            "reason": "BOUND", "interface": "wan0",
            "new_ip_address": "192.0.2.10", "new_network_number": "192.0.2.0",
            "new_subnet_mask": "255.255.255.0", "new_dhcp_lease_time": "600",
            "new_routers": "192.0.2.1",
            "new_domain_name_servers": "192.0.2.53 192.0.2.54",
        })

    def test_dhcp6_solicit_advertise_request_reply(self):
        callbacks = self._exchange("6", ["SOLICIT", "ADVERTISE", "REQUEST", "REPLY"])
        bound = [item for item in callbacks if item["reason"] == "BOUND6"]
        self.assertEqual(len(bound), 1, callbacks)
        self.assertEqual(bound[0], {
            "reason": "BOUND6", "interface": "wan0",
            "new_ip6_prefix": "2001:db8:1234::/56",
            "new_preferred_life": "600", "new_max_life": "1200",
            "new_dhcp6_name_servers": "2001:db8::53 2001:db8::54",
        })


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] in ("--client", "--server"):
        if sys.argv[1] == "--client":
            _client(sys.argv[2], sys.argv[3])
        else:
            _server(sys.argv[2])
    else:
        unittest.main()
