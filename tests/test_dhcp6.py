import io
import os
import socket
import struct
import tempfile
import unittest
from unittest.mock import Mock, patch

from scapy.layers.dhcp6 import (
    DHCP6, DHCP6_Advertise, DHCP6_Reply, DHCP6OptClientId,
    DHCP6OptServerId, DHCP6OptIA_PD, DHCP6OptIAPrefix,
    DHCP6OptDNSServers, DHCP6OptStatusCode, DUID_LL,
)

from src.dhcp6 import DhcpClient6, _options


SERVER = bytes(DUID_LL(lladdr="02:00:00:00:00:01"))
OTHER_SERVER = bytes(DUID_LL(lladdr="02:00:00:00:00:02"))


class Clock:
    def __init__(self):
        self.now = 0.0
        self.wall = 1700000000.0

    def monotonic(self):
        return self.now

    def time(self):
        return self.wall + self.now

    def advance(self, seconds):
        self.now += max(0, seconds)


class Stop:
    def __init__(self, clock):
        self.clock = clock
        self.stopped = False

    def is_set(self):
        return self.stopped

    def set(self):
        self.stopped = True

    def wait(self, seconds):
        if not self.stopped:
            self.clock.advance(seconds)
        return self.stopped


class FakeSocket:
    def __init__(self, clock, stop, respond=None):
        self.clock = clock
        self.stop = stop
        self.respond = respond
        self.sent = []
        self.pending = []
        self.timeouts = []
        self.closed = False
        self.error_after = None

    def sendto(self, data, destination):
        self.sent.append((self.clock.now, data, destination))
        if self.respond:
            self.respond(data, self)
        return len(data)

    def settimeout(self, seconds):
        self.timeout = seconds
        self.timeouts.append(seconds)

    def recvfrom(self, size):
        if self.error_after is not None and self.clock.now >= self.error_after:
            raise OSError("interface removed")
        if self.pending:
            return self.pending.pop(0)
        self.clock.advance(self.timeout)
        raise socket.timeout()

    def reply(self, packet, peer=("fe80::1", 547, 0, 7)):
        self.pending.append((bytes(packet), peer))

    def close(self):
        self.closed = True


class Dhcp6Tests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory(
            prefix=".dhcp6-test-", dir=os.path.dirname(__file__))
        self.addCleanup(self.directory.cleanup)
        self.events = []
        self.clock = Clock()
        self.stop = Stop(self.clock)
        self.client = DhcpClient6(self.directory.name, "wan-test", self.events.append)
        self.client._ifindex = 7
        self.patches = [
            patch("src.dhcp6.time.monotonic", self.clock.monotonic),
            patch("src.dhcp6.time.time", self.clock.time),
            patch("src.dhcp6.random.uniform", lambda low, high: (low + high) / 2),
        ]
        for item in self.patches:
            item.start()
            self.addCleanup(item.stop)

    def response(self, request=None, *, advertised=False, server=SERVER,
                 preferred=6, valid=12, t1=3, t2=6, iaid=None,
                 prefix="2001:db8:1234::", plen=56, dns=True):
        request = DHCP6(request) if request is not None else None
        transaction = request.trid if request is not None else 0x123456
        packet = (DHCP6_Advertise if advertised else DHCP6_Reply)(trid=transaction)
        packet /= DHCP6OptClientId(duid=self.client.duid)
        packet /= DHCP6OptServerId(duid=server)
        packet /= DHCP6OptIA_PD(
            iaid=self.client.iaid if iaid is None else iaid, T1=t1, T2=t2,
            iapdopt=[DHCP6OptIAPrefix(
                prefix=prefix, plen=plen, preflft=preferred, validlft=valid)])
        if dns:
            packet /= DHCP6OptDNSServers(dnsservers=["2001:db8::53", "2001:db8::54"])
        return packet

    def decode(self, packet, server=None):
        return self.client._decode(bytes(packet), 0x123456, 7, server)

    def run_client(self, sock):
        with patch.object(self.client, "_open_socket", return_value=sock):
            self.client._run(self.stop)

    def stop_on(self, reason):
        def callback(event):
            self.events.append(event)
            if event["reason"] == reason:
                self.stop.set()
        self.client.callback = callback

    def test_identity_is_persisted_and_interface_specific(self):
        again = DhcpClient6(self.directory.name, "wan-test", lambda event: None)
        other = DhcpClient6(self.directory.name, "other-wan", lambda event: None)
        self.assertEqual((self.client.duid, self.client.iaid), (again.duid, again.iaid))
        self.assertNotEqual(self.client.duid, other.duid)
        self.assertEqual(self.client.duid[:2], b"\0\4")

    def test_corrupt_identity_is_replaced(self):
        lease = dict(self.decode(self.response()), acquired=self.clock.time())
        self.client._save_state("dhcp6_lease", lease)
        self.client._save_state("dhcp6_identity", {"duid": "bad", "iaid": []})
        again = DhcpClient6(self.directory.name, "wan-test", lambda event: None)
        self.assertEqual(len(again.duid), 18)
        self.assertNotEqual(self.client.duid, again.duid)
        self.assertIsNone(again._load_state("dhcp6_lease"))

    def test_missing_identity_discards_lease_for_old_identity(self):
        lease = dict(self.decode(self.response()), acquired=self.clock.time())
        self.client._save_state("dhcp6_lease", lease)
        self.client._delete_state("dhcp6_identity")
        again = DhcpClient6(self.directory.name, "wan-test", lambda event: None)
        self.assertNotEqual(self.client.duid, again.duid)
        self.assertIsNone(again._load_state("dhcp6_lease"))

    def test_acquisition_emits_one_prefix_and_stop_removes_it(self):
        def respond(data, sock):
            if data[0] == 1:
                sock.reply(self.response(data, advertised=True))
            elif data[0] == 3:
                self.assertEqual(bytes(DHCP6(data)[DHCP6OptServerId].duid), SERVER)
                sock.reply(self.response(data))
        sock = FakeSocket(self.clock, self.stop, respond)
        self.stop_on("BOUND6")
        self.run_client(sock)
        self.assertEqual([event["reason"] for event in self.events], ["BOUND6", "STOP6"])
        bound, stopped = self.events
        self.assertEqual(bound["new_ip6_prefix"], "2001:db8:1234::/56")
        self.assertEqual(bound["new_dhcp6_name_servers"], "2001:db8::53 2001:db8::54")
        self.assertEqual(bound["new_preferred_life"], "6")
        self.assertEqual(bound["new_max_life"], "12")
        self.assertEqual(stopped["old_ip6_prefix"], bound["new_ip6_prefix"])
        self.assertIsNotNone(self.client._load_state("dhcp6_lease"))
        self.assertTrue(sock.closed)
        self.assertTrue(all(0 < value <= 0.5 for value in sock.timeouts))
        self.assertTrue(all(item[2] == ("ff02::1:2", 547, 0, 7) for item in sock.sent))
        self.assertEqual([item[1][0] for item in sock.sent], [1, 3])

    def test_rejects_malformed_and_mismatched_packets(self):
        packet = self.response()
        raw = bytes(packet)
        malformed = [
            b"", raw[:3], raw[:-1], raw + b"\x00",
            raw + struct.pack("!HH", 23, 16) + b"x",
            raw + struct.pack("!HH", 23, 1) + b"x",
            raw + bytes(DHCP6OptClientId(duid=self.client.duid)),
            raw + bytes(DHCP6OptIA_PD(iaid=self.client.iaid)),
            raw + bytes(DHCP6OptStatusCode(statuscode=6)),
            raw + b"\0\x0d\0\x01\0",
            raw + b"\0\x07\0\0",
            raw + b"\0\x08\0\x01\0",
            raw + b"\0\x0c\0\x01\0",
            bytes(self.response(server=b"\0\3")),
            bytes(self.response(server=b"\0\4" + b"x" * 17)),
            bytes(self.response(iaid=self.client.iaid ^ 1)),
            bytes(self.response(preferred=13)),
            bytes(self.response(valid=0, preferred=0)),
            bytes(self.response(t1=7, t2=6)),
            bytes(self.response(t1=12, t2=12)),
            bytes(self.response(prefix="fe80::")),
            bytes(self.response(prefix="ff00::")),
            bytes(self.response(prefix="::", plen=64)),
            bytes(self.response(prefix="2001:db8:1234::1")),
            bytes(self.response(plen=65)),
            bytes(self.response(plen=129)),
        ]
        for value in malformed:
            with self.subTest(packet=value.hex()):
                self.assertIsNone(self.client._decode(value, 0x123456, 7))
        self.assertIsNone(self.client._decode(raw, 0x123457, 7))
        self.assertIsNone(self.client._decode(raw, 0x123456, 2))
        self.assertIsNone(self.decode(packet, OTHER_SERVER))
        wrong_client = packet.copy()
        wrong_client[DHCP6OptClientId].duid = OTHER_SERVER
        self.assertIsNone(self.decode(wrong_client))
        self.assertIsNotNone(self.decode(packet, SERVER))

    def test_nested_status_and_truncation_are_rejected(self):
        for nested in (
            bytes(DHCP6OptStatusCode(statuscode=6)),
            b"\0\x1a\0\x19" + b"\0" * 24,
            b"\0\x0d\0\x01\0",
        ):
            packet = self.response(dns=False)
            data = bytes(packet)
            options = _options(data[4:])
            parts = []
            for code, value in options:
                if code == 25:
                    value += nested
                parts.append(struct.pack("!HH", code, len(value)) + value)
            self.assertIsNone(self.decode(data[:4] + b"".join(parts)))
        packet = self.response()
        packet[DHCP6OptIAPrefix].iaprefopts = [DHCP6OptStatusCode(statuscode=6)]
        self.assertIsNone(self.decode(packet))

    def test_selects_one_usable_prefix_and_derives_timers(self):
        packet = self.response(t1=0, t2=0)
        packet[DHCP6OptIA_PD].iapdopt = [
            DHCP6OptIAPrefix(prefix="2001:db8:1::", plen=80, preflft=6, validlft=12),
            DHCP6OptIAPrefix(prefix="2001:db8:2::", plen=64, preflft=6, validlft=12),
            DHCP6OptIAPrefix(prefix="2001:db8:3::", plen=64, preflft=6, validlft=12),
        ]
        lease = self.decode(packet)
        self.assertEqual(lease["prefix"], "2001:db8:2::/64")
        self.assertEqual(lease["t1"], 3)
        self.assertAlmostEqual(lease["t2"], 4.8)

    def test_default_rebind_timer_is_bounded_after_explicit_renew_timer(self):
        for t1 in (700, 950):
            with self.subTest(t1=t1):
                lease = self.decode(self.response(
                    preferred=1000, valid=1000, t1=t1, t2=0))
                self.assertIsNotNone(lease)
                self.assertLessEqual(t1, lease["t2"])
                self.assertLess(lease["t2"], 1000)

    def test_dns_options_are_validated_and_optional(self):
        packet = self.response(dns=False)
        self.assertEqual(self.decode(packet)["dns"], [])
        for servers in (["::"], ["ff02::1"]):
            self.assertIsNone(self.decode(packet / DHCP6OptDNSServers(dnsservers=servers)))
        duplicate = self.response() / DHCP6OptDNSServers(dnsservers=["2001:db8::55"])
        self.assertIsNone(self.decode(duplicate))

    def test_renew_uses_server_and_updates_old_and_new_fields(self):
        def respond(data, sock):
            if data[0] == 1:
                sock.reply(self.response(data, advertised=True))
            elif data[0] == 3:
                sock.reply(self.response(data))
            elif data[0] == 5:
                self.assertEqual(bytes(DHCP6(data)[DHCP6OptServerId].duid), SERVER)
                sock.reply(self.response(data, prefix="2001:db8:5678::"))
        sock = FakeSocket(self.clock, self.stop, respond)
        self.stop_on("RENEW6")
        self.run_client(sock)
        self.assertEqual([event["reason"] for event in self.events],
                         ["BOUND6", "RENEW6", "STOP6"])
        self.assertEqual(self.events[1]["old_ip6_prefix"], "2001:db8:1234::/56")
        self.assertEqual(self.events[1]["new_ip6_prefix"], "2001:db8:5678::/56")
        self.assertGreaterEqual(next(t for t, data, _ in sock.sent if data[0] == 5), 3)

    def test_silent_renew_rebinds_to_another_server(self):
        def respond(data, sock):
            if data[0] == 1:
                sock.reply(self.response(data, advertised=True))
            elif data[0] == 3:
                sock.reply(self.response(data))
            elif data[0] == 5:
                sock.reply(self.response(data, server=OTHER_SERVER))
            elif data[0] == 6:
                self.assertNotIn(2, [code for code, _ in _options(data[4:])])
                sock.reply(self.response(data, server=OTHER_SERVER))
        sock = FakeSocket(self.clock, self.stop, respond)
        self.stop_on("REBIND6")
        self.run_client(sock)
        self.assertEqual([event["reason"] for event in self.events],
                         ["BOUND6", "REBIND6", "STOP6"])
        self.assertEqual(self.client._load_state("dhcp6_lease")["server"], OTHER_SERVER.hex())

    def test_expiry_removes_state_and_retries_solicit(self):
        acquired = [False]
        def respond(data, sock):
            if data[0] == 1:
                if acquired[0]:
                    self.stop.set()
                else:
                    sock.reply(self.response(data, advertised=True))
            elif data[0] == 3:
                acquired[0] = True
                sock.reply(self.response(data))
        sock = FakeSocket(self.clock, self.stop, respond)
        self.run_client(sock)
        self.assertEqual([event["reason"] for event in self.events], ["BOUND6", "EXPIRE6"])
        self.assertIsNone(self.client._load_state("dhcp6_lease"))
        self.assertGreaterEqual(self.clock.now, 12)

    def check_withdrawal(self, kind, status_scope=None):
        acquired = [False]
        def respond(data, sock):
            if data[0] == 1:
                if acquired[0]:
                    self.assertIsNone(self.client._load_state("dhcp6_lease"))
                    self.stop.set()
                else:
                    sock.reply(self.response(data, advertised=True))
            elif data[0] == 3:
                acquired[0] = True
                sock.reply(self.response(data))
            elif data[0] == kind:
                reply = self.response(data, preferred=0, valid=0, t1=0, t2=0)
                if status_scope == "top":
                    reply[DHCP6OptServerId].remove_payload()
                    reply /= DHCP6OptStatusCode(statuscode=3)
                elif status_scope == "pd":
                    reply[DHCP6OptIA_PD].iapdopt = [DHCP6OptStatusCode(statuscode=3)]
                sock.reply(reply)
        sock = FakeSocket(self.clock, self.stop, respond)
        self.run_client(sock)
        self.assertEqual([event["reason"] for event in self.events], ["BOUND6", "EXPIRE6"])
        self.assertEqual(self.events[1]["old_ip6_prefix"], "2001:db8:1234::/56")
        self.assertLess(self.clock.now, 12)
        self.assertIsNone(self.client._load_state("dhcp6_lease"))
        self.assertIsNone(self.client._installed)

    def test_renew_withdrawal_expires_immediately_and_reacquires(self):
        self.check_withdrawal(5)

    def test_rebind_withdrawal_expires_immediately_and_reacquires(self):
        self.check_withdrawal(6)

    def test_renew_top_level_no_binding_expires_and_reacquires(self):
        self.check_withdrawal(5, "top")

    def test_rebind_ia_pd_no_binding_expires_and_reacquires(self):
        self.check_withdrawal(6, "pd")

    def test_no_binding_requires_revalidation_and_matching_identity(self):
        packet = self.response()
        packet[DHCP6OptIA_PD].iapdopt = [DHCP6OptStatusCode(statuscode=3)]
        args = (0x123456, 7, SERVER, "2001:db8:1234::/56")
        self.assertEqual(self.client._decode(bytes(packet), *args), {"revoked": True})
        self.assertIsNone(self.decode(packet))
        self.assertIsNone(self.client._decode(
            bytes(packet), args[0] ^ 1, *args[1:]))
        self.assertIsNone(self.client._decode(
            bytes(packet), *args[:2], OTHER_SERVER, args[-1]))
        packet[DHCP6OptIA_PD].iaid ^= 1
        self.assertIsNone(self.client._decode(bytes(packet), *args))

    def test_withdrawal_requires_matching_prefix_identity_and_transaction(self):
        packet = self.response(preferred=0, valid=0, t1=0, t2=0)
        args = (0x123456, 7, SERVER, "2001:db8:1234::/56")
        self.assertEqual(self.client._decode(bytes(packet), *args), {"revoked": True})
        for value, transaction, expected, server, prefix in (
            (packet, 0x123457, 7, SERVER, args[-1]),
            (packet, 0x123456, 7, OTHER_SERVER, args[-1]),
            (packet, 0x123456, 7, SERVER, "2001:db8:5678::/56"),
            (packet, 0x123456, 7, SERVER, None),
            (packet, 0x123456, 2, SERVER, args[-1]),
            (self.response(preferred=0, valid=0, iaid=self.client.iaid ^ 1),
             *args),
            (self.response(preferred=1, valid=0), *args),
            (packet / DHCP6OptStatusCode(statuscode=6), *args),
        ):
            self.assertIsNone(self.client._decode(
                bytes(value), transaction, expected, server, prefix))
        malformed_dns = bytes(packet) + b"\0\x17\0\x01\0"
        self.assertIsNone(self.client._decode(malformed_dns, *args))

    def test_restart_rebinds_before_publishing_prefix(self):
        lease = self.decode(self.response())
        lease["acquired"] = self.clock.time() - 2
        self.client._save_state("dhcp6_lease", lease)
        def respond(data, sock):
            self.assertEqual(self.events, [])
            self.assertEqual(data[0], 6)
            sock.reply(self.response(data, server=OTHER_SERVER))
        sock = FakeSocket(self.clock, self.stop, respond)
        self.stop_on("REBIND6")
        self.run_client(sock)
        self.assertEqual([event["reason"] for event in self.events], ["REBIND6", "STOP6"])
        self.assertNotIn("old_ip6_prefix", self.events[0])

    def test_restart_silence_never_publishes_saved_lease(self):
        lease = self.decode(self.response())
        lease["acquired"] = self.clock.time() - 10
        self.client._save_state("dhcp6_lease", lease)
        def respond(data, sock):
            if data[0] == 1:
                self.stop.set()
        sock = FakeSocket(self.clock, self.stop, respond)
        self.run_client(sock)
        self.assertEqual(self.events, [])
        self.assertEqual([data[0] for _, data, _ in sock.sent], [6, 1])
        self.assertIsNone(self.client._load_state("dhcp6_lease"))

    def test_restart_revalidation_silence_is_bounded_for_long_lease(self):
        lease = self.decode(self.response(
            preferred=3600, valid=7200, t1=1800, t2=2880))
        lease["acquired"] = self.clock.time()
        self.client._save_state("dhcp6_lease", lease)
        def respond(data, sock):
            if data[0] == 1:
                self.assertIsNone(self.client._load_state("dhcp6_lease"))
                self.stop.set()
        sock = FakeSocket(self.clock, self.stop, respond)
        self.run_client(sock)
        self.assertEqual(self.events, [])
        self.assertEqual([data[0] for _, data, _ in sock.sent], [6, 6, 6, 1])
        self.assertGreaterEqual(self.clock.now, 60)
        self.assertLessEqual(self.clock.now, 61)

    def test_invalid_or_expired_saved_leases_are_discarded(self):
        lease = self.decode(self.response())
        lease["acquired"] = self.clock.time()
        variants = [
            {"acquired": self.clock.time() - 13},
            {"acquired": self.clock.time() + 1},
            {"dns": ["invalid"]}, {"dns": ["ff02::1"]},
            {"t2": "broken"}, {"valid": -1},
            {"prefix": "fe80::/64"}, {"prefix": "::/64"},
            {"prefix": "fe00::/8"}, {"prefix": "::ffff:0:0/64"},
            {"server": "invalid"}, {"valid": float("inf")},
        ]
        for update in variants:
            self.client._save_state("dhcp6_lease", dict(lease, **update))
            self.assertIsNone(self.client._restore_lease(), update)
            self.assertIsNone(self.client._load_state("dhcp6_lease"))

    def test_socket_error_clears_installed_state_but_retains_revalidation(self):
        def respond(data, sock):
            if data[0] == 1:
                sock.reply(self.response(data, advertised=True))
            elif data[0] == 3:
                sock.reply(self.response(data))
                sock.error_after = self.clock.now + 1
        sock = FakeSocket(self.clock, self.stop, respond)
        with self.assertRaises(OSError):
            self.run_client(sock)
        self.assertEqual([event["reason"] for event in self.events], ["BOUND6", "STOP6"])
        self.assertTrue(sock.closed)
        self.assertIsNone(self.client._installed)
        self.assertIsNotNone(self.client._load_state("dhcp6_lease"))

    def test_silence_retransmits_with_elapsed_time_and_bounded_receives(self):
        sock = FakeSocket(self.clock, self.stop)
        result = self.client._exchange(sock, self.stop, 1, 2, 10)
        self.assertIsNone(result)
        self.assertEqual([when for when, _, _ in sock.sent], [0, 1, 3, 7])
        self.assertTrue(all(0 < value <= 0.5 for value in sock.timeouts))
        elapsed = []
        for _, data, _ in sock.sent:
            elapsed.append(struct.unpack("!H", dict(_options(data[4:]))[8])[0])
        self.assertEqual(elapsed, [0, 100, 300, 700])
        self.assertEqual(len({DHCP6(data).trid for _, data, _ in sock.sent}), 1)

    def test_bad_source_port_and_scope_are_ignored(self):
        def respond(data, sock):
            for peer in (("fe80::1", 546, 0, 7), ("fe80::1", 547, 0, 8),
                         ("ff02::1", 547, 0, 7), ("::", 547, 0, 7)):
                sock.reply(self.response(data, advertised=True), peer)
        sock = FakeSocket(self.clock, self.stop, respond)
        self.assertIsNone(self.client._exchange(sock, self.stop, 1, 2, 1))

    def test_socket_is_bound_to_linklocal_and_multicast_interface(self):
        sock = Mock()
        addresses = io.StringIO(
            "fe800000000000000000000000000099 07 40 20 40 wan-test\n"
            "fe800000000000000000000000000001 07 40 20 80 wan-test\n")
        with patch("src.dhcp6.open", return_value=addresses), \
                patch("src.dhcp6.socket.if_nametoindex", return_value=7), \
                patch("src.dhcp6.socket.socket", return_value=sock):
            self.assertIs(self.client._open_socket(), sock)
        sock.bind.assert_called_once_with(("fe80::1", 546, 0, 7))
        sock.setsockopt.assert_any_call(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_IF, 7)
        sock.setsockopt.assert_any_call(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, b"wan-test\0")

    def test_socket_setup_failure_closes_socket(self):
        sock = Mock()
        sock.bind.side_effect = OSError("not ready")
        addresses = io.StringIO(
            "fe800000000000000000000000000001 07 40 20 80 wan-test\n")
        with patch("src.dhcp6.open", return_value=addresses), \
                patch("src.dhcp6.socket.if_nametoindex", return_value=7), \
                patch("src.dhcp6.socket.socket", return_value=sock):
            with self.assertRaises(OSError):
                self.client._open_socket()
        sock.close.assert_called_once_with()


if __name__ == "__main__":
    unittest.main()
