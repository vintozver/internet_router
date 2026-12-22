import ctypes
import socket
import unittest
from unittest.mock import Mock, patch

from scapy.layers.dhcp import BOOTP, DHCP
from scapy.layers.inet import IP, UDP
from scapy.layers.l2 import Ether

from src.dhcp4 import DhcpClient4, _SockFprog


MAC = b"\x02\x00\x00\x00\x00\x01"
SERVER = "192.0.2.1"
ADDRESS = "192.0.2.10"


def reply(xid=123, kind="ack", server=SERVER, address=ADDRESS,
          lease=100, extra=(), mac=MAC):
    options = [("message-type", kind), ("server_id", server),
               ("subnet_mask", "255.255.255.0"), ("lease_time", lease)]
    options += list(extra)
    return bytes(Ether(src="02:00:00:00:00:02", dst="02:00:00:00:00:01") /
                 IP(src=server, dst="255.255.255.255") /
                 UDP(sport=67, dport=68) /
                 BOOTP(op=2, htype=1, hlen=6, xid=xid, chaddr=mac,
                       yiaddr=address) / DHCP(options=options + ["end"]))


class Clock:
    def __init__(self):
        self.now = 0.

    def monotonic(self):
        return self.now

    def time(self):
        return 10000. + self.now


class Transport:
    def __init__(self, clock, handler, until):
        self.clock = clock
        self.handler = handler
        self.until = until
        self.queue = []
        self.sent = []
        self.closed = False

    def bind(self, address):
        self.bound = address

    def setsockopt(self, level, option, value):
        pass

    def getsockname(self):
        return ("eth-test", 0, 0, 1, MAC)

    def setblocking(self, value):
        pass

    def send(self, data):
        packet = Ether(data)
        self.sent.append((self.clock.now, packet))
        answer = self.handler(packet)
        if answer:
            self.queue.append(answer)

    def recv(self, size):
        return self.queue.pop(0)

    def select(self, readers, writers, errors, timeout):
        if self.queue:
            return readers, [], []
        self.clock.now += timeout
        return [], [], []

    def close(self):
        self.closed = True


class Dhcp4Tests(unittest.TestCase):
    def setUp(self):
        self.callback = Mock()
        self.client = DhcpClient4("unused-state", "eth-test", self.callback)
        self.client._load_state = Mock(return_value=None)
        self.client._save_state = Mock()
        self.client._delete_state = Mock()

    def run_client(self, handler, until=2):
        clock = Clock()
        transport = Transport(clock, handler, until)
        self.last_transport = transport
        event = Mock()
        event.is_set.side_effect = lambda: clock.now >= until
        with patch("src.dhcp4.socket.socket", return_value=transport), \
                patch("src.dhcp4.select.select", side_effect=transport.select), \
                patch("src.dhcp4.time.monotonic", side_effect=clock.monotonic), \
                patch("src.dhcp4.time.time", side_effect=clock.time), \
                patch("src.dhcp4.random.getrandbits", return_value=123), \
                patch("src.dhcp4.random.uniform", side_effect=lambda a, b: (a + b) / 2):
            self.client._run(event)
        self.assertTrue(transport.closed)
        return transport

    def reasons(self):
        return [call.args[0]["reason"] for call in self.callback.call_args_list]

    @staticmethod
    def exchange(packet, lease=100):
        kind = dict(o for o in packet[DHCP].options if isinstance(o, tuple))["message-type"]
        return reply(packet[BOOTP].xid, "offer" if kind == 1 else "ack", lease=lease)

    def test_discovery_ack_and_stop_fields(self):
        def handler(packet):
            self.client._save_state.assert_not_called()
            self.callback.assert_not_called()
            return self.exchange(packet)
        transport = self.run_client(handler)
        self.assertEqual(self.reasons(), ["BOUND", "STOP"])
        fields = self.callback.call_args_list[0].args[0]
        self.assertEqual(fields["new_ip_address"], ADDRESS)
        self.assertEqual(fields["new_network_number"], "192.0.2.0")
        self.assertEqual(fields["new_subnet_mask"], "255.255.255.0")
        self.assertEqual(fields["new_dhcp_lease_time"], "100")
        self.assertEqual(fields["new_routers"], "")
        self.assertEqual(fields["new_domain_name_servers"], "")
        self.assertEqual(len(transport.sent), 2)
        options = dict(o for o in transport.sent[1][1][DHCP].options if isinstance(o, tuple))
        self.assertEqual(options["client_id"], b"\x01" + MAC)
        self.assertEqual(options["requested_addr"], ADDRESS)
        self.assertEqual(options["server_id"], SERVER)
        self.client._save_state.assert_called_once()
        self.client._delete_state.assert_not_called()

    def test_renewal_uses_ciaddr_and_unicast_server(self):
        transport = self.run_client(lambda packet: self.exchange(packet, lease=8), until=5)
        self.assertEqual(self.reasons(), ["BOUND", "RENEW", "STOP"])
        renewal = transport.sent[-1][1]
        self.assertEqual(renewal[IP].dst, SERVER)
        self.assertEqual(renewal[BOOTP].ciaddr, ADDRESS)
        options = dict(o for o in renewal[DHCP].options if isinstance(o, tuple))
        self.assertNotIn("requested_addr", options)
        self.assertNotIn("server_id", options)
        self.assertEqual(self.callback.call_args_list[1].args[0]["old_ip_address"], ADDRESS)

    def test_rebinding_accepts_new_server(self):
        def handler(packet):
            if packet[BOOTP].ciaddr == "0.0.0.0":
                return self.exchange(packet, lease=8)
            if packet[IP].dst == "255.255.255.255":
                return reply(server="192.0.2.2", lease=8)
        transport = self.run_client(handler, until=8)
        self.assertEqual(self.reasons(), ["BOUND", "REBIND", "STOP"])
        self.assertEqual(transport.sent[-1][1][IP].dst, "255.255.255.255")
        self.assertEqual(self.client._save_state.call_args.args[1]["server"], "192.0.2.2")

    def test_silence_expires_lease_once_then_discovers(self):
        requests = []
        def handler(packet):
            requests.append(packet)
            if len(requests) <= 2:
                return self.exchange(packet, lease=4)
        transport = self.run_client(handler, until=5)
        self.assertEqual(self.reasons(), ["BOUND", "EXPIRE"])
        self.client._delete_state.assert_called_once()
        self.assertEqual(transport.sent[-1][1][BOOTP].ciaddr, "0.0.0.0")

    def saved(self):
        lease = self.client._lease(self.client._decode(reply(), 123, MAC))
        lease.update(client_id=(b"\x01" + MAC).hex(), obtained_at=9990.)
        return lease

    def test_reboot_revalidates_before_configuring(self):
        self.client._load_state.return_value = self.saved()
        def handler(packet):
            self.callback.assert_not_called()
            return reply()
        transport = self.run_client(handler)
        self.assertEqual(self.reasons(), ["REBOOT", "STOP"])
        options = dict(o for o in transport.sent[0][1][DHCP].options if isinstance(o, tuple))
        self.assertEqual(options["message-type"], 3)
        self.assertEqual(options["requested_addr"], ADDRESS)
        self.assertNotIn("server_id", options)

    def test_reboot_silence_never_installs_and_falls_back(self):
        self.client._load_state.return_value = self.saved()
        transport = self.run_client(lambda packet: None, until=130)
        self.callback.assert_not_called()
        self.client._delete_state.assert_called()
        types = [dict(o for o in p[DHCP].options if isinstance(o, tuple))["message-type"]
                 for _, p in transport.sent]
        self.assertEqual(types[:4], [3] * 4)
        self.assertIn(1, types)

    def test_expired_or_wrong_identity_saved_lease_is_discarded(self):
        for change in ({"obtained_at": 1.}, {"obtained_at": 20000.},
                       {"client_id": "wrong"}):
            with self.subTest(change=change):
                saved = self.saved()
                saved.update(change)
                self.client._load_state.return_value = saved
                transport = self.run_client(lambda packet: None)
                options = dict(o for o in transport.sent[0][1][DHCP].options if isinstance(o, tuple))
                self.assertEqual(options["message-type"], 1)
        self.callback.assert_not_called()

    def test_nak_removes_bound_lease_and_restarts(self):
        def handler(packet):
            if packet[BOOTP].ciaddr != "0.0.0.0":
                return reply(kind="nak", address="0.0.0.0")
            return self.exchange(packet, lease=4)
        self.run_client(handler, until=3)
        self.assertEqual(self.reasons(), ["BOUND", "EXPIRE"])
        self.client._delete_state.assert_called_once()

    def test_unselected_server_ack_is_ignored(self):
        def handler(packet):
            kind = dict(o for o in packet[DHCP].options if isinstance(o, tuple))["message-type"]
            return reply(kind="offer" if kind == 1 else "ack",
                         server=SERVER if kind == 1 else "192.0.2.2")
        self.run_client(handler)
        self.callback.assert_not_called()
        self.client._save_state.assert_not_called()

    def test_finite_acquisition_retries_have_cooldown(self):
        transport = self.run_client(lambda packet: None, until=130)
        self.assertEqual(len(transport.sent), 6)
        self.assertGreaterEqual(transport.sent[4][0] - transport.sent[3][0], 60)
        self.callback.assert_not_called()

    def test_socket_error_closes_and_notifies_stop_without_deleting_lease(self):
        count = [0]
        def handler(packet):
            count[0] += 1
            if count[0] > 2:
                raise OSError("interface removed")
            return self.exchange(packet, lease=4)
        with self.assertRaises(OSError):
            self.run_client(handler, until=5)
        self.assertTrue(self.last_transport.closed)
        self.assertEqual(self.reasons(), ["BOUND", "STOP"])
        self.client._delete_state.assert_not_called()

    def test_packet_identity_ports_type_and_fragments(self):
        changes = [(BOOTP, "xid", 1), (BOOTP, "op", 1),
                   (BOOTP, "htype", 2), (BOOTP, "hlen", 5),
                   (BOOTP, "chaddr", b"wrong!"), (UDP, "sport", 68),
                   (UDP, "dport", 67), (IP, "frag", 1), (IP, "flags", "MF")]
        for layer, field, value in changes:
            with self.subTest(field=field, value=value):
                packet = Ether(reply())
                setattr(packet[layer], field, value)
                self.assertIsNone(self.client._decode(bytes(packet), 123, MAC))
        self.assertIsNotNone(self.client._decode(reply(), 123, MAC))

    def test_truncated_packets_never_raise(self):
        data = reply()
        for size in range(len(data)):
            self.assertIsNone(self.client._decode(data[:size], 123, MAC), size)

    def test_option_lengths_duplicates_overload_and_end(self):
        invalid = [b"", b"\x35", b"\x35\x02\x05", b"\x35\x00\xff",
                   b"\x35\x01\x05\x35\x01\x05\xff",
                   b"\x35\x01\x05\x01\x03abc\xff",
                   b"\x35\x01\x05\x03\x03abc\xff",
                   b"\x35\x01\x05\x34\x01\x01\xff",
                   b"\x35\x01\x05\xff\x01", b"\x35\x01\x05"]
        for data in invalid:
            with self.subTest(data=data), self.assertRaises(ValueError):
                self.client._options(data)
        self.assertEqual(self.client._options(b"\x00\x35\x01\x05\xff\x00")[53], b"\x05")

    def test_invalid_leases_and_subnets(self):
        for address, lease, extra in [
                (ADDRESS, 0, ()), ("192.0.2.0", 10, ()),
                ("192.0.2.255", 10, ()), ("224.0.0.1", 10, ()),
                (ADDRESS, 10, (("renewal_time", 9), ("rebinding_time", 8))),
                (ADDRESS, 10, (("router", "198.51.100.1"),))]:
            with self.subTest(address=address, lease=lease, extra=extra):
                decoded = self.client._decode(reply(address=address, lease=lease, extra=extra), 123, MAC)
                with self.assertRaises(ValueError):
                    self.client._lease(decoded)

    def test_noncontiguous_mask_and_missing_lease_rejected(self):
        decoded = self.client._decode(reply(), 123, MAC)
        decoded["options"][1] = socket.inet_aton("255.0.255.0")
        with self.assertRaises(ValueError):
            self.client._lease(decoded)
        decoded = self.client._decode(reply(), 123, MAC)
        del decoded["options"][51]
        with self.assertRaises(ValueError):
            self.client._lease(decoded)

    def test_timers_short_leases_and_optional_lists(self):
        decoded = self.client._decode(
            reply(lease=1, extra=(("router", SERVER),
                                  ("name_server", "203.0.113.53"))), 123, MAC)
        lease = self.client._lease(decoded)
        self.assertEqual((lease["t1"], lease["t2"]), (.5, .875))
        self.assertEqual(self.client._fields(lease)["routers"], SERVER)
        self.assertEqual(self.client._fields(lease)["domain_name_servers"], "203.0.113.53")

    def test_bad_client_identifier_and_missing_server_are_rejected(self):
        self.assertIsNone(self.client._decode(
            reply(extra=(("client_id", b"wrong"),)), 123, MAC))
        raw = bytearray(reply())
        # Replacing server identifier with an unknown option leaves valid TLV framing.
        index = raw.index(b"\x36\x04" + socket.inet_aton(SERVER), 282)
        raw[index] = 200
        self.assertIsNone(self.client._decode(bytes(raw), 123, MAC))

    def test_bad_checksums_and_inconsistent_lengths_are_rejected(self):
        for layer, field, value in [(IP, "chksum", 1), (UDP, "chksum", 1),
                                    (UDP, "len", 10), (IP, "len", 100)]:
            with self.subTest(field=field, layer=layer):
                packet = Ether(reply())
                setattr(packet[layer], field, value)
                self.assertIsNone(self.client._decode(bytes(packet), 123, MAC))

    def test_corrupt_persisted_optional_addresses_do_not_get_installed(self):
        saved = self.saved()
        saved["dns"] = ["not-an-address"]
        self.client._load_state.return_value = saved
        transport = self.run_client(lambda packet: None)
        options = dict(o for o in transport.sent[0][1][DHCP].options if isinstance(o, tuple))
        self.assertEqual(options["message-type"], 1)
        self.callback.assert_not_called()
        self.client._delete_state.assert_called_once()

    def test_wrong_address_ack_is_not_installed(self):
        def handler(packet):
            kind = dict(o for o in packet[DHCP].options if isinstance(o, tuple))["message-type"]
            return reply(kind="offer" if kind == 1 else "ack",
                         address=ADDRESS if kind == 1 else "192.0.2.11")
        self.run_client(handler)
        self.callback.assert_not_called()
        self.client._save_state.assert_not_called()

    def test_reboot_nak_does_not_install_cached_configuration(self):
        self.client._load_state.return_value = self.saved()
        def handler(packet):
            return reply(kind="nak", address="0.0.0.0")
        self.run_client(handler, until=1)
        self.callback.assert_not_called()
        self.client._save_state.assert_not_called()
        self.client._delete_state.assert_called_once()

    def test_zero_udp_checksum_is_permitted_by_ipv4(self):
        packet = Ether(reply())
        packet[UDP].chksum = 0
        self.assertIsNotNone(self.client._decode(bytes(packet), 123, MAC))

    def filter_instructions(self):
        captured = []
        transport = Mock()
        def capture(level, option, value):
            self.assertEqual((level, option), (socket.SOL_SOCKET, 26))
            self.assertIsInstance(value, bytes)
            self.assertEqual(len(value), ctypes.sizeof(_SockFprog))
            program = _SockFprog.from_buffer_copy(value)
            captured.extend((instruction.code, instruction.jt, instruction.jf,
                             instruction.k)
                            for instruction in program.filter[:program.len])
        transport.setsockopt.side_effect = capture
        self.client._attach_filter(transport)
        transport.setsockopt.assert_called_once()
        return captured

    @staticmethod
    def evaluate_filter(instructions, data):
        accumulator = index = pc = 0
        while pc < len(instructions):
            code, jt, jf, value = instructions[pc]
            pc += 1
            if code in (0x28, 0x30, 0x48, 0xb1):
                offset = value + (index if code == 0x48 else 0)
                size = 2 if code in (0x28, 0x48) else 1
                if offset + size > len(data):
                    return 0
                loaded = int.from_bytes(data[offset:offset + size], "big")
                if code == 0xb1:
                    index = (loaded & 15) * 4
                else:
                    accumulator = loaded
            elif code == 0x54:
                accumulator &= value
            elif code in (0x15, 0x35, 0x45):
                condition = {0x15: accumulator == value,
                             0x35: accumulator >= value,
                             0x45: bool(accumulator & value)}[code]
                pc += jt if condition else jf
            elif code == 0x06:
                return value
            else:
                raise AssertionError("unexpected filter instruction")
        raise AssertionError("filter did not terminate")

    def test_attached_kernel_filter_accepts_only_unfragmented_dhcp_replies(self):
        instructions = self.filter_instructions()
        packet = reply()
        self.assertGreater(self.evaluate_filter(instructions, packet), 0)
        for offset, value in [(12, 0x86), (14, 0x65), (14, 0x44),
                              (23, 6), (20, 0x20), (20, 1), (21, 1),
                              (34, 1), (35, 68), (36, 1), (37, 67)]:
            with self.subTest(offset=offset, value=value):
                changed = bytearray(packet)
                changed[offset] = value
                self.assertEqual(self.evaluate_filter(instructions, changed), 0)
        for size in range(38):
            self.assertEqual(self.evaluate_filter(instructions, packet[:size]), 0)
        packet_df = bytearray(packet)
        packet_df[20] = 0x40
        self.assertGreater(self.evaluate_filter(instructions, packet_df), 0)

    def test_kernel_filter_and_decoder_handle_variable_ip_header_size(self):
        packet = Ether(reply())
        packet[IP].options = b"\x01" * 4
        del packet[IP].ihl
        del packet[IP].len
        del packet[IP].chksum
        raw = bytes(packet)
        self.assertGreater(self.evaluate_filter(self.filter_instructions(), raw), 0)
        self.assertIsNotNone(self.client._decode(raw, 123, MAC))
        changed = bytearray(raw)
        changed[41] = 67
        self.assertEqual(self.evaluate_filter(self.filter_instructions(), changed), 0)
        self.assertIsNone(self.client._decode(changed, 123, MAC))

    def test_cheap_guard_discards_unrelated_traffic_without_scapy_parsing(self):
        packet = bytearray(reply())
        packet[23] = 6
        with patch("src.dhcp4.Ether", side_effect=AssertionError("Scapy invoked")):
            self.assertIsNone(self.client._decode(bytes(packet), 123, MAC))
            self.assertIsNone(self.client._decode(b"", 123, MAC))
            packet[23] = 17
            packet[37] = 67
            self.assertIsNone(self.client._decode(bytes(packet), 123, MAC))

    def test_filter_attach_failure_closes_socket_and_propagates_for_retry(self):
        transport = Mock()
        transport.setsockopt.side_effect = OSError("filter rejected")
        with patch("src.dhcp4.socket.socket", return_value=transport), \
                self.assertRaises(OSError):
            self.client._run(Mock())
        transport.bind.assert_not_called()
        transport.close.assert_called_once()

    def test_bound_client_drains_unsolicited_reply_without_scapy_parsing(self):
        def callback(fields):
            if fields["reason"] == "BOUND":
                self.last_transport.queue.append(reply())
        self.callback.side_effect = callback
        with patch.object(self.client, "_decode", wraps=self.client._decode) as decode:
            self.run_client(self.exchange)
        self.assertEqual(decode.call_count, 2)


if __name__ == "__main__":
    unittest.main()
