"""A DHCPv4 client with an Ethernet bootstrap transport."""

import ctypes
import ipaddress
import random
import select
import socket
import struct
import time

from scapy.layers.dhcp import BOOTP, DHCP
from scapy.layers.inet import IP, UDP, in4_chksum
from scapy.layers.l2 import Ether
from scapy.utils import checksum

from .dhcp_common import DhcpWorker


class _SockFilter(ctypes.Structure):
    _fields_ = [("code", ctypes.c_ushort), ("jt", ctypes.c_ubyte),
                ("jf", ctypes.c_ubyte), ("k", ctypes.c_uint32)]


class _SockFprog(ctypes.Structure):
    _fields_ = [("len", ctypes.c_ushort),
                ("filter", ctypes.POINTER(_SockFilter))]


# Ethernet IPv4, version 4, IHL >= 5, UDP, no fragments, server -> client ports.
# All failed checks jump to the final RET 0. IND uses the variable IP header size.
_DHCP_FILTER = (
    (0x28, 0, 0, 12),
    (0x15, 0, 16, 0x0800),
    (0x30, 0, 0, 14),
    (0x54, 0, 0, 0xf0),
    (0x15, 0, 13, 0x40),
    (0x30, 0, 0, 14),
    (0x54, 0, 0, 0x0f),
    (0x35, 0, 10, 5),
    (0x30, 0, 0, 23),
    (0x15, 0, 8, 17),
    (0x28, 0, 0, 20),
    (0x45, 6, 0, 0x3fff),
    (0xb1, 0, 0, 14),
    (0x48, 0, 0, 14),
    (0x15, 0, 3, 67),
    (0x48, 0, 0, 16),
    (0x15, 0, 1, 68),
    (0x06, 0, 0, 65535),
    (0x06, 0, 0, 0),
)


class DhcpClient4(DhcpWorker):
    version = 4
    _state_name = "dhcp4_lease"
    _max_attempts = 4

    @staticmethod
    def _attach_filter(transport):
        instructions = (_SockFilter * len(_DHCP_FILTER))(
            *(_SockFilter(*entry) for entry in _DHCP_FILTER))
        program = _SockFprog(len(instructions), instructions)
        # Linux copies instructions synchronously; keep both ctypes objects alive
        # until setsockopt returns. This does not require libpcap or a compiler.
        transport.setsockopt(socket.SOL_SOCKET, 26, bytes(program))

    @staticmethod
    def _address(value):
        address = ipaddress.IPv4Address(value)
        if int(address) >> 24 in (0, 127) or int(address) >> 28 >= 14:
            raise ValueError("not a usable unicast IPv4 address")
        return str(address)

    @staticmethod
    def _options(data):
        """Check TLV boundaries before allowing Scapy's permissive decoding."""
        result = {}
        offset = 0
        ended = False
        while offset < len(data):
            code = data[offset]
            offset += 1
            if code == 0:
                continue
            if code == 255:
                ended = True
                if any(data[offset:]):
                    raise ValueError("non-padding data after DHCP end")
                break
            if offset >= len(data):
                raise ValueError("missing DHCP option length")
            length = data[offset]
            offset += 1
            if offset + length > len(data) or code in result:
                raise ValueError("truncated or duplicate DHCP option")
            result[code] = data[offset:offset + length]
            offset += length
        if not ended:
            raise ValueError("missing DHCP end")
        for code in (1, 50, 51, 54, 58, 59):
            if code in result and len(result[code]) != 4:
                raise ValueError("invalid IPv4 or integer option length")
        for code in (3, 6):
            if code in result and (not result[code] or len(result[code]) % 4):
                raise ValueError("invalid address list")
        if len(result.get(53, b"")) != 1:
            raise ValueError("invalid DHCP message type")
        if 52 in result:
            raise ValueError("DHCP option overload is not supported")
        return result

    def _decode(self, data, xid, mac):
        if (len(data) < 282 or data[12:14] != b"\x08\x00"
                or data[14] >> 4 != 4 or (data[14] & 15) < 5
                or data[23] != 17 or data[20] & 0x3f or data[21]):
            return None
        udp_offset = 14 + (data[14] & 15) * 4
        if (len(data) < udp_offset + 248
                or data[udp_offset:udp_offset + 4] != b"\x00\x43\x00\x44"):
            return None
        try:
            packet = Ether(data)
            if packet.type != 0x0800 or not packet.haslayer(IP):
                return None
            ip = packet[IP]
            if ip.version != 4 or ip.proto != 17 or ip.frag or ip.flags.MF:
                return None
            if not ip.haslayer(UDP):
                return None
            udp = ip[UDP]
            if udp.sport != 67 or udp.dport != 68:
                return None
            payload = bytes(udp.payload)
            if (udp.len != len(payload) + 8 or ip.ihl < 5
                    or ip.len != ip.ihl * 4 + udp.len
                    or len(payload) < 240
                    or payload[236:240] != b"\x63\x82\x53\x63"):
                return None
            if checksum(bytes(ip)[:ip.ihl * 4]):
                return None
            if udp.chksum and in4_chksum(17, ip, bytes(udp)):
                return None
            bootp = BOOTP(payload)
            if (bootp.op != 2 or bootp.htype != 1 or bootp.hlen != 6
                    or bootp.xid != xid or bytes(bootp.chaddr)[:6] != mac):
                return None
            options = self._options(payload[240:])
            if options[53][0] not in (2, 5, 6) or 54 not in options:
                return None
            server = self._address(socket.inet_ntoa(options[54]))
            if 61 in options and options[61] != b"\x01" + mac:
                return None
            return {"type": options[53][0], "address": bootp.yiaddr,
                    "server": server, "options": options}
        except (ValueError, TypeError, IndexError, AttributeError, struct.error):
            return None

    def _lease(self, reply, previous=None):
        options = reply["options"]
        previous = previous or {}
        address = reply["address"]
        if address == "0.0.0.0":
            address = previous.get("address")
        address = self._address(address)
        mask = (socket.inet_ntoa(options[1]) if 1 in options
                else previous.get("subnet_mask"))
        network = ipaddress.IPv4Network(address + "/" + str(mask), strict=False)
        if not mask or str(network.netmask) != mask:
            raise ValueError("missing or noncontiguous subnet mask")
        if network.prefixlen < 31 and ipaddress.IPv4Address(address) in (
                network.network_address, network.broadcast_address):
            raise ValueError("network or broadcast lease address")
        if 51 not in options:
            raise ValueError("missing lease time")
        duration = struct.unpack("!I", options[51])[0]
        t1 = struct.unpack("!I", options[58])[0] if 58 in options else duration * .5
        t2 = struct.unpack("!I", options[59])[0] if 59 in options else duration * .875
        if not 0 < t1 < t2 < duration:
            raise ValueError("invalid lease timers")

        def addresses(code, key):
            if code not in options:
                return [self._address(value) for value in previous.get(key, [])]
            return [self._address(socket.inet_ntoa(options[code][i:i + 4]))
                    for i in range(0, len(options[code]), 4)]

        routers = addresses(3, "routers")
        dns = addresses(6, "dns")
        for router in routers:
            value = ipaddress.IPv4Address(router)
            if value not in network or (network.prefixlen < 31 and value in (
                    network.network_address, network.broadcast_address)):
                raise ValueError("router outside lease subnet")
        return {"address": address, "subnet_mask": mask, "routers": routers,
                "dns": dns, "server": reply["server"], "lease_time": duration,
                "t1": t1, "t2": t2, "obtained_at": time.time()}

    @staticmethod
    def _fields(lease):
        network = ipaddress.IPv4Network(
            lease["address"] + "/" + lease["subnet_mask"], strict=False)
        return {"ip_address": lease["address"],
                "network_number": str(network.network_address),
                "subnet_mask": lease["subnet_mask"],
                "dhcp_lease_time": str(lease["lease_time"]),
                "routers": " ".join(lease["routers"]),
                "domain_name_servers": " ".join(lease["dns"])}

    def _restore(self, mac):
        saved = self._load_state(self._state_name)
        if not saved:
            return None
        try:
            if saved["client_id"] != (b"\x01" + mac).hex():
                raise ValueError("different client identity")
            age = time.time() - saved["obtained_at"]
            if not 0 <= age < saved["lease_time"]:
                raise ValueError("expired saved lease")
            options = {1: socket.inet_aton(saved["subnet_mask"]),
                       51: struct.pack("!I", saved["lease_time"])}
            # Validate persisted data just as strictly as a received lease.
            lease = self._lease(
                {"address": saved["address"], "server": self._address(saved["server"]),
                 "options": options}, saved)
            lease["obtained_at"] = saved["obtained_at"]
            return lease
        except (ValueError, TypeError, KeyError, OverflowError, struct.error, OSError):
            self._delete_state(self._state_name)
            return None

    def _frame(self, phase, xid, mac, lease=None):
        lease = lease or {}
        renewing = phase in ("RENEWING", "REBINDING")
        options = [("message-type", "discover" if phase == "SELECTING" else "request"),
                   ("client_id", b"\x01" + mac),
                   ("param_req_list", [1, 3, 6, 51, 54, 58, 59]),
                   ("max_dhcp_size", 1500)]
        if phase in ("REQUESTING", "REBOOTING"):
            options.append(("requested_addr", lease["address"]))
        if phase == "REQUESTING":
            options.append(("server_id", lease["server"]))
        options.append("end")
        source = lease["address"] if renewing else "0.0.0.0"
        destination = lease["server"] if phase == "RENEWING" else "255.255.255.255"
        return bytes(Ether(src=":".join("%02x" % b for b in mac),
                           dst="ff:ff:ff:ff:ff:ff") /
                     IP(src=source, dst=destination) /
                     UDP(sport=68, dport=67) /
                     BOOTP(op=1, htype=1, hlen=6, xid=xid, chaddr=mac,
                           ciaddr=source, flags=0 if renewing else 0x8000) /
                     DHCP(options=options))

    def _run(self, stop_event):
        transport = None
        active = None
        try:
            transport = socket.socket(socket.AF_PACKET, socket.SOCK_RAW,
                                      socket.htons(0x0800))
            self._attach_filter(transport)
            transport.bind((self.wan_interface, 0))
            mac = transport.getsockname()[4]
            if len(mac) != 6:
                raise OSError("DHCPv4 requires a six-byte Ethernet address")
            transport.setblocking(False)
            candidate = self._restore(mac)
            phase = "REBOOTING" if candidate else "SELECTING"
            xid = random.getrandbits(32)
            attempts = 0
            next_send = time.monotonic()
            saved_deadline = (next_send + candidate["lease_time"] -
                              (time.time() - candidate["obtained_at"])
                              if candidate else None)
            deadlines = None
            while not stop_event.is_set():
                now = time.monotonic()
                if active and now >= deadlines[2]:
                    self._delete_state(self._state_name)
                    self._notify("EXPIRE", old=self._fields(active))
                    active = candidate = None
                    phase, attempts, next_send = "SELECTING", 0, now
                    xid = random.getrandbits(32)
                elif active and now >= deadlines[1] and phase != "REBINDING":
                    phase, attempts, next_send = "REBINDING", 0, now
                elif active and now >= deadlines[0] and phase == "BOUND":
                    phase, attempts, next_send = "RENEWING", 0, now
                    xid = random.getrandbits(32)
                if phase == "REBOOTING" and now >= saved_deadline:
                    self._delete_state(self._state_name)
                    candidate = None
                    phase, attempts, next_send = "SELECTING", 0, now
                    xid = random.getrandbits(32)
                if phase != "BOUND" and now >= next_send:
                    if not active and attempts >= self._max_attempts:
                        if phase == "REBOOTING":
                            self._delete_state(self._state_name)
                        candidate = None
                        phase, attempts = "SELECTING", 0
                        xid = random.getrandbits(32)
                        next_send = now + random.uniform(45, 75)
                    else:
                        transport.send(self._frame(phase, xid, mac, active or candidate))
                        attempts += 1
                        delay = random.uniform(.8, 1.2) * min(64, 4 * 2 ** min(attempts - 1, 5))
                        if active:
                            boundary = deadlines[1] if phase == "RENEWING" else deadlines[2]
                            delay = min(delay, max(.5, (boundary - now) / 2))
                        next_send = now + delay
                wake = [now + .5]
                if phase != "BOUND":
                    wake.append(next_send)
                if active:
                    wake.append(deadlines[2])
                    if phase in ("BOUND", "RENEWING"):
                        wake.append(deadlines[1])
                    if phase == "BOUND":
                        wake.append(deadlines[0])
                if phase == "REBOOTING":
                    wake.append(saved_deadline)
                ready, _, _ = select.select([transport], [], [], max(0, min(wake) - now))
                if not ready:
                    continue
                try:
                    data = transport.recv(65535)
                except BlockingIOError:
                    continue
                if phase == "BOUND":
                    continue
                reply = self._decode(data, xid, mac)
                # A reply arriving at the deadline cannot revive an expired lease.
                if active and time.monotonic() >= deadlines[2]:
                    continue
                if phase == "REBOOTING" and time.monotonic() >= saved_deadline:
                    continue
                if reply is None or phase == "BOUND":
                    continue
                if phase == "SELECTING":
                    if reply["type"] != 2:
                        continue
                    try:
                        candidate = self._lease(reply)
                    except (ValueError, TypeError, OSError):
                        continue
                    phase, attempts, next_send = "REQUESTING", 0, time.monotonic()
                    continue
                if phase in ("REQUESTING", "RENEWING") and reply["server"] != (
                        active or candidate)["server"]:
                    continue
                if reply["type"] == 6:
                    self._delete_state(self._state_name)
                    if active:
                        self._notify("EXPIRE", old=self._fields(active))
                    active = candidate = None
                    phase, attempts = "SELECTING", 0
                    xid = random.getrandbits(32)
                    next_send = time.monotonic() + random.uniform(1, 3)
                    continue
                if reply["type"] != 5:
                    continue
                try:
                    lease = self._lease(reply, active or candidate)
                    if phase in ("REQUESTING", "REBOOTING") and lease["address"] != candidate["address"]:
                        continue
                    if active and lease["address"] != active["address"]:
                        continue
                except (ValueError, TypeError, OSError):
                    continue
                old = self._fields(active) if active else None
                reason = {"REQUESTING": "BOUND", "REBOOTING": "REBOOT",
                          "RENEWING": "RENEW", "REBINDING": "REBIND"}[phase]
                lease["client_id"] = (b"\x01" + mac).hex()
                self._save_state(self._state_name, lease)
                active = lease
                now = time.monotonic()
                deadlines = tuple(now + lease[key] for key in ("t1", "t2", "lease_time"))
                phase, candidate = "BOUND", None
                self._notify(reason, old=old, new=self._fields(lease))
        finally:
            try:
                if transport is not None:
                    transport.close()
            finally:
                if active:
                    self._notify("STOP", old=self._fields(active))
