"""DHCPv6 prefix delegation; default routes continue to come from IPv6 RA.

The dispatcher supports one delegated prefix only. Select the first usable,
canonical prefix no longer than /64, and publish one lease event per Reply.
No IA_NA addresses, Rapid Commit, or DHCPv6-provided default routes are used.
Zero-valid-lifetime Replies withdraw the currently requested prefix immediately.
Cached leases get at most 60 seconds of Rebind validation before fresh acquisition.
"""

import ipaddress
import random
import socket
import struct
import time
import uuid

from scapy.layers.dhcp6 import (
    DHCP6, DHCP6_Solicit, DHCP6_Request, DHCP6_Renew, DHCP6_Rebind,
    DHCP6OptClientId, DHCP6OptServerId, DHCP6OptIA_PD, DHCP6OptIAPrefix,
    DHCP6OptOptReq, DHCP6OptElapsedTime,
)

from .dhcp_common import DhcpWorker


def _options(data):
    """Reject incomplete TLVs before handing untrusted datagrams to Scapy."""
    result = []
    offset = 0
    while offset < len(data):
        if len(data) - offset < 4:
            raise ValueError("truncated DHCPv6 option")
        code, size = struct.unpack_from("!HH", data, offset)
        offset += 4
        if offset + size > len(data):
            raise ValueError("truncated DHCPv6 option value")
        result.append((code, data[offset:offset + size]))
        offset += size
    return result


def _status_code(options):
    statuses = [value for code, value in options if code == 13]
    if len(statuses) > 1 or any(len(value) < 2 for value in statuses):
        return None
    return struct.unpack_from("!H", statuses[0])[0] if statuses else 0


def _status_ok(options):
    return _status_code(options) == 0


def _valid_duid(value):
    if not 3 <= len(value) <= 130:
        return False
    kind = struct.unpack_from("!H", value)[0]
    minimum = {1: 9, 2: 7, 3: 5, 4: 18}.get(kind, 3)
    return kind != 0 and len(value) >= minimum and (kind != 4 or len(value) == 18)


def _usable_prefix(prefix):
    return (0 < prefix.prefixlen <= 64 and
            not any(prefix.overlaps(ipaddress.IPv6Network(excluded))
                    for excluded in ("ff00::/8", "fe80::/10", "::/128",
                                     "::1/128", "::ffff:0:0/96")))


class DhcpClient6(DhcpWorker):
    version = 6

    def __init__(self, state_dir, wan_interface, callback):
        super().__init__(state_dir, wan_interface, callback)
        self._installed = None
        identity = self._load_state("dhcp6_identity")
        try:
            self.duid = bytes.fromhex(identity["duid"])
            self.iaid = identity["iaid"]
            if (len(self.duid) != 18 or self.duid[:2] != b"\0\4" or
                    type(self.iaid) is not int or
                    not 0 <= self.iaid <= 0xffffffff):
                raise ValueError("invalid saved identity")
        except (TypeError, KeyError, ValueError):
            self.duid = b"\0\4" + uuid.uuid4().bytes
            self.iaid = random.SystemRandom().getrandbits(32)
            self._save_state("dhcp6_identity", {
                "duid": self.duid.hex(), "iaid": self.iaid,
            })
            self._delete_state("dhcp6_lease")

    def _open_socket(self):
        self._ifindex = socket.if_nametoindex(self.wan_interface)
        source = None
        with open("/proc/net/if_inet6", encoding="ascii") as addresses:
            for line in addresses:
                address, _, _, _, flags, interface = line.split()
                ip = ipaddress.IPv6Address(int(address, 16))
                if (interface == self.wan_interface and ip.is_link_local
                        and not int(flags, 16) & 0x48):
                    source = str(ip)
                    break
        if source is None:
            raise OSError("DHCPv6 requires a usable link-local address")
        sock = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM,
                             socket.IPPROTO_UDP)
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE,
                            self.wan_interface.encode() + b"\0")
            sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
            sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_IF,
                            self._ifindex)
            sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_HOPS, 1)
            sock.bind((source, 546, 0, self._ifindex))
            sock.settimeout(0.5)
        except BaseException:
            sock.close()
            raise
        return sock

    def _message(self, kind, transaction, elapsed, server=None, hint=None):
        classes = {1: DHCP6_Solicit, 3: DHCP6_Request,
                   5: DHCP6_Renew, 6: DHCP6_Rebind}
        packet = classes[kind](trid=transaction)
        packet /= DHCP6OptClientId(duid=self.duid)
        if kind in (3, 5):
            packet /= DHCP6OptServerId(duid=server)
        packet /= DHCP6OptElapsedTime(elapsedtime=min(65535, int(elapsed * 100)))
        prefixes = []
        if hint:
            prefix = ipaddress.IPv6Network(hint["prefix"])
            prefixes.append(DHCP6OptIAPrefix(
                prefix=str(prefix.network_address), plen=prefix.prefixlen,
                preflft=0, validlft=0))
        packet /= DHCP6OptIA_PD(iaid=self.iaid, T1=0, T2=0,
                               iapdopt=prefixes)
        packet /= DHCP6OptOptReq(reqopts=[23])
        return bytes(packet)

    def _decode(self, data, transaction, expected, server=None, requested_prefix=None):
        try:
            if len(data) < 4 or data[0] != expected:
                return None
            options = _options(data[4:])
            if any((code == 7 and len(value) != 1) or
                   (code == 8 and len(value) != 2) or
                   (code == 12 and len(value) != 16)
                   for code, value in options):
                return None
            packet = DHCP6(data)
            if packet.trid != transaction:
                return None
            revalidating = expected == 7 and requested_prefix is not None
            status = _status_code(options)
            no_binding = status == 3 and revalidating
            if status != 0 and not no_binding:
                return None
            clients = [v for c, v in options if c == 1]
            servers = [v for c, v in options if c == 2]
            pds = [v for c, v in options if c == 25]
            if (clients != [self.duid] or len(servers) != 1
                    or not _valid_duid(servers[0])
                    or (server is not None and servers[0] != server)
                    or len(pds) > 1):
                return None
            t1 = t2 = 0
            nested = []
            if pds:
                if len(pds[0]) < 12:
                    return None
                iaid, t1, t2 = struct.unpack_from("!III", pds[0])
                if iaid != self.iaid or (t1 and t2 and t1 > t2):
                    return None
                nested = _options(pds[0][12:])
                status = _status_code(nested)
                if status == 3 and revalidating:
                    no_binding = True
                elif status != 0:
                    return None
            elif not no_binding:
                return None
            selected = None
            revoked = False
            for code, value in nested:
                if code != 26:
                    continue
                if len(value) < 25:
                    return None
                pref, valid, plen = struct.unpack_from("!IIB", value)
                children = _options(value[25:])
                if not _status_ok(children):
                    return None
                if plen > 128:
                    return None
                address = ipaddress.IPv6Address(value[9:25])
                prefix = ipaddress.IPv6Network((address, plen), strict=True)
                if (expected == 7 and pref == valid == 0
                        and str(prefix) == requested_prefix and _usable_prefix(prefix)):
                    revoked = True
                if (selected is None and _usable_prefix(prefix)
                        and 0 < valid and pref <= valid):
                    selected = (str(prefix), pref, valid)
            dns_options = [v for c, v in options if c == 23]
            if len(dns_options) > 1:
                return None
            dns = []
            for value in dns_options:
                if not value or len(value) % 16:
                    return None
                for offset in range(0, len(value), 16):
                    address = ipaddress.IPv6Address(value[offset:offset + 16])
                    if address.is_unspecified or address.is_multicast:
                        return None
                    dns.append(str(address))
            if no_binding:
                return {"revoked": True}
            if selected is None:
                return {"revoked": True} if revoked else None
            prefix, pref, valid = selected
            basis = pref or valid
            renew = float(t1) if t1 else basis * 0.5
            rebind = (float(t2) if t2 else
                      min(valid * 0.9, max(basis * 0.8, renew)))
            if not t2:
                rebind = max(rebind, renew)
            if not t1:
                renew = min(renew, rebind * 0.625)
            if not 0 < renew <= rebind < valid:
                return None
            return {"prefix": prefix, "preferred": pref, "valid": valid,
                    "t1": renew, "t2": rebind, "dns": dns,
                    "server": servers[0].hex()}
        except (ValueError, TypeError, IndexError, struct.error):
            return None

    def _exchange(self, sock, stop_event, kind, expected, deadline,
                  server=None, hint=None):
        transaction = random.getrandbits(24)
        start = time.monotonic()
        interval = 1.0 if kind in (1, 3) else 10.0
        maximum = {1: 120.0, 3: 30.0, 5: 600.0, 6: 600.0}[kind]
        next_send = start
        sends = 0
        while not stop_event.is_set():
            now = time.monotonic()
            if now >= deadline or (kind == 3 and sends >= 10 and now >= next_send):
                return None
            if now >= next_send:
                sock.sendto(self._message(kind, transaction, now - start,
                                          server, hint),
                            ("ff02::1:2", 547, 0, self._ifindex))
                sends += 1
                next_send = now + interval * random.uniform(0.9, 1.1)
                interval = min(maximum, interval * 2)
            sock.settimeout(max(0.001, min(0.5, next_send - now, deadline - now)))
            try:
                data, peer = sock.recvfrom(65535)
            except socket.timeout:
                continue
            if stop_event.is_set() or time.monotonic() >= deadline:
                return None
            try:
                address = ipaddress.IPv6Address(peer[0].split("%")[0])
                if (peer[1] != 547 or address.is_multicast or address.is_unspecified
                        or (len(peer) > 3 and peer[3] not in (0, self._ifindex))):
                    continue
            except (ValueError, IndexError):
                continue
            requested_prefix = hint["prefix"] if hint and kind in (5, 6) else None
            lease = self._decode(data, transaction, expected, server, requested_prefix)
            if lease is not None:
                return lease
        return None

    def _restore_lease(self):
        saved = self._load_state("dhcp6_lease")
        if saved is None:
            return None
        try:
            prefix = ipaddress.IPv6Network(saved["prefix"])
            preferred, valid = saved["preferred"], saved["valid"]
            t1, t2 = saved["t1"], saved["t2"]
            acquired = saved["acquired"]
            server = bytes.fromhex(saved["server"])
            dns = saved["dns"]
            now = time.time()
            if (not _usable_prefix(prefix)
                    or type(preferred) is not int or type(valid) is not int
                    or not 0 <= preferred <= valid <= 0xffffffff
                    or not 0 < t1 <= t2 < valid or not _valid_duid(server)
                    or not acquired <= now < acquired + valid
                    or not isinstance(dns, list)
                    or any(not isinstance(addr, str) or
                           ipaddress.IPv6Address(addr).is_multicast or
                           ipaddress.IPv6Address(addr).is_unspecified for addr in dns)):
                raise ValueError("invalid saved lease")
            lease = dict(saved)
            lease["expires"] = time.monotonic() + acquired + valid - now
            return lease
        except (KeyError, TypeError, ValueError, OverflowError):
            self._delete_state("dhcp6_lease")
            return None

    def _install(self, lease, reason):
        if lease.get("revoked"):
            self._expire("EXPIRE6")
            return None
        now = time.monotonic()
        lease = dict(lease, acquired=time.time())
        self._save_state("dhcp6_lease", lease)
        lease.update(renew_at=now + lease["t1"],
                     rebind_at=now + lease["t2"],
                     expires=now + lease["valid"])
        fields = {"ip6_prefix": lease["prefix"],
                  "preferred_life": str(lease["preferred"]),
                  "max_life": str(lease["valid"])}
        if lease["dns"]:
            fields["dhcp6_name_servers"] = " ".join(lease["dns"])
        old, self._installed = self._installed, fields
        self._notify(reason, old=old, new=fields)
        return lease

    def _expire(self, reason, delete=True):
        old, self._installed = self._installed, None
        try:
            if delete:
                self._delete_state("dhcp6_lease")
        finally:
            if old is not None:
                self._notify(reason, old=old)

    def _run(self, stop_event):
        sock = None
        try:
            sock = self._open_socket()
            lease = self._restore_lease()
            while not stop_event.is_set():
                if lease is None:
                    if stop_event.wait(random.uniform(0, 1)):
                        break
                    offer = self._exchange(sock, stop_event, 1, 2,
                                           time.monotonic() + 120)
                    if offer is None:
                        continue
                    reply = self._exchange(
                        sock, stop_event, 3, 7, time.monotonic() + 120,
                        bytes.fromhex(offer["server"]), offer)
                    if reply is not None:
                        lease = self._install(reply, "BOUND6")
                    continue
                if self._installed is None:
                    # Confirm cannot validate IA_PD: revalidate by Rebind.
                    reply = self._exchange(sock, stop_event, 6, 7,
                                           min(lease["expires"],
                                               time.monotonic() + 60), hint=lease)
                    if reply is not None:
                        lease = self._install(reply, "REBIND6")
                        continue
                else:
                    while (not stop_event.is_set()
                           and time.monotonic() < lease["renew_at"]):
                        stop_event.wait(min(0.5, lease["renew_at"] - time.monotonic()))
                    if stop_event.is_set():
                        break
                    reply = self._exchange(
                        sock, stop_event, 5, 7, lease["rebind_at"],
                        bytes.fromhex(lease["server"]), lease)
                    if reply is not None:
                        lease = self._install(reply, "RENEW6")
                        continue
                    if stop_event.is_set():
                        break
                    reply = self._exchange(sock, stop_event, 6, 7,
                                           lease["expires"], hint=lease)
                    if reply is not None:
                        lease = self._install(reply, "REBIND6")
                        continue
                if not stop_event.is_set():
                    self._expire("EXPIRE6")
                    lease = None
        finally:
            try:
                if sock is not None:
                    sock.close()
            finally:
                self._expire("STOP6", delete=False)
