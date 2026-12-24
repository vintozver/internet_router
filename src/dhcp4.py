"""Adapt pyroute2's DHCPv4 client to the router's worker and dispatcher."""

import asyncio
import errno
import ipaddress
import json
import math
import re
import time

from pyroute2.dhcp.client import AsyncDHCPClient, ClientConfig
from pyroute2.dhcp.hooks import Trigger, hook
from pyroute2.dhcp.leases import Lease

from .dhcp_common import DhcpWorker


class DhcpClient4(DhcpWorker):
    version = 4
    _state_name = "dhcp4_lease"

    @staticmethod
    def _fields(lease):
        duration = lease.lease_time
        if type(duration) is not int or (duration <= 0 and duration != -1):
            raise ValueError("invalid lease time")
        network = ipaddress.IPv4Network(
            (lease.ip, lease.subnet_mask), strict=False)
        options = lease.ack["options"]
        return {
            "ip_address": lease.ip,
            "network_number": str(network.network_address),
            "subnet_mask": lease.subnet_mask,
            "dhcp_lease_time": str(
                0xffffffff if duration == -1 else duration),
            "routers": " ".join(options.get("router", [])),
            "domain_name_servers": " ".join(options.get("name_server", [])),
        }

    def _lease_type(self):
        worker = self

        class WorkerLease(Lease):
            def dump(self):
                # Decoded dhcp4msg values (including its IntEnums) are JSON-safe;
                # round-tripping also detaches the saved mapping from the packet.
                worker._save_state(worker._state_name, {
                    "ack": json.loads(json.dumps(dict(self.ack))),
                    "interface": self.interface,
                    "server_mac": self.server_mac,
                    "obtained": self.obtained,
                })

            @classmethod
            def load(cls, interface):
                saved = worker._load_state(worker._state_name)
                try:
                    if not isinstance(saved, dict):
                        raise ValueError("missing or corrupt lease")
                    if interface != worker.wan_interface or saved["interface"] != interface:
                        raise ValueError("different interface")
                    obtained = saved["obtained"]
                    if (type(obtained) not in (int, float)
                            or not math.isfinite(obtained)
                            or not 0 <= obtained <= time.time()):
                        raise ValueError("invalid acquisition time")
                    if (not isinstance(saved["server_mac"], str)
                            or not re.fullmatch(
                                r"(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}",
                                saved["server_mac"])):
                        raise ValueError("invalid server MAC")
                    ack = saved["ack"]
                    if not isinstance(ack, dict) or not isinstance(ack["options"], dict):
                        raise ValueError("invalid ACK")
                    options = ack["options"]
                    if options["message_type"] != 5:
                        raise ValueError("not an ACK")
                    address = worker._address(ack["yiaddr"])
                    worker._address(options["server_id"])
                    network = ipaddress.IPv4Network(
                        (str(address), options["subnet_mask"]), strict=False)
                    if str(network.netmask) != options["subnet_mask"]:
                        raise ValueError("invalid subnet mask")
                    if (network.prefixlen < 31
                            and address in (network.network_address, network.broadcast_address)):
                        raise ValueError("network or broadcast lease address")
                    for name in ("router", "name_server"):
                        values = options.get(name, [])
                        if not isinstance(values, list):
                            raise ValueError("invalid address list")
                        for value in values:
                            worker._address(value)
                    duration = options["lease_time"]
                    if type(duration) is not int or (duration <= 0 and duration != -1):
                        raise ValueError("invalid lease time")
                    timers = []
                    for name in ("renewal_time", "rebinding_time"):
                        if name in options:
                            value = options[name]
                            if (type(value) is not int or value <= 0
                                    or (duration != -1 and value >= duration)):
                                raise ValueError("invalid lease timer")
                            timers.append(value)
                    if len(timers) == 2 and timers[0] >= timers[1]:
                        raise ValueError("invalid lease timer order")
                    lease = cls(**saved)
                    if lease.expired:
                        raise ValueError("expired lease")
                    return lease
                except (KeyError, TypeError, ValueError, OverflowError):
                    worker._delete_state(worker._state_name)
                    return None

        return WorkerLease

    @staticmethod
    def _address(value):
        if not isinstance(value, str):
            raise ValueError("invalid IPv4 address")
        address = ipaddress.IPv4Address(value)
        if address.is_unspecified or address.is_multicast or address.is_loopback:
            raise ValueError("unusable IPv4 address")
        return address

    @staticmethod
    def _check_tasks(client):
        # 0.9.8 has no public task-health API. ENETDOWN can even terminate
        # these tasks normally. Retrieve failures before __aexit__ awaits them,
        # otherwise its exception would skip closing the socket.
        stopped = False
        failure = None
        for name in ("_sender_task", "_receiver_task"):
            task = getattr(client, name, None)
            if task is not None and task.done():
                stopped = True
                setattr(client, name, None)
                if not task.cancelled():
                    try:
                        task.result()
                    except Exception as exc:
                        failure = failure or exc
        if failure is not None:
            raise failure
        if stopped:
            raise OSError(errno.ENETDOWN, "DHCPv4 transport task stopped")

    def _run(self, stop_event):
        asyncio.run(self._run_client(stop_event))

    async def _run_client(self, stop_event):
        installed = None
        hook_failure = None

        def handler(trigger, reason):
            @hook(trigger)
            async def notify(lease):
                nonlocal installed, hook_failure
                try:
                    old = installed
                    if trigger in (Trigger.UNBOUND, Trigger.EXPIRED):
                        self._delete_state(self._state_name)
                        installed = None
                    else:
                        installed = self._fields(lease)
                    self._notify(reason, old=old, new=installed)
                except Exception as exc:
                    hook_failure = exc
                    raise

            return notify

        config = ClientConfig(
            interface=self.wan_interface,
            lease_type=self._lease_type(),
            hooks=tuple(handler(trigger, reason) for trigger, reason in (
                (Trigger.BOUND, "BOUND"),
                (Trigger.RENEWED, "RENEW"),
                (Trigger.REBOUND, "REBIND"),
                (Trigger.UNBOUND, "EXPIRE"),
                (Trigger.EXPIRED, "EXPIRE"),
            )),
            handle_signals=False,
            write_pidfile=False,
            release=False,
        )
        try:
            async with AsyncDHCPClient(config) as client:
                await client.bootstrap()
                while not stop_event.is_set():
                    self._check_tasks(client)
                    if hook_failure is not None:
                        raise hook_failure
                    await asyncio.sleep(0.2)
                self._check_tasks(client)
                if hook_failure is not None:
                    raise hook_failure
        finally:
            if installed is not None:
                self._notify("STOP", old=installed)
