import asyncio
import copy
import errno
import json
from pathlib import Path
import tempfile
import threading
import time
import unittest
from unittest.mock import AsyncMock, Mock, patch

from pyroute2.dhcp import fsm, messages
from pyroute2.dhcp.client import AsyncDHCPClient
from pyroute2.dhcp.dhcp4msg import dhcp4msg
from pyroute2.dhcp.enums.dhcp import MessageType
from pyroute2.dhcp.hooks import Trigger, run_hooks
from pyroute2.dhcp.leases import Lease, MissingOptionError

from src.dhcp4 import DhcpClient4


def ack(address="192.0.2.10", duration=600):
    packet = dhcp4msg({
        "op": 2, "yiaddr": address,
        "options": {
            "message_type": MessageType.ACK,
            "server_id": "192.0.2.1",
            "subnet_mask": "255.255.255.0",
            "lease_time": duration,
            "renewal_time": duration // 2,
            "rebinding_time": duration * 7 // 8,
            "router": ["192.0.2.1"],
            "name_server": ["192.0.2.53", "192.0.2.54"],
        },
    })
    packet.encode()
    decoded = dhcp4msg(buf=packet.buf)
    decoded.decode()
    return decoded


class _Dhcp4Fixture(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory(prefix="internet-router-dhcp4-", dir="/tmp")
        self.addCleanup(directory.cleanup)
        self.state_dir = Path(directory.name)
        self.events = []
        self.worker = DhcpClient4(str(self.state_dir), "wan0", self.events.append)
        self.lease_type = self.worker._lease_type()

    def lease(self, **kwargs):
        return self.lease_type(
            ack=ack(), interface="wan0", server_mac="02:00:00:00:00:01",
            **kwargs)


class Dhcp4Tests(_Dhcp4Fixture):
    def test_real_decoded_ack_persistence_and_interface_isolation(self):
        original = self.lease()
        self.assertIsInstance(original, Lease)
        original.dump()
        saved = self.worker._load_state(self.worker._state_name)
        self.assertIsInstance(saved["ack"], dict)
        self.assertEqual(json.loads(json.dumps(saved)), saved)
        restored = self.worker._lease_type().load("wan0")
        self.assertEqual(restored.ip, original.ip)
        self.assertEqual(restored.server_id, original.server_id)
        self.assertEqual(restored.obtained, original.obtained)
        self.assertEqual(restored.server_mac, original.server_mac)
        self.assertEqual(restored.ack["options"], original.ack["options"])
        other = DhcpClient4(str(self.state_dir), "wan1", Mock())
        self.assertIsNone(other._lease_type().load("wan1"))
        self.assertIsNotNone(self.lease_type.load("wan0"))
        with open(self.worker._state_path(self.worker._state_name)) as stream:
            self.assertEqual(json.load(stream), saved)

    def test_invalid_or_expired_persistence_is_deleted(self):
        self.lease().dump()
        valid = self.worker._load_state(self.worker._state_name)
        invalid = [
            {"interface": "wan1"},
            {"ack": []},
            {"ack": {"yiaddr": "192.0.2.10", "options": []}},
            {"server_mac": "bad"},
            {"obtained": time.time() + 1000},
            {"obtained": float("nan")},
            {"obtained": time.time() - 1000},
            {"obtained": "yesterday"},
            {"extra": "not a lease field"},
        ]
        for changes in invalid:
            with self.subTest(changes=changes):
                saved = copy.deepcopy(valid)
                saved.update(changes)
                self.worker._save_state(self.worker._state_name, saved)
                self.assertIsNone(self.lease_type.load("wan0"))
                self.assertFalse(Path(self.worker._state_path(self.worker._state_name)).exists())
        for key, value in (
            ("message_type", 2), ("server_id", "not-an-address"),
            ("subnet_mask", "255.0.255.0"), ("lease_time", 0),
            ("lease_time", "600"), ("renewal_time", -1),
            ("rebinding_time", 10), ("name_server", "192.0.2.53"),
            ("router", ["224.0.0.1"]),
        ):
            with self.subTest(option=key, value=value):
                saved = copy.deepcopy(valid)
                saved["ack"]["options"][key] = value
                self.worker._save_state(self.worker._state_name, saved)
                self.assertIsNone(self.lease_type.load("wan0"))
                self.assertFalse(Path(self.worker._state_path(self.worker._state_name)).exists())
        for address in ("192.0.2.0", "192.0.2.255", "127.0.0.1", "bad"):
            with self.subTest(address=address):
                saved = copy.deepcopy(valid)
                saved["ack"]["yiaddr"] = address
                self.worker._save_state(self.worker._state_name, saved)
                self.assertIsNone(self.lease_type.load("wan0"))
        path = Path(self.worker._state_path(self.worker._state_name))
        path.write_text("{bad json")
        self.assertIsNone(self.lease_type.load("wan0"))
        self.assertFalse(path.exists())

    def test_infinite_lease_and_optional_dns_routers(self):
        lease = self.lease()
        lease.ack["options"]["lease_time"] = -1
        for name in ("renewal_time", "rebinding_time", "router", "name_server"):
            lease.ack["options"].pop(name)
        lease.dump()
        restored = self.lease_type.load("wan0")
        self.assertIsNone(restored.expiration_in)
        self.assertEqual(self.worker._fields(restored)["dhcp_lease_time"],
                         "4294967295")
        self.assertEqual(self.worker._fields(restored)["routers"], "")
        self.assertEqual(self.worker._fields(restored)["domain_name_servers"], "")

    def run_mock_client(self, sequence, fail=None):
        stop = threading.Event()
        config_seen = []

        class Client:
            _sender_task = None
            _receiver_task = None

            def __init__(inner, config):
                inner.config = config
                config_seen.append(config)

            async def __aenter__(inner):
                return inner

            async def bootstrap(inner):
                for trigger, packet in sequence:
                    lease = inner.config.lease_type(
                        ack=packet, interface="wan0",
                        server_mac="02:00:00:00:00:01")
                    lease.dump()
                    await run_hooks(inner.config.hooks, lease, trigger)
                if fail:
                    raise fail
                stop.set()

            async def __aexit__(inner, *args):
                pass

        with patch("src.dhcp4.AsyncDHCPClient", Client):
            self.worker._run(stop)
        return config_seen[0]

    def test_hook_translation_old_fields_and_no_automatic_configuration(self):
        config = self.run_mock_client([
            (Trigger.BOUND, ack()),
            (Trigger.RENEWED, ack(duration=800)),
            (Trigger.REBOUND, ack(address="192.0.2.11")),
        ])
        self.assertEqual([event["reason"] for event in self.events],
                         ["BOUND", "RENEW", "REBIND", "STOP"])
        bound, renewed, rebound, stopped = self.events
        self.assertEqual(bound, {
            "reason": "BOUND", "interface": "wan0",
            "new_ip_address": "192.0.2.10",
            "new_network_number": "192.0.2.0",
            "new_subnet_mask": "255.255.255.0",
            "new_dhcp_lease_time": "600",
            "new_routers": "192.0.2.1",
            "new_domain_name_servers": "192.0.2.53 192.0.2.54",
        })
        self.assertEqual(renewed["old_ip_address"], "192.0.2.10")
        self.assertEqual(renewed["new_dhcp_lease_time"], "800")
        self.assertEqual(rebound["old_dhcp_lease_time"], "800")
        self.assertEqual(stopped["old_ip_address"], "192.0.2.11")
        self.assertFalse(any(key.startswith("new_") for key in stopped))
        self.assertFalse(config.handle_signals)
        self.assertFalse(config.write_pidfile)
        self.assertFalse(config.release)
        self.assertEqual(len(config.hooks), 5)
        self.assertTrue(all(item.func.__module__ == "src.dhcp4" for item in config.hooks))
        self.assertIsNotNone(config.lease_type.load("wan0"))

    def test_expiry_and_nak_delete_hints_without_double_cleanup(self):
        for trigger in (Trigger.UNBOUND, Trigger.EXPIRED):
            with self.subTest(trigger=trigger):
                self.events.clear()
                self.run_mock_client([(Trigger.BOUND, ack()), (trigger, ack())])
                self.assertEqual([event["reason"] for event in self.events],
                                 ["BOUND", "EXPIRE"])
                self.assertEqual(self.events[-1]["old_ip_address"], "192.0.2.10")
                self.assertIsNone(self.lease_type.load("wan0"))

    def test_bootstrap_failure_still_notifies_stop_once(self):
        with self.assertRaisesRegex(OSError, "failed"):
            self.run_mock_client([(Trigger.BOUND, ack())], OSError("failed"))
        self.assertEqual([event["reason"] for event in self.events], ["BOUND", "STOP"])
        self.assertIsNotNone(self.lease_type.load("wan0"))

    def test_stop_before_acquisition_does_not_invent_old_fields(self):
        self.run_mock_client([])
        self.assertEqual(self.events, [])

    def test_invalid_runtime_lifetime_is_rejected_before_callback(self):
        for duration in (-2, 0, "600", True):
            with self.subTest(duration=duration):
                packet = ack()
                packet["options"]["lease_time"] = duration
                with self.assertLogs("pyroute2.dhcp.hooks", level="ERROR"):
                    with self.assertRaisesRegex(ValueError, "invalid lease time"):
                        self.run_mock_client([(Trigger.BOUND, packet)])
                self.assertEqual(self.events, [])


class RealClientTests(_Dhcp4Fixture):
    async def exercise_client(self, action):
        stop = threading.Event()
        socket = AsyncMock()
        socket.l2addr = "02:00:00:00:00:02"
        socket.get.side_effect = lambda: None

        async def receive():
            await asyncio.Future()

        socket.get.side_effect = receive
        actual_client = None

        def create(config):
            nonlocal actual_client
            actual_client = AsyncDHCPClient(config)
            return actual_client

        with patch("pyroute2.dhcp.client.AsyncDHCP4Socket", return_value=socket), \
                patch("src.dhcp4.AsyncDHCPClient", side_effect=create), \
                patch.object(AsyncDHCPClient, "_register_signal_handlers") as signals:
            task = asyncio.create_task(self.worker._run_client(stop))
            try:
                while actual_client is None or actual_client.state is fsm.State.OFF:
                    await asyncio.sleep(0)
                await action(actual_client, stop, socket)
                stop.set()
                await asyncio.wait_for(task, 2)
            finally:
                stop.set()
                if not task.done():
                    task.cancel()
                    await asyncio.gather(task, return_exceptions=True)
                signals.assert_not_called()
                socket.__aexit__.assert_awaited_once()
        return actual_client, socket

    @staticmethod
    def received(client, state, packet=None):
        return messages.ReceivedDHCPMessage(
            dhcp=packet or ack(), eth_src="02:00:00:00:00:01",
            eth_dst="02:00:00:00:00:02",
            ip_src="192.0.2.1", ip_dst="255.255.255.255",
        )

    def test_real_lifecycle_renew_rebind_expiry_and_reacquire(self):
        async def action(client, stop, socket):
            await client.wait_for_state(fsm.State.SELECTING, timeout=1)
            await client.transition(fsm.State.REQUESTING)
            for state in (fsm.State.REQUESTING, fsm.State.RENEWING, fsm.State.REBINDING):
                packet = ack()
                packet["xid"] = client.xid.for_state(state)
                msg = self.received(client, state, packet)
                if state is not fsm.State.REQUESTING:
                    await (client._renew() if state is fsm.State.RENEWING else client._rebind())
                await client.ack_received(msg)
            await client._expire_lease()
            self.assertEqual(client.state, fsm.State.SELECTING)
            self.assertIsNone(client.lease)
            self.assertIsNone(self.lease_type.load("wan0"))
            await client.transition(fsm.State.REQUESTING)
            packet = ack()
            packet["xid"] = client.xid.for_state(fsm.State.REQUESTING)
            await client.ack_received(self.received(client, fsm.State.REQUESTING, packet))

        asyncio.run(self.exercise_client(action))
        self.assertEqual([event["reason"] for event in self.events],
                         ["BOUND", "RENEW", "REBIND", "EXPIRE", "BOUND", "STOP"])

    def test_real_restart_revalidates_hint_and_nak_discards_it(self):
        self.lease().dump()

        async def action(client, stop, socket):
            await client.wait_for_state(fsm.State.REBOOTING, timeout=1)
            self.assertEqual(self.events, [])
            self.assertEqual(client.lease.ip, "192.0.2.10")
            packet = ack()
            packet["xid"] = client.xid.for_state(fsm.State.REBOOTING)
            packet["options"]["message_type"] = MessageType.NAK
            await client.nak_received(self.received(client, fsm.State.REBOOTING, packet))
            self.assertEqual(client.state, fsm.State.SELECTING)
            self.assertIsNone(client.lease)
            self.assertIsNone(self.lease_type.load("wan0"))

        asyncio.run(self.exercise_client(action))
        self.assertEqual([event["reason"] for event in self.events], ["EXPIRE"])
        self.assertNotIn("old_ip_address", self.events[0])

    def test_real_restart_ack_is_bound_and_stop_is_bounded(self):
        self.lease().dump()
        elapsed = []

        async def action(client, stop, socket):
            await client.wait_for_state(fsm.State.REBOOTING, timeout=1)
            packet = ack()
            packet["xid"] = client.xid.for_state(fsm.State.REBOOTING)
            await client.ack_received(self.received(client, fsm.State.REBOOTING, packet))
            elapsed.append(time.monotonic())
            stop.set()

        asyncio.run(self.exercise_client(action))
        self.assertLess(time.monotonic() - elapsed[0], 1)
        self.assertEqual([event["reason"] for event in self.events], ["BOUND", "STOP"])
        self.assertIsNotNone(self.lease_type.load("wan0"))

    def test_real_sender_oserror_reaches_worker_and_closes_socket(self):
        async def action(client, stop, socket):
            socket.put.side_effect = OSError(errno.EBADF, "broken socket")
            await client.wait_for_state(fsm.State.SELECTING, timeout=1)
            await asyncio.sleep(0.3)

        with self.assertRaises(OSError):
            asyncio.run(self.exercise_client(action))

    def test_transport_tasks_that_return_or_fail_are_reported(self):
        async def check(name, failure):
            async def stopped():
                if failure:
                    raise failure

            task = asyncio.create_task(stopped())
            await asyncio.sleep(0)
            client = Mock(_sender_task=None, _receiver_task=None)
            setattr(client, name, task)
            with self.assertRaises(OSError):
                self.worker._check_tasks(client)
            self.assertIsNone(getattr(client, name))

        for name in ("_sender_task", "_receiver_task"):
            for failure in (None, OSError(errno.ENETDOWN, "interface down")):
                with self.subTest(task=name, failure=failure):
                    asyncio.run(check(name, failure))

    def test_both_failed_tasks_are_consumed_before_context_cleanup(self):
        async def check():
            async def fail():
                raise OSError(errno.EBADF, "broken socket")

            sender = asyncio.create_task(fail())
            receiver = asyncio.create_task(fail())
            await asyncio.sleep(0)
            client = Mock(_sender_task=sender, _receiver_task=receiver)
            with self.assertRaises(OSError):
                self.worker._check_tasks(client)
            self.assertIsNone(client._sender_task)
            self.assertIsNone(client._receiver_task)

        asyncio.run(check())

    def test_transport_failure_when_stop_is_set_still_closes_socket(self):
        async def action(client, stop, socket):
            async def fail(message):
                stop.set()
                raise OSError(errno.EBADF, "broken socket")

            socket.put.side_effect = fail
            await client.wait_for_state(fsm.State.SELECTING, timeout=1)
            await asyncio.sleep(0.01)

        with self.assertRaises(OSError):
            asyncio.run(self.exercise_client(action))

    def test_invalid_subnet_hook_failure_reaches_worker_and_closes_socket(self):
        for mask in (None, "255.0.255.0"):
            with self.subTest(mask=mask):
                async def action(client, stop, socket):
                    await client.wait_for_state(fsm.State.SELECTING, timeout=1)
                    await client.transition(fsm.State.REQUESTING)
                    packet = ack()
                    packet["xid"] = client.xid.for_state(fsm.State.REQUESTING)
                    if mask is None:
                        del packet["options"]["subnet_mask"]
                    else:
                        packet["options"]["subnet_mask"] = mask
                    await client.ack_received(
                        self.received(client, fsm.State.REQUESTING, packet))
                    self.assertEqual(client.state, fsm.State.BOUND)
                    await asyncio.sleep(0.3)

                with self.assertLogs("pyroute2.dhcp.hooks", level="ERROR"):
                    with self.assertRaises((ValueError, MissingOptionError)):
                        asyncio.run(self.exercise_client(action))
                self.assertEqual(self.events, [])


if __name__ == "__main__":
    unittest.main()
