import importlib
import ipaddress
import os
import tempfile
import threading
import unittest
from unittest.mock import Mock, patch

from src.dhcp_common import DhcpWorker


class Worker(DhcpWorker):
    version = 4

    def _run(self, stop_event):
        stop_event.wait()
        self._notify('STOP', old={'ip_address': '192.0.2.2'})


class WorkerTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.callback = Mock()
        self.worker = Worker(self.directory.name, 'wan0', self.callback)
        controller = patch('src.dhcp_common.SysctlController')
        self.controller = controller.start().return_value
        self.addCleanup(controller.stop)
        self.addCleanup(self.worker.shutdown)

    def test_start_stop_restart_shutdown(self):
        self.worker.start()
        first = self.worker.thread
        self.worker.start()
        self.assertIs(first, self.worker.thread)
        self.worker.stop()
        self.assertFalse(first.is_alive())
        self.worker.stop()
        self.worker.start()
        second = self.worker.thread
        self.assertIsNot(first, second)
        self.worker.shutdown()
        self.assertFalse(second.is_alive())
        self.worker.start()
        self.assertIsNone(self.worker.thread)
        self.assertEqual(self.callback.call_count, 2)
        self.assertEqual(self.controller.restore_sysctl.call_count, 2)

    def test_state_roundtrip_is_private_and_interface_specific(self):
        self.worker._save_state('lease', {'address': '192.0.2.2'})
        path = self.worker._state_path('lease')
        self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)
        self.assertEqual(self.worker._load_state('lease'), {'address': '192.0.2.2'})
        other = Worker(self.directory.name, 'wan1', self.callback)
        self.assertIsNone(other._load_state('lease'))
        self.worker._save_state('lease', {'address': '192.0.2.3'})
        self.assertEqual(self.worker._load_state('lease'), {'address': '192.0.2.3'})
        self.assertEqual(len(os.listdir(self.directory.name)), 1)
        self.worker._delete_state('lease')
        self.worker._delete_state('lease')
        self.assertIsNone(self.worker._load_state('lease'))

    def test_corrupt_state_and_path_traversal(self):
        path = self.worker._state_path('lease')
        for value in ['{', '[]', 'x' * 65537]:
            with open(path, 'w') as stream:
                stream.write(value)
            self.assertIsNone(self.worker._load_state('lease'))
        with self.assertRaises(ValueError):
            self.worker._state_path('../lease')

    def test_callback_contract_and_exception_isolation(self):
        self.worker._notify('BOUND', old={'ip_address': '192.0.2.1'},
                            new={'ip_address': '192.0.2.2', 'dhcp_lease_time': 60})
        self.callback.assert_called_once_with({
            'reason': 'BOUND', 'interface': 'wan0',
            'old_ip_address': '192.0.2.1',
            'new_ip_address': '192.0.2.2', 'new_dhcp_lease_time': '60',
        })
        self.callback.side_effect = ValueError('application error')
        with self.assertLogs(level='ERROR'):
            self.worker._notify('STOP')

    def test_stop_reports_blocked_worker_without_starting_duplicate(self):
        thread = Mock()
        thread.is_alive.return_value = True
        self.worker.thread = thread
        with self.assertRaises(RuntimeError):
            self.worker.stop()
        thread.join.assert_called_once_with(timeout=5)
        self.worker.start()
        self.assertIs(self.worker.thread, thread)
        self.worker.thread = None


class DispatcherTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        pyroute2 = Mock()
        pyroute2.NetlinkError = type('NetlinkError', (Exception,), {})
        with patch.dict('sys.modules', {'pyroute2': pyroute2, 'nftables': Mock()}):
            cls.module = importlib.import_module('src.dispatcher_comcast')

    def dispatcher(self):
        dispatcher = self.module.Dispatcher.__new__(self.module.Dispatcher)
        dispatcher.lock = threading.Lock()
        dispatcher.client_lock = threading.Lock()
        dispatcher.shutdown_event = threading.Event()
        dispatcher.wan_interface = 'wan0'
        dispatcher.lan_interface = 'lan0'
        dispatcher.update_tayga = Mock()
        dispatcher.update_isc_bind = Mock()
        dispatcher.update_lan_ext = Mock()
        dispatcher.wan_dhclient4 = Mock()
        dispatcher.wan_dhclient6 = Mock()
        dispatcher.my_wan_ip4_addresses = {}
        dispatcher.my_wan_ip6_prefixes = {}
        dispatcher.my_rdnss = set()
        return dispatcher

    def test_interface_stop_does_not_hold_callback_lock(self):
        dispatcher = self.dispatcher()

        def stop():
            acquired = dispatcher.lock.acquire(timeout=0.1)
            self.assertTrue(acquired)
            if acquired:
                dispatcher.lock.release()

        dispatcher.wan_dhclient4.stop.side_effect = stop
        dispatcher.wan_dhclient6.stop.side_effect = stop
        dispatcher.remove_interface(1, 'wan0')
        dispatcher.wan_dhclient4.stop.assert_called_once()
        dispatcher.wan_dhclient6.stop.assert_called_once()

    def test_shutdown_stops_workers_before_locked_cleanup(self):
        dispatcher = self.dispatcher()
        dispatcher.my_wan_ip4_addresses = {}
        dispatcher.tayga = Mock()
        dispatcher.isc_bind = Mock()

        def shutdown():
            self.assertFalse(dispatcher.lock.locked())

        dispatcher.wan_dhclient4.shutdown.side_effect = shutdown
        dispatcher.wan_dhclient6.shutdown.side_effect = shutdown
        dispatcher.shutdown()
        dispatcher.tayga.shutdown.assert_called_once()
        dispatcher.add_interface(1, 'wan0')
        dispatcher.wan_dhclient4.start.assert_not_called()

    def test_worker_timeout_does_not_skip_other_shutdowns(self):
        dispatcher = self.dispatcher()
        dispatcher.wan_dhclient4.shutdown.side_effect = RuntimeError('blocked callback')
        dispatcher.tayga = Mock()
        dispatcher.isc_bind = Mock()
        with self.assertLogs(level='ERROR'):
            dispatcher.shutdown()
        dispatcher.wan_dhclient6.shutdown.assert_called_once()
        dispatcher.tayga.shutdown.assert_called_once()
        dispatcher.isc_bind.shutdown.assert_called_once()

    def test_late_callbacks_cannot_reinstall_state_during_shutdown(self):
        dispatcher = self.dispatcher()
        dispatcher.shutdown_event.set()
        dispatcher.handle_dhclient4_command_new_ip_address = Mock()
        dispatcher.handle_dhclient6_command_new_ip6_prefix = Mock()
        dispatcher.handle_dhclient4_command({'reason': 'BOUND'})
        dispatcher.handle_dhclient6_command({'reason': 'BOUND6'})
        dispatcher.handle_dhclient4_command_new_ip_address.assert_not_called()
        dispatcher.handle_dhclient6_command_new_ip6_prefix.assert_not_called()

    def test_shutdown_explicitly_removes_prefix_and_dns(self):
        dispatcher = self.dispatcher()
        prefix = ipaddress.IPv6Network('2001:db8::/64')
        dispatcher.my_lan_ip6_prefix = prefix
        dispatcher.my_wan_ip6_prefixes = {prefix: {}}
        dispatcher.my_rdnss = {ipaddress.IPv6Address('2001:db8::53')}
        dispatcher.tayga = Mock()
        dispatcher.isc_bind = Mock()
        with patch.object(self.module.pyroute2, 'IPRoute') as route:
            route.return_value.__enter__.return_value.link_lookup.return_value = [1]
            dispatcher.shutdown()
        self.assertEqual(dispatcher.my_wan_ip6_prefixes, {})
        self.assertEqual(dispatcher.my_rdnss, set())
        self.assertIsNone(dispatcher.my_lan_ip6_prefix)
        dispatcher.update_lan_ext.assert_called_once()

    def test_optional_ipv4_dns_and_routers_may_be_absent(self):
        dispatcher = self.dispatcher()
        dispatcher.add_ip4_addr = Mock()
        dispatcher.handle_dhclient4_command_new_ip_address({
            'new_ip_address': '192.0.2.2', 'new_network_number': '192.0.2.0',
            'new_subnet_mask': '255.255.255.0', 'new_dhcp_lease_time': '60',
        })
        self.assertEqual(dispatcher.add_ip4_addr.call_args.args[-2:], ([], []))

    def test_delegated_prefix_selects_first_64(self):
        dispatcher = self.dispatcher()
        dispatcher.my_wan_ip6_prefixes = {}
        dispatcher.my_lan_ip6_prefix = None
        with patch.object(self.module.pyroute2, 'IPRoute') as route:
            route.return_value.__enter__.return_value.link_lookup.return_value = [1]
            dispatcher.handle_dhclient6_command_new_ip6_prefix({
                'new_ip6_prefix': '2001:db8:1200::/56',
                'new_preferred_life': '60', 'new_max_life': '120',
            })
        self.assertEqual(dispatcher.my_lan_ip6_prefix,
                         ipaddress.IPv6Network('2001:db8:1200::/64'))

    def test_removed_interface_still_cleans_ipv4_nat_state(self):
        dispatcher = self.dispatcher()
        address = ipaddress.IPv4Address('192.0.2.2')
        dispatcher.my_wan_ip4_addresses = {
            address: {'subnet': ipaddress.IPv4Network('192.0.2.0/24'),
                      'routers': []},
        }
        dispatcher.nft = Mock()
        dispatcher.nft.cmd.return_value = (0, '{"nftables": []}', '')
        with patch.object(self.module.pyroute2, 'IPRoute') as route:
            route.return_value.__enter__.return_value.link_lookup.return_value = []
            dispatcher.remove_ip4_addr(address)
        self.assertEqual(dispatcher.my_wan_ip4_addresses, {})
        dispatcher.nft.cmd.assert_called_once_with('list table ip nat')

    def test_removed_lan_still_cleans_prefix_state(self):
        dispatcher = self.dispatcher()
        prefix = ipaddress.IPv6Network('2001:db8::/64')
        dispatcher.my_lan_ip6_prefix = prefix
        dispatcher.my_wan_ip6_prefixes = {prefix: {}}
        with patch.object(self.module.pyroute2, 'IPRoute') as route:
            route.return_value.__enter__.return_value.link_lookup.return_value = []
            with self.assertLogs(level='ERROR'):
                dispatcher.handle_dhclient6_command_old_ip6_prefix({
                    'old_ip6_prefix': str(prefix),
                })
        self.assertEqual(dispatcher.my_wan_ip6_prefixes, {})
        self.assertIsNone(dispatcher.my_lan_ip6_prefix)


if __name__ == '__main__':
    unittest.main()
