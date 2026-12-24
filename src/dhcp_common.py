import json
import logging
import os
import tempfile
from threading import Event, Lock, Thread

from .sysctl import SysctlController, SysctlControllerException


class DhcpWorker:
    version = None

    def __init__(self, state_dir, wan_interface, callback):
        self.state_dir = state_dir
        self.wan_interface = wan_interface
        self.callback = callback
        self.shutdown_event = Event()
        self._stop_event = Event()
        self._lifecycle_lock = Lock()
        self.thread = None

    def start(self):
        with self._lifecycle_lock:
            if self.shutdown_event.is_set():
                return
            if self.thread is not None and self.thread.is_alive():
                return
            self._stop_event = Event()
            self.thread = Thread(
                target=self._serve, args=(self._stop_event,),
                name='WAN_DHCPv%d' % self.version, daemon=True,
            )
            self.thread.start()

    def stop(self):
        with self._lifecycle_lock:
            if self.thread is None:
                return
            self._stop_event.set()
            self.thread.join(timeout=5)
            if self.thread.is_alive():
                raise RuntimeError('DHCP worker did not stop; callback may be blocked')
            self.thread = None

    def shutdown(self):
        self.shutdown_event.set()
        self.stop()

    def _serve(self, stop_event):
        controller = SysctlController()
        settings = [
            (['net', 'ipv%d' % self.version, 'conf', self.wan_interface, 'forwarding'], '1'),
        ]
        if self.version == 6:
            settings.append((
                ['net', 'ipv6', 'conf', self.wan_interface, 'accept_ra'], '2',
            ))
        try:
            for name, value in settings:
                try:
                    controller.set_sysctl(name, value)
                except SysctlControllerException:
                    pass
            while not stop_event.is_set():
                try:
                    self._run(stop_event)
                except OSError:
                    logging.exception('DHCPv%d socket/interface failure', self.version)
                except Exception:
                    logging.exception('DHCPv%d worker failure', self.version)
                if stop_event.wait(1):
                    break
        finally:
            for name, _ in reversed(settings):
                try:
                    controller.restore_sysctl(name)
                except SysctlControllerException:
                    pass

    def _state_path(self, name):
        if not name or not all(c.isalnum() or c in '_-' for c in name):
            raise ValueError('Invalid DHCP state name')
        interface = self.wan_interface.encode('utf-8').hex()
        return os.path.join(self.state_dir, 'dhcp%d_%s_%s.json' % (
            self.version, interface, name,
        ))

    def _load_state(self, name):
        try:
            with open(self._state_path(name), 'r') as stream:
                contents = stream.read(65537)
            if len(contents) > 65536:
                return None
            value = json.loads(contents)
            return value if isinstance(value, dict) else None
        except (OSError, ValueError):
            return None

    def _save_state(self, name, value):
        os.makedirs(self.state_dir, exist_ok=True)
        fd, temporary = tempfile.mkstemp(prefix='.dhcp-', dir=self.state_dir)
        try:
            with os.fdopen(fd, 'w') as stream:
                json.dump(value, stream)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, self._state_path(name))
        finally:
            if os.path.exists(temporary):
                os.unlink(temporary)

    def _delete_state(self, name):
        try:
            os.unlink(self._state_path(name))
        except FileNotFoundError:
            pass

    def _notify(self, reason, old=None, new=None):
        command = {'reason': reason, 'interface': self.wan_interface}
        for prefix, values in [('old_', old), ('new_', new)]:
            if values:
                command.update((prefix + key, str(value)) for key, value in values.items())
        try:
            self.callback(command)
        except Exception:
            logging.exception('DHCPv%d callback failed for %s', self.version, reason)
