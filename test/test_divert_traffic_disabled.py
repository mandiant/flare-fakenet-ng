# Copyright 2026 Google LLC

"""Unit tests for running FakeNet with DivertTraffic disabled (#167)."""

import logging
import os
import sys
import types
import unittest

sys.path.insert(
    0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

# Provide a minimal netifaces stub when netifaces is not installed in the test environment.
if 'netifaces' not in sys.modules:
    _nf = types.ModuleType('netifaces')
    _nf.AF_INET = 2
    _nf.AF_INET6 = 23
    _nf.interfaces = lambda: []
    _nf.ifaddresses = lambda iface: {}
    sys.modules['netifaces'] = _nf

from fakenet import fakenet as fakenet_mod
from fakenet.diverters.diverterbase import DiverterListenerCallbacks
from fakenet.listeners import ProxyListener


class _DummyListener:
    def __init__(self, config, name, logging_level):
        self.config = config
        self.name = name
        self.started = False
        self.callbacks = None

    def start(self):
        self.started = True

    def stop(self):
        self.started = False

    def acceptDiverterListenerCallbacks(self, callbacks):
        self.callbacks = callbacks


class TestDivertTrafficDisabled(unittest.TestCase):

    def test_start_with_divert_traffic_no_initializes_ipaddr(self):
        fn = fakenet_mod.Fakenet(logging_level=logging.CRITICAL)
        fn.fakenet_config = {'diverttraffic': 'No'}
        fn.diverter_config = {}
        fn.listeners_config = {
            'DummyTCP': {'port': '8080', 'protocol': 'TCP', 'listener': 'DummyListener'},
        }

        dummy_mod = types.ModuleType('DummyListener')
        dummy_mod.DummyListener = _DummyListener
        orig_listeners = fakenet_mod.listeners
        fake_pkg = types.SimpleNamespace(DummyListener=dummy_mod)
        fakenet_mod.listeners = fake_pkg
        try:
            fn.start()
        finally:
            fakenet_mod.listeners = orig_listeners

        self.assertIsNone(fn.diverter)
        self.assertEqual(fn.listeners_config['DummyTCP']['ipaddr'], '0.0.0.0')
        self.assertIsNone(fn.listeners_config['DummyTCP']['networkmode'])
        self.assertEqual(len(fn.running_listener_providers), 1)
        self.assertTrue(fn.running_listener_providers[0].started)

    def test_diverter_callbacks_no_diverter(self):
        cb = DiverterListenerCallbacks(None)
        self.assertIsNone(cb.logNbi(12345, {'k': 'v'}, 'TCP', 'HTTP', 'No'))
        self.assertIsNone(cb.mapProxySportToOrigSport('TCP', 12345, 54321, 'No'))
        self.assertEqual(cb.isProcessBlackListed('TCP', 12345), (False, None, None))

    def test_proxy_get_top_listener_with_no_diverter(self):
        class _FakeListener:
            def __init__(self):
                self.seen_dport = 'unset'

            def taste(self, data, dport):
                self.seen_dport = dport
                return 2

        listener = _FakeListener()
        top = ProxyListener.get_top_listener(
            {}, b'GET / HTTP/1.1\r\n\r\n', [listener], None, '127.0.0.1', 50000, 'TCP')
        self.assertIs(top, listener)
        self.assertIsNone(listener.seen_dport)


if __name__ == '__main__':
    unittest.main()
