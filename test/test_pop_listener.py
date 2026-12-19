# Copyright 2026 Google LLC

"""Unit tests for POPListener LIST, DELE, and UIDL commands (#240)."""

import logging
import os
import sys
import types
import unittest

sys.path.insert(
    0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

try:
    import netifaces  # noqa: F401
except ImportError:
    _nf = types.ModuleType('netifaces')
    _nf.AF_INET = 2
    _nf.AF_INET6 = 23
    _nf.interfaces = lambda: []
    _nf.ifaddresses = lambda iface: {}
    sys.modules['netifaces'] = _nf

from fakenet.listeners import POPListener


class _RecordingSocket:
    def __init__(self):
        self.sent = []

    def sendall(self, data, flags=0):
        if not isinstance(flags, int):
            raise TypeError(f"'{type(flags).__name__}' object cannot be interpreted as an integer")
        self.sent.append(data)


class TestPOPListenerCommands(unittest.TestCase):

    def _make_handler(self):
        handler = object.__new__(POPListener.ThreadedTCPRequestHandler)
        handler.request = _RecordingSocket()
        handler.server = types.SimpleNamespace(logger=logging.getLogger('TestPOP'))
        handler.server.logger.setLevel(logging.CRITICAL)
        return handler

    def test_list_without_arg(self):
        h = self._make_handler()
        h.pop_LIST('LIST', b'')
        self.assertEqual(
            h.request.sent,
            [b"+OK 2 messages (320 octets)\r\n", b"1 120\r\n", b"2 200\r\n", b".\r\n"],
        )

    def test_list_with_message_number(self):
        h = self._make_handler()
        h.pop_LIST('LIST', b'1')
        self.assertEqual(h.request.sent, [b"+OK 1 200\r\n", b".\r\n"])

    def test_dele_with_message_number(self):
        h = self._make_handler()
        h.pop_DELE('DELE', b'1')
        self.assertEqual(h.request.sent, [b"+OK message 1 deleted\r\n"])

    def test_uidl_without_arg(self):
        h = self._make_handler()
        h.pop_UIDL('UIDL', b'')
        self.assertEqual(
            h.request.sent,
            [b"+OK\r\n", b"1 whqtswO00WBw418f9t5JxYwZa\r\n", b"2 QhdPYR:00WBw1Ph7x7a\r\n", b".\r\n"],
        )

    def test_uidl_with_message_number(self):
        h = self._make_handler()
        h.pop_UIDL('UIDL', b'1')
        self.assertEqual(h.request.sent, [b"+OK 1 QhdPYR:00WBw1Ph7x7\r\n"])


if __name__ == '__main__':
    unittest.main()
