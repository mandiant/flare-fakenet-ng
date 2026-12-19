# Copyright 2026 Google LLC

"""Unit tests for IRCListener.taste() and default handler state (#242)."""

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

from fakenet.listeners import IRCListener


class TestIRCListener(unittest.TestCase):

    def setUp(self):
        self.listener = IRCListener.IRCListener(
            {'port': '6667'}, logging_level=logging.CRITICAL)

    def test_taste_non_prefixed_commands(self):
        for payload in (b'NICK foo\r\n', b'USER a 0 * :real\r\n', b'JOIN #test\r\n', b'USERHOST foo\r\n'):
            with self.subTest(payload=payload):
                # On standard IRC port 6667: port (1) + command (2) = 3.
                self.assertEqual(self.listener.taste(payload, 6667), 3)
                # On non-IRC port 1234: command (2).
                self.assertEqual(self.listener.taste(payload, 1234), 2)

    def test_taste_prefixed_command(self):
        payload = b':nick!user@host PRIVMSG #chan :hello\r\n'
        self.assertEqual(self.listener.taste(payload, 6668), 3)
        self.assertEqual(self.listener.taste(payload, 1234), 2)

    def test_taste_port_range(self):
        for port in (194, 6660, 6667, 6668, 7000, 8001):
            with self.subTest(port=port):
                self.assertEqual(self.listener.taste(b'UNKNOWN\r\n', port), 1)
        for port in (1234, 6659, 7001):
            with self.subTest(port=port):
                self.assertEqual(self.listener.taste(b'UNKNOWN\r\n', port), 0)

    def test_taste_ignores_non_irc(self):
        self.assertEqual(self.listener.taste(b'GET / HTTP/1.1\r\n\r\n', 80), 0)
        self.assertEqual(self.listener.taste(b':onlyprefix', 1234), 0)

    def test_join_and_privmsg_before_nick_user(self):
        sent = []
        nbis = []

        class _FakeSock:
            def sendall(self, data):
                sent.append(data)

        class _FakeCB:
            def logNbi(self, *args):
                nbis.append(args)

        handler = object.__new__(IRCListener.ThreadedTCPRequestHandler)
        handler.request = _FakeSock()
        handler.client_address = ('127.0.0.1', 55555)
        handler.server = types.SimpleNamespace(
            servername='localhost',
            logger=logging.getLogger('TestIRC'),
            diverterListenerCallbacks=_FakeCB(),
        )
        handler.server.logger.setLevel(logging.CRITICAL)

        handler.irc_JOIN('JOIN', '#chan')
        handler.irc_PRIVMSG('PRIVMSG', '#chan hello')
        self.assertTrue(sent)
        self.assertEqual(len(nbis), 2)


if __name__ == '__main__':
    unittest.main()
