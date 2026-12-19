# Copyright 2026 Google LLC

"""Unit tests for ProxyListener UDP datagram buffer sizing and timeout (#171)."""

import logging
import os
import socket
import socketserver
import sys
import threading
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

from fakenet.listeners import ProxyListener


class _LargeReplyUDPHandler(socketserver.BaseRequestHandler):
    def handle(self):
        data, sock = self.request
        self.server.last_received_len = len(data)
        if data == b'SILENT':
            return
        # Echo back a payload larger than the old 1024-byte BUF_SZ.
        sock.sendto(self.server.reply_payload, self.client_address)


class _DummyDiverter:
    def getOriginalDestPort(self, orig_src_ip, orig_src_port, proto):
        return None


class _DummyCallbacks:
    def __init__(self):
        self.mappings = []

    def mapProxySportToOrigSport(self, proto, orig_sport, proxy_sport, is_ssl_encrypted):
        self.mappings.append((proto, orig_sport, proxy_sport, is_ssl_encrypted))


class _FakeTargetListener:
    def __init__(self, port):
        self.name = 'FakeUDP'
        self.port = port

    def taste(self, data, dport):
        return 5


class TestProxyUDP(unittest.TestCase):

    def setUp(self):
        self.backend = socketserver.UDPServer(('127.0.0.1', 0), _LargeReplyUDPHandler)
        self.backend.max_packet_size = ProxyListener.UDP_BUF_SZ
        self.backend.last_received_len = 0
        self.backend.reply_payload = b'R' * 4096
        self.backend_port = self.backend.server_address[1]
        self.backend_thread = threading.Thread(target=self.backend.serve_forever, daemon=True)
        self.backend_thread.start()

        self.callbacks = _DummyCallbacks()
        self.proxy = ProxyListener.ProxyListener(
            config={
                'ipaddr': '127.0.0.1',
                'port': 0,
                'protocol': 'UDP',
                'timeout': 1,
            },
            name='ProxyUDPTest',
            logging_level=logging.CRITICAL,
        )
        self.proxy.start()
        self.proxy.acceptDiverter(_DummyDiverter())
        self.proxy.acceptListeners([_FakeTargetListener(self.backend_port)])
        self.proxy.acceptDiverterListenerCallbacks(self.callbacks)
        self.proxy_port = self.proxy.server.server_address[1]

    def tearDown(self):
        self.proxy.stop()
        self.backend.shutdown()
        self.backend.server_close()

    def test_large_udp_reply_not_truncated_or_error(self):
        payload = b'R' * 4096
        self.backend.reply_payload = payload
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
            client.settimeout(3)
            client.sendto(b'hello', ('127.0.0.1', self.proxy_port))
            reply, _ = client.recvfrom(ProxyListener.UDP_BUF_SZ)
        self.assertEqual(reply, payload)
        self.assertEqual(len(self.callbacks.mappings), 1)

    def test_large_udp_request_exceeding_default_max_packet_size(self):
        payload = b'Q' * 12000
        self.backend.reply_payload = b'OK'
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
            client.settimeout(3)
            client.sendto(payload, ('127.0.0.1', self.proxy_port))
            reply, _ = client.recvfrom(ProxyListener.UDP_BUF_SZ)
        self.assertEqual(reply, b'OK')
        self.assertEqual(self.backend.last_received_len, len(payload))

    def test_udp_reply_timeout_does_not_hang(self):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
            client.settimeout(2)
            client.sendto(b'SILENT', ('127.0.0.1', self.proxy_port))
            with self.assertRaises(socket.timeout):
                client.recvfrom(ProxyListener.UDP_BUF_SZ)


if __name__ == '__main__':
    unittest.main()
