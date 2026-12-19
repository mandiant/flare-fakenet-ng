# Copyright 2026 Google LLC

"""Unit tests for DNSListener Python 3 and edge-case crashes (#241)."""

import logging
import os
import socket
import sys
import types
import unittest
from unittest import mock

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

from dnslib import DNSHeader, DNSQuestion, DNSRecord, QTYPE

from fakenet.listeners import DNSListener


class _DummyCallbacks:
    def __init__(self):
        self.nbis = []

    def isProcessBlackListed(self, proto, sport=None):
        return False, None, None

    def logNbi(self, sport, nbi, proto, app_proto, is_ssl):
        self.nbis.append((sport, nbi, proto, app_proto, is_ssl))


class _DummyServer:
    def __init__(self, config, socket_type=socket.SOCK_DGRAM):
        self.config = config
        self.nxdomains = 0
        self.socket_type = socket_type
        self.diverterListenerCallbacks = _DummyCallbacks()
        self.logger = logging.getLogger('TestDNS')
        self.logger.setLevel(logging.CRITICAL)


class TestDNSListener(unittest.TestCase):

    def test_hexdump_table_handles_bytes(self):
        lines = DNSListener.hexdump_table(b'\x01\x02abc\xff')
        self.assertEqual(len(lines), 1)
        self.assertIn('01 02 61 62 63 FF', lines[0])
        self.assertTrue(lines[0].endswith('..abc.'))

    def test_get_first_non_loopback_skips_ipv6_only_and_stops_at_first(self):
        iface_map = {
            'lo6': {DNSListener.netifaces.AF_INET6: [{'addr': '::1'}]},
            'lo4': {DNSListener.netifaces.AF_INET: [{'addr': '127.0.0.1'}]},
            'eth0': {DNSListener.netifaces.AF_INET: [{'addr': '192.0.2.10'}]},
            'eth1': {DNSListener.netifaces.AF_INET: [{'addr': '198.51.100.20'}]},
        }
        handler = object.__new__(DNSListener.DNSHandler)
        handler.server = _DummyServer({'responsea': 'GetFirstNonLoopback'})
        handler.client_address = ('127.0.0.1', 55555)
        query = DNSRecord(q=DNSQuestion('example.com', QTYPE.A)).pack()

        with mock.patch.object(DNSListener.netifaces, 'interfaces', return_value=list(iface_map.keys())), \
             mock.patch.object(DNSListener.netifaces, 'ifaddresses', side_effect=lambda i: iface_map[i]):
            resp = DNSRecord.parse(handler.parse(query))

        self.assertEqual(str(resp.rr[0].rdata), '192.0.2.10')

    def test_get_first_non_loopback_falls_back_when_none_found(self):
        iface_map = {
            'lo6': {DNSListener.netifaces.AF_INET6: [{'addr': '::1'}]},
            'lo4': {DNSListener.netifaces.AF_INET: [{'addr': '127.0.0.1'}]},
        }
        handler = object.__new__(DNSListener.DNSHandler)
        handler.server = _DummyServer({'responsea': 'GetFirstNonLoopback'})
        handler.client_address = ('127.0.0.1', 55555)
        query = DNSRecord(q=DNSQuestion('example.com', QTYPE.A)).pack()

        with mock.patch.object(DNSListener.netifaces, 'interfaces', return_value=list(iface_map.keys())), \
             mock.patch.object(DNSListener.netifaces, 'ifaddresses', side_effect=lambda i: iface_map[i]), \
             mock.patch.object(DNSListener.socket, 'gethostbyname', return_value='127.0.0.1'):
            resp = DNSRecord.parse(handler.parse(query))

        self.assertEqual(str(resp.rr[0].rdata), '127.0.0.1')

    def test_udp_handler_skips_nbi_for_invalid_packet(self):
        handler = object.__new__(DNSListener.UDPHandler)
        handler.server = _DummyServer({'responsea': '192.0.2.123'})
        handler.client_address = ('127.0.0.1', 55555)
        sock = mock.Mock()
        handler.request = (b'\xff\xfe\xfd', sock)

        handler.handle()

        self.assertEqual(handler.server.diverterListenerCallbacks.nbis, [])
        sock.sendto.assert_not_called()

    def test_udp_handler_skips_nbi_for_non_query_packet(self):
        handler = object.__new__(DNSListener.UDPHandler)
        handler.server = _DummyServer({'responsea': '192.0.2.123'})
        handler.client_address = ('127.0.0.1', 55555)
        sock = mock.Mock()
        response_pkt = DNSRecord(DNSHeader(qr=1), q=DNSQuestion('example.com', QTYPE.A)).pack()
        handler.request = (response_pkt, sock)

        handler.handle()

        self.assertEqual(handler.server.diverterListenerCallbacks.nbis, [])
        sock.sendto.assert_not_called()

    def test_tcp_handler_skips_nbi_for_invalid_packet(self):
        handler = object.__new__(DNSListener.TCPHandler)
        handler.server = _DummyServer({'responsea': '192.0.2.123'}, socket_type=socket.SOCK_STREAM)
        handler.client_address = ('127.0.0.1', 55555)
        req = mock.Mock()
        req.recv.return_value = b'\x00\x03\xff\xfe\xfd'
        handler.request = req

        handler.handle()

        self.assertEqual(handler.server.diverterListenerCallbacks.nbis, [])
        req.sendall.assert_not_called()


if __name__ == '__main__':
    unittest.main()
