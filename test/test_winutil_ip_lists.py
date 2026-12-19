# Copyright 2026 Google LLC

"""Unit tests for winutil IP_ADDR_STRING linked lists and GetNetworkParams (#147, #74)."""

import ctypes
import logging
import os
import sys
import unittest
from unittest import mock

sys.path.insert(
    0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from fakenet.diverters import winutil


def _build_ip_list(entries, node_cls=winutil.IP_ADDR_STRING):
    """Build a chained IP_ADDR_STRING keeping child nodes alive in the returned list."""
    nodes = []
    next_ptr = None
    for ip, mask in reversed(entries):
        node = node_cls()
        node.IpAddress.String = ip
        node.IpMask.String = mask
        node.Next = next_ptr
        nodes.append(node)
        next_ptr = ctypes.pointer(node)
    nodes.reverse()
    return nodes


class _DummyWinUtil(winutil.WinUtilMixin):
    def __init__(self):
        self.logger = logging.getLogger('TestWinUtil')
        self.logger.setLevel(logging.CRITICAL)

    def check_active_ethernet_adapters(self):
        return True


class TestWinUtilIpLists(unittest.TestCase):

    def test_get_dns_servers_multiple_entries(self):
        nodes = _build_ip_list([(b'8.8.8.8', b''), (b'8.8.4.4', b''), (b'1.1.1.1', b'')])
        fi = winutil.FIXED_INFO()
        fi.DnsServerList = nodes[0]
        obj = _DummyWinUtil()
        with mock.patch.object(obj, 'get_network_params', return_value=fi):
            self.assertEqual(
                list(obj.get_dns_servers()),
                [b'8.8.8.8', b'8.8.4.4', b'1.1.1.1'],
            )

    def test_get_gateways_and_ips_multiple_entries(self):
        # winutil defines IP_ADDR_STRING twice; use IP_ADAPTER_INFO's field type.
        adapter = winutil.IP_ADAPTER_INFO()
        adapter_ip_cls = type(adapter.GatewayList)
        gw_nodes = _build_ip_list([(b'0.0.0.0', b''), (b'192.0.2.1', b'')], adapter_ip_cls)
        ip_nodes = _build_ip_list([
            (b'192.0.2.10', b'255.255.255.0'),
            (b'198.51.100.10', b'255.255.255.0'),
        ], adapter_ip_cls)
        adapter.GatewayList = gw_nodes[0]
        adapter.IpAddressList = ip_nodes[0]

        obj = _DummyWinUtil()
        self.assertEqual(list(obj.get_gateways(adapter)), [b'0.0.0.0', b'192.0.2.1'])
        self.assertEqual(list(obj.get_ipaddresses(adapter)), ['192.0.2.10', '198.51.100.10'])
        self.assertEqual(
            list(obj.get_ipaddresses_netmask(adapter)),
            [('192.0.2.10', '255.255.255.0'), ('198.51.100.10', '255.255.255.0')],
        )

    def test_get_ip_with_gateway_ignores_zero_bytes(self):
        adapter_no_gw = winutil.IP_ADAPTER_INFO()
        adapter_ip_cls = type(adapter_no_gw.GatewayList)
        gw_zero = _build_ip_list([(b'0.0.0.0', b'')], adapter_ip_cls)
        ip_zero = _build_ip_list([(b'192.0.2.10', b'255.255.255.0')], adapter_ip_cls)
        adapter_no_gw.GatewayList = gw_zero[0]
        adapter_no_gw.IpAddressList = ip_zero[0]

        gw_real = _build_ip_list([(b'198.51.100.1', b'')], adapter_ip_cls)
        ip_real = _build_ip_list([(b'198.51.100.20', b'255.255.255.0')], adapter_ip_cls)
        adapter_with_gw = winutil.IP_ADAPTER_INFO()
        adapter_with_gw.GatewayList = gw_real[0]
        adapter_with_gw.IpAddressList = ip_real[0]

        obj = _DummyWinUtil()
        with mock.patch.object(obj, 'get_adapters_info', return_value=[adapter_no_gw, adapter_with_gw]):
            self.assertEqual(obj.get_ip_with_gateway(), '198.51.100.20')

    def test_get_network_params_retries_on_buffer_overflow(self):
        fi_size = ctypes.sizeof(winutil.FIXED_INFO)
        node_size = ctypes.sizeof(winutil.IP_ADDR_STRING)
        needed = fi_size + node_size
        calls = []

        def fake_get_network_params(p_fixed_info, p_out_buf_len):
            buf_len = p_out_buf_len._obj.value
            calls.append(buf_len)
            if buf_len < needed:
                p_out_buf_len._obj.value = needed
                return winutil.ERROR_BUFFER_OVERFLOW
            base_addr = ctypes.addressof(p_fixed_info.contents)
            extra = winutil.IP_ADDR_STRING.from_address(base_addr + fi_size)
            extra.IpAddress.String = b'8.8.4.4'
            extra.Next = None
            p_fixed_info.contents.DnsServerList.IpAddress.String = b'8.8.8.8'
            p_fixed_info.contents.DnsServerList.Next = ctypes.pointer(extra)
            return winutil.NO_ERROR

        obj = _DummyWinUtil()
        with mock.patch.object(
            winutil.windll.iphlpapi, 'GetNetworkParams', side_effect=fake_get_network_params
        ):
            servers = list(obj.get_dns_servers())

        self.assertEqual(calls, [fi_size, needed])
        self.assertEqual(servers, [b'8.8.8.8', b'8.8.4.4'])


if __name__ == '__main__':
    unittest.main()
