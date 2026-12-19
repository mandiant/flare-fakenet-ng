# Copyright 2026 Google LLC

"""Unit tests verifying PCAP and HTML report filenames share one timestamp (#199)."""

import logging
import os
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(
    0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from fakenet.diverters.diverterbase import DiverterBase


class _FakeDiverter(DiverterBase):
    def startCallback(self):
        return True

    def stopCallback(self):
        return True

    def check_active_ethernet_adapters(self):
        return True

    def check_ipaddresses(self):
        return True

    def check_gateways(self):
        return True

    def fix_gateway(self):
        return True

    def check_dns_servers(self):
        return True

    def fix_dns(self):
        return True

    def get_pid_comm(self, pkt):
        return None, None

    def getNewDestinationIp(self, src_ip):
        return '127.0.0.1'


class TestReportPcapTimestamp(unittest.TestCase):

    def test_pcap_and_html_report_use_same_start_timestamp(self):
        orig_cwd = os.getcwd()
        with tempfile.TemporaryDirectory() as tmpdir:
            os.chdir(tmpdir)
            try:
                # Start time differs from stop time to verify reuse of session_timestamp.
                with mock.patch(
                    'fakenet.diverters.diverterbase.time.strftime',
                    side_effect=['20261219_090000', '20261219_090530'],
                ):
                    div = _FakeDiverter(
                        diverter_config={
                            'dumppackets': 'Yes',
                            'dumppacketsfileprefix': 'packets',
                            'redirectalltraffic': 'No',
                        },
                        listeners_config={},
                        ip_addrs={4: ['127.0.0.1'], 6: ['::1']},
                        logging_level=logging.CRITICAL,
                    )
                    try:
                        div.generate_html_report()
                    finally:
                        if div.pcap:
                            div.pcap.close()

                self.assertEqual(div.pcap_filename, 'packets_20261219_090000.pcap')
                expected_report = 'report_20261219_090000.html'
                self.assertTrue(os.path.exists(expected_report))
                self.assertFalse(os.path.exists('report_20261219_090530.html'))
            finally:
                os.chdir(orig_cwd)

    def test_generate_html_report_fallback_without_session_timestamp(self):
        orig_cwd = os.getcwd()
        with tempfile.TemporaryDirectory() as tmpdir:
            os.chdir(tmpdir)
            try:
                div = object.__new__(_FakeDiverter)
                div.nbis = {}
                div.logger = logging.getLogger('TestReportTimestamp')
                with mock.patch(
                    'fakenet.diverters.diverterbase.time.strftime',
                    return_value='20261219_101112',
                ):
                    div.generate_html_report()
                self.assertTrue(os.path.exists('report_20261219_101112.html'))
            finally:
                os.chdir(orig_cwd)


if __name__ == '__main__':
    unittest.main()
