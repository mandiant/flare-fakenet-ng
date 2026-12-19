# Copyright 2026 Google LLC

"""Unit tests for SSLContext socket wrapping in SMTP/POP/Raw listeners (#243)."""

import datetime
import logging
import os
import socket
import ssl
import sys
import tempfile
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

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from fakenet.listeners import ListenerBase, POPListener, RawListener, SMTPListener


def _write_self_signed_cert(directory):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'localhost')])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=1))
        .not_valid_after(now + datetime.timedelta(days=1))
        .sign(key, hashes.SHA256())
    )
    cert_path = os.path.join(directory, 'cert.pem')
    key_path = os.path.join(directory, 'key.pem')
    with open(cert_path, 'wb') as f:
        f.write(cert.public_bytes(serialization.Encoding.PEM))
    with open(key_path, 'wb') as f:
        f.write(
            key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.TraditionalOpenSSL,
                encryption_algorithm=serialization.NoEncryption(),
            )
        )
    return cert_path, key_path


class TestSSLWrapSocket(unittest.TestCase):

    def test_wrap_ssl_socket_loopback_handshake(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            cert_path, key_path = _write_self_signed_cert(tmpdir)
            raw_srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            raw_srv.bind(('127.0.0.1', 0))
            raw_srv.listen(1)
            port = raw_srv.getsockname()[1]
            tls_srv = ListenerBase.wrap_ssl_socket(raw_srv, cert_path, key_path)

            received = []

            def _serve_once():
                try:
                    conn, _ = tls_srv.accept()
                    with conn:
                        received.append(conn.recv(64))
                        conn.sendall(b'ok')
                finally:
                    tls_srv.close()

            t = threading.Thread(target=_serve_once, daemon=True)
            t.start()

            client_ctx = ssl.create_default_context()
            client_ctx.check_hostname = False
            client_ctx.verify_mode = ssl.CERT_NONE
            with socket.create_connection(('127.0.0.1', port), timeout=3) as sock:
                with client_ctx.wrap_socket(sock, server_hostname='localhost') as tls_cli:
                    tls_cli.sendall(b'ping')
                    reply = tls_cli.recv(64)

            t.join(timeout=3)
            self.assertEqual(received, [b'ping'])
            self.assertEqual(reply, b'ok')

    def test_listeners_start_with_ssl_from_unrelated_cwd(self):
        # Proves SMTPListener/POPListener/RawListener use resolved cert/key paths
        # and do not call removed ssl.wrap_socket().
        orig_cwd = os.getcwd()
        with tempfile.TemporaryDirectory() as tmpdir:
            os.chdir(tmpdir)
            try:
                cases = [
                    (SMTPListener.SMTPListener, {'ipaddr': '127.0.0.1', 'port': 0, 'protocol': 'TCP', 'usessl': 'Yes'}),
                    (POPListener.POPListener, {'ipaddr': '127.0.0.1', 'port': 0, 'protocol': 'TCP', 'usessl': 'Yes'}),
                    (RawListener.RawListener, {'ipaddr': '127.0.0.1', 'port': 0, 'protocol': 'TCP', 'usessl': 'Yes'}),
                ]
                for cls, cfg in cases:
                    with self.subTest(listener=cls.__name__):
                        listener = cls(cfg, logging_level=logging.CRITICAL)
                        listener.start()
                        try:
                            self.assertIsInstance(listener.server.socket, ssl.SSLSocket)
                        finally:
                            listener.stop()
            finally:
                os.chdir(orig_cwd)


if __name__ == '__main__':
    unittest.main()
