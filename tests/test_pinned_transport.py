
import datetime
import ssl
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
import requests
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from backend.app.services.pinned_transport import PinnedIPAdapter


HOSTNAME = "pinned-test.invalid"


def create_key():
    return rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
    )


def write_private_key(key, path):
    path.write_bytes(
        key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )


def write_certificate(certificate, path):
    path.write_bytes(
        certificate.public_bytes(serialization.Encoding.PEM)
    )


def create_ca(directory):
    """Create a local test CA with the required identifier extensions."""

    key = create_key()
    name = x509.Name([
        x509.NameAttribute(
            NameOID.COMMON_NAME,
            "Pinned Transport Test CA",
        ),
    ])

    now = datetime.datetime.now(datetime.timezone.utc)

    certificate = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=1))
        .not_valid_after(now + datetime.timedelta(days=2))
        .add_extension(
            x509.BasicConstraints(ca=True, path_length=1),
            critical=True,
        )
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(
                key.public_key()
            ),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )

    certificate_path = directory / f"test-ca-{certificate.serial_number}.pem"
    write_certificate(certificate, certificate_path)

    return key, certificate, certificate_path


def create_signed_certificate(
    directory,
    ca_key,
    ca_certificate,
    hostname,
    filename_prefix,
    client=False,
):
    """Create a server or client certificate signed by the test CA."""

    key = create_key()

    subject = x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, hostname),
    ])

    now = datetime.datetime.now(datetime.timezone.utc)

    usage = (
        ExtendedKeyUsageOID.CLIENT_AUTH
        if client
        else ExtendedKeyUsageOID.SERVER_AUTH
    )

    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(ca_certificate.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=1))
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(
            x509.BasicConstraints(ca=False, path_length=None),
            critical=True,
        )
        .add_extension(
            x509.ExtendedKeyUsage([usage]),
            critical=False,
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(
                ca_key.public_key()
            ),
            critical=False,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(
                key.public_key()
            ),
            critical=False,
        )
    )

    if not client:
        builder = builder.add_extension(
            x509.SubjectAlternativeName([
                x509.DNSName(hostname),
            ]),
            critical=False,
        )

    certificate = builder.sign(ca_key, hashes.SHA256())

    certificate_path = directory / f"{filename_prefix}-cert.pem"
    private_key_path = directory / f"{filename_prefix}-key.pem"

    write_certificate(certificate, certificate_path)
    write_private_key(key, private_key_path)

    return certificate_path, private_key_path


def create_test_certificate(directory, hostname):
    """Create a self-signed certificate for the original TLS tests."""

    private_key = create_key()

    subject = issuer = x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, hostname),
    ])

    now = datetime.datetime.now(datetime.timezone.utc)

    certificate = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(private_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=1))
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(
            x509.SubjectAlternativeName([
                x509.DNSName(hostname),
            ]),
            critical=False,
        )
        .add_extension(
            x509.BasicConstraints(ca=True, path_length=None),
            critical=True,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(
                private_key.public_key()
            ),
            critical=False,
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(
                private_key.public_key()
            ),
            critical=False,
        )
        .sign(private_key, hashes.SHA256())
    )

    certificate_path = directory / "server-cert.pem"
    private_key_path = directory / "server-key.pem"

    write_certificate(certificate, certificate_path)
    write_private_key(private_key, private_key_path)

    return certificate_path, private_key_path


class LocalHTTPHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        body = self.headers.get("Host", "").encode("utf-8")

        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format, *args):
        pass


def start_http_server():
    server = ThreadingHTTPServer(
        ("127.0.0.1", 0),
        LocalHTTPHandler,
    )

    thread = threading.Thread(
        target=server.serve_forever,
        daemon=True,
    )
    thread.start()

    return server, thread


def start_https_server(
    certificate_path,
    private_key_path,
    require_client_certificate=False,
    client_ca_path=None,
):
    received_sni = []
    received_client_certificates = []

    class HTTPSHandler(BaseHTTPRequestHandler):
        def do_GET(self):
            certificate = self.connection.getpeercert()
            received_client_certificates.append(certificate)

            body = self.headers.get("Host", "").encode("utf-8")

            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format, *args):
            pass

    server = ThreadingHTTPServer(
        ("127.0.0.1", 0),
        HTTPSHandler,
    )

    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(
        certfile=str(certificate_path),
        keyfile=str(private_key_path),
    )

    if require_client_certificate:
        if not client_ca_path:
            raise ValueError("Client CA certificate is required")

        context.load_verify_locations(cafile=str(client_ca_path))
        context.verify_mode = ssl.CERT_REQUIRED

    def record_sni(sock, server_name, ssl_context):
        received_sni.append(server_name)

    context.set_servername_callback(record_sni)

    server.socket = context.wrap_socket(
        server.socket,
        server_side=True,
    )

    thread = threading.Thread(
        target=server.serve_forever,
        daemon=True,
    )
    thread.start()

    return (
        server,
        thread,
        received_sni,
        received_client_certificates,
    )


def stop_server(server, thread):
    server.shutdown()
    server.server_close()
    thread.join(timeout=3)


def create_session():
    session = requests.Session()
    session.trust_env = False
    return session


def test_adapter_connects_to_pinned_ip_without_resolving_hostname():
    server, thread = start_http_server()
    session = create_session()

    try:
        port = server.server_address[1]
        adapter = PinnedIPAdapter("127.0.0.1")

        session.mount(f"http://{HOSTNAME}:{port}/", adapter)

        response = session.get(
            f"http://{HOSTNAME}:{port}/probe",
            timeout=3,
        )

        assert response.status_code == 200
        assert response.text == f"{HOSTNAME}:{port}"

    finally:
        session.close()
        stop_server(server, thread)


def test_https_uses_pinned_ip_and_preserves_hostname_verification(tmp_path):
    certificate_path, private_key_path = create_test_certificate(
        tmp_path,
        HOSTNAME,
    )

    server, thread, received_sni, _ = start_https_server(
        certificate_path,
        private_key_path,
    )

    session = create_session()

    try:
        port = server.server_address[1]
        adapter = PinnedIPAdapter("127.0.0.1")

        session.mount(f"https://{HOSTNAME}:{port}/", adapter)

        response = session.get(
            f"https://{HOSTNAME}:{port}/probe",
            verify=str(certificate_path),
            timeout=3,
        )

        assert response.status_code == 200
        assert response.text == f"{HOSTNAME}:{port}"
        assert received_sni == [HOSTNAME]

    finally:
        session.close()
        stop_server(server, thread)


def test_https_rejects_certificate_for_different_hostname(tmp_path):
    certificate_path, private_key_path = create_test_certificate(
        tmp_path,
        "different-test.invalid",
    )

    server, thread, _, _ = start_https_server(
        certificate_path,
        private_key_path,
    )

    session = create_session()

    try:
        port = server.server_address[1]
        adapter = PinnedIPAdapter("127.0.0.1")

        session.mount(f"https://{HOSTNAME}:{port}/", adapter)

        with pytest.raises(requests.exceptions.SSLError):
            session.get(
                f"https://{HOSTNAME}:{port}/probe",
                verify=str(certificate_path),
                timeout=3,
            )

    finally:
        session.close()
        stop_server(server, thread)


def test_https_supports_custom_ca_bundle(tmp_path):
    ca_key, ca_certificate, ca_path = create_ca(tmp_path)

    server_certificate, server_key = create_signed_certificate(
        tmp_path,
        ca_key,
        ca_certificate,
        HOSTNAME,
        "trusted-server",
    )

    server, thread, received_sni, _ = start_https_server(
        server_certificate,
        server_key,
    )

    session = create_session()

    try:
        port = server.server_address[1]
        adapter = PinnedIPAdapter("127.0.0.1")

        session.mount(f"https://{HOSTNAME}:{port}/", adapter)

        response = session.get(
            f"https://{HOSTNAME}:{port}/probe",
            verify=str(ca_path),
            timeout=3,
        )

        assert response.status_code == 200
        assert received_sni == [HOSTNAME]

    finally:
        session.close()
        stop_server(server, thread)


def test_https_rejects_certificate_from_untrusted_ca(tmp_path):
    _, trusted_ca, trusted_ca_path = create_ca(tmp_path)
    other_key, other_ca, _ = create_ca(tmp_path)

    server_certificate, server_key = create_signed_certificate(
        tmp_path,
        other_key,
        other_ca,
        HOSTNAME,
        "untrusted-server",
    )

    server, thread, _, _ = start_https_server(
        server_certificate,
        server_key,
    )

    session = create_session()

    try:
        port = server.server_address[1]
        adapter = PinnedIPAdapter("127.0.0.1")

        session.mount(f"https://{HOSTNAME}:{port}/", adapter)

        with pytest.raises(requests.exceptions.SSLError):
            session.get(
                f"https://{HOSTNAME}:{port}/probe",
                verify=str(trusted_ca_path),
                timeout=3,
            )

    finally:
        session.close()
        stop_server(server, thread)


def test_https_supports_client_certificate_authentication(tmp_path):
    ca_key, ca_certificate, ca_path = create_ca(tmp_path)

    server_certificate, server_key = create_signed_certificate(
        tmp_path,
        ca_key,
        ca_certificate,
        HOSTNAME,
        "mtls-server",
    )

    client_certificate, client_key = create_signed_certificate(
        tmp_path,
        ca_key,
        ca_certificate,
        "pinned-transport-test-client",
        "mtls-client",
        client=True,
    )

    (
        server,
        thread,
        received_sni,
        received_client_certificates,
    ) = start_https_server(
        server_certificate,
        server_key,
        require_client_certificate=True,
        client_ca_path=ca_path,
    )

    session = create_session()

    try:
        port = server.server_address[1]
        adapter = PinnedIPAdapter("127.0.0.1")

        session.mount(f"https://{HOSTNAME}:{port}/", adapter)

        response = session.get(
            f"https://{HOSTNAME}:{port}/probe",
            verify=str(ca_path),
            cert=(str(client_certificate), str(client_key)),
            timeout=3,
        )

        assert response.status_code == 200
        assert received_sni == [HOSTNAME]
        assert received_client_certificates
        assert received_client_certificates[0]
        assert received_client_certificates[0]["subject"]

    finally:
        session.close()
        stop_server(server, thread)
