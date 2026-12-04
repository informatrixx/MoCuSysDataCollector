"""Loopback-only SMTP submission using a disposable TLS certificate."""
import base64
import shutil
import socket
import ssl
import subprocess
import tempfile
import threading
import unittest
from pathlib import Path

from mocu_sysdata.fleet_transport import submit
from mocu_sysdata.mail import SUBJECT

HAS_CLIENT = shutil.which("msmtp") is not None and shutil.which("openssl") is not None


@unittest.skipUnless(HAS_CLIENT, "msmtp and openssl are required for loopback SMTP")
class SmtpIntegrationTests(unittest.TestCase):
    def test_authenticates_and_submits_with_verified_tls(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            cert, key = path / "fixture.crt", path / "fixture.key"
            subprocess.run(
                ["/usr/bin/openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                 "-subj", "/CN=localhost", "-addext", "subjectAltName=IP:127.0.0.1",
                 "-keyout", str(key), "-out", str(cert)],
                capture_output=True, check=True, timeout=10,
            )
            server_tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            server_tls.load_cert_chain(cert, key)
            listener = socket.create_server(("127.0.0.1", 0))
            listener.settimeout(8)
            port = listener.getsockname()[1]
            sender, recipient = "fixture@example.invalid", "recipient@example.invalid"
            fixture_password = "synthetic-smtp-fixture"
            profile = path / "test.conf"
            profile.write_text(
                f"account collector\nhost 127.0.0.1\nport {port}\n"
                f"from {sender}\nauth plain\nuser {sender}\npassword {fixture_password}\n"
                f"tls on\ntls_starttls off\ntls_trust_file {cert}\n"
            )
            profile.chmod(0o600)
            mime = (
                f"From: {sender}\r\nTo: {recipient}\r\n"
                f"Subject: {SUBJECT}fixture\r\n\r\nencrypted-test-body\r\n"
            ).encode("ascii")
            result = {}

            def serve():
                try:
                    sock, _ = listener.accept()
                    with sock, server_tls.wrap_socket(sock, server_side=True) as tls:
                        tls.settimeout(8)
                        with tls.makefile("rwb") as stream:
                            def respond(line):
                                stream.write(line + b"\r\n")
                                stream.flush()

                            respond(b"220 localhost fixture")
                            if not stream.readline(4096).startswith(b"EHLO localhost"):
                                return
                            respond(b"250-localhost")
                            respond(b"250 AUTH PLAIN")
                            auth = stream.readline(4096).split()
                            if len(auth) < 3 or auth[:2] != [b"AUTH", b"PLAIN"]:
                                return
                            result["auth"] = base64.b64decode(auth[2]).split(b"\0")[1:] == [
                                sender.encode(), fixture_password.encode(),
                            ]
                            respond(b"235 authenticated")
                            result["sender"] = stream.readline(4096).upper().startswith(
                                f"MAIL FROM:<{sender}>".upper().encode()
                            )
                            respond(b"250 ok")
                            result["recipient"] = stream.readline(4096).upper().startswith(
                                f"RCPT TO:<{recipient}>".upper().encode()
                            )
                            respond(b"250 ok")
                            if stream.readline(4096).strip().upper() != b"DATA":
                                return
                            respond(b"354 end with dot")
                            payload = bytearray()
                            while len(payload) < 16384:
                                line = stream.readline(4096)
                                if line in (b"", b".\r\n"):
                                    break
                                payload.extend(line)
                            result["message"] = mime in payload
                            respond(b"250 queued")
                            stream.readline(4096)
                            respond(b"221 bye")
                except (OSError, ValueError):
                    result["server_failed"] = True

            with listener:
                thread = threading.Thread(target=serve, daemon=True)
                thread.start()
                self.assertTrue(submit(mime, {"smtp_file": str(profile), "recipient": recipient}))
                thread.join(10)
                self.assertFalse(thread.is_alive())
                self.assertEqual(result, {"auth": True, "sender": True, "recipient": True, "message": True})
