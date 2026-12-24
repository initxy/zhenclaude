"""The network layer against real loopback sockets and faked DNS."""

import json
import socket
import threading
import unittest
from unittest import mock

from relayaudit import http, sim
from relayaudit.config import build
from relayaudit.http import BlockedAddress, HTTPClient, ResponseTooLarge, is_public, resolve_public
from relayaudit.runner import run_audit


def raw_server(payload: bytes):
    """Answers one connection with fixed bytes, then hangs up."""
    listener = socket.create_server(("127.0.0.1", 0))

    def run():
        connection, _ = listener.accept()
        with connection:
            connection.recv(65536)
            connection.sendall(payload)
        listener.close()
    threading.Thread(target=run, daemon=True).start()
    return f"http://127.0.0.1:{listener.getsockname()[1]}"


class AddressGuard(unittest.TestCase):
    def test_non_public_addresses(self):
        for address in ("127.0.0.1", "10.1.2.3", "172.16.0.1", "192.168.1.1", "169.254.169.254", "0.0.0.0",
                        "100.64.0.1", "198.18.0.1", "224.0.0.1", "255.255.255.255", "::1", "::", "fe80::1%eth0",
                        "fd00::1", "::ffff:127.0.0.1", "::ffff:169.254.169.254", "64:ff9b::7f00:1",
                        "2002:7f00:1::"):
            with self.subTest(address=address):
                self.assertFalse(is_public(address))
        for address in ("1.1.1.1", "2606:4700::1111", "::ffff:1.1.1.1"):
            with self.subTest(address=address):
                self.assertTrue(is_public(address))

    def answers(self, *addresses):
        return mock.patch.object(http.socket, "getaddrinfo",
                                 return_value=[(0, 0, 0, "", (a, 443)) for a in addresses])

    def test_one_private_record_refuses_the_name(self):
        with self.answers("1.1.1.1", "10.0.0.1"), self.assertRaises(BlockedAddress):
            resolve_public("mixed.example", 443)

    def test_connects_to_the_address_it_checked(self):
        with self.answers("1.1.1.1") as lookup, \
                mock.patch.object(http.socket, "create_connection", side_effect=OSError("stop")) as connect:
            client = HTTPClient("https://relay.example", block_private=True)
            with self.assertRaises(OSError):
                client.post("/v1/messages", {}, b"{}")
        self.assertEqual(lookup.call_count, 1)
        self.assertEqual(connect.call_args.args[0], ("1.1.1.1", 443))

    def test_a_blocked_address_is_not_retried(self):
        waits = []
        report = run_audit(build("https://10.0.0.8", "sk-test-0123456789", block_private=True), sleep=waits.append)
        self.assertEqual(report["aborted"]["code"], "blocked")
        self.assertEqual((len(report["exchanges"]), waits), (1, []))

    def test_numeric_loopback_spellings(self):
        for host in ("127.0.0.1", "127.1", "2130706433", "0x7f000001", "localhost"):
            with self.subTest(host=host), self.assertRaises(OSError):
                HTTPClient(f"https://{host}", block_private=True).post("/v1/messages", {}, b"{}")


class Transport(unittest.TestCase):
    def test_streams_from_the_simulator_with_chunk_times(self):
        server = sim.serve(sim.SimUpstream(), 0)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        client = HTTPClient(f"http://127.0.0.1:{server.server_port}/")
        body = {"model": "claude-opus-5-6", "max_tokens": 16, "stream": True,
                "messages": [{"role": "user", "content": "hi"}]}
        response = client.post("/v1/messages", {}, json.dumps(body).encode())
        self.assertEqual(response.status, 200)
        self.assertIn("message_stop", response.text())
        self.assertGreater(len(response.chunks), 1)

    def test_redirects_are_not_followed(self):
        url = raw_server(b"HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:1/\r\nContent-Length: 0\r\n\r\n")
        self.assertEqual(HTTPClient(url).post("/v1/messages", {}, b"{}").status, 302)

    def test_size_cap(self):
        url = raw_server(b"HTTP/1.1 200 OK\r\nContent-Length: 5000\r\n\r\n" + b"x" * 5000)
        with self.assertRaises(ResponseTooLarge):
            HTTPClient(url, max_bytes=1000).post("/v1/messages", {}, b"{}")

    def test_a_dropped_stream_keeps_what_arrived(self):
        url = raw_server(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\npartial")
        response = HTTPClient(url).post("/v1/messages", {}, b"{}")
        self.assertEqual((response.body, response.truncated), (b"partial", True))

    def test_garbage_is_a_connection_error(self):
        with self.assertRaises(OSError):
            HTTPClient(raw_server(b"not http at all\r\n\r\n")).post("/v1/messages", {}, b"{}")


if __name__ == "__main__":
    unittest.main()
