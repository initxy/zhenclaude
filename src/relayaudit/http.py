"""Stdlib HTTPS client: proxy tunnelling, one timeout, a response size cap
and no redirects. The connector is injectable so tests run without sockets."""

import http.client
import ssl
from dataclasses import dataclass
from urllib.parse import urlsplit


class ResponseTooLarge(RuntimeError):
    pass


@dataclass
class Response:
    status: int
    headers: dict[str, str]
    body: bytes

    def text(self) -> str:
        return self.body.decode("utf-8", "replace")


def proxy_from_env(https_proxy: str | None) -> tuple[str, int] | None:
    raw = https_proxy
    if raw is None:
        return None
    parts = urlsplit(raw if "://" in raw else "http://" + raw)
    if not parts.hostname or not parts.port:
        raise ValueError("proxy must be host:port")
    return parts.hostname, parts.port


class HTTPClient:
    def __init__(self, host: str, proxy: tuple[str, int] | None = None,
                 timeout: float = 60.0, max_bytes: int = 10 * 1024 * 1024,
                 connector=None):
        self._host = host
        self._proxy = proxy
        self._timeout = timeout
        self._max_bytes = max_bytes
        self._connector = connector or self._default_connector
        self._conn = None

    def _default_connector(self):
        if self._proxy:
            conn = http.client.HTTPSConnection(self._proxy[0], self._proxy[1], timeout=self._timeout,
                                               context=ssl.create_default_context())
            conn.set_tunnel(self._host, 443)
            return conn
        return http.client.HTTPSConnection(self._host, 443, timeout=self._timeout,
                                           context=ssl.create_default_context())

    def _connect(self):
        if self._conn is None:
            self._conn = self._connector()
        return self._conn

    def close(self) -> None:
        if self._conn is not None:
            self._conn.close()
            self._conn = None

    def _read_capped(self, response) -> bytes:
        buf = bytearray()
        while True:
            chunk = response.read1(65536)
            if not chunk:
                return bytes(buf)
            buf.extend(chunk)
            if len(buf) > self._max_bytes:
                raise ResponseTooLarge(f"response exceeds {self._max_bytes} bytes")

    def post(self, path: str, headers: dict[str, str], body: bytes) -> Response:
        try:
            conn = self._connect()
            conn.request("POST", path, body=body, headers=headers)
            response = conn.getresponse()
            raw = self._read_capped(response)
        except Exception:
            self.close()
            raise
        # 3xx is returned, never followed: a redirect is evidence itself.
        return Response(response.status, {k.lower(): v for k, v in response.getheaders()}, raw)

    def post_stream(self, path: str, headers: dict[str, str], body: bytes):
        try:
            conn = self._connect()
            conn.request("POST", path, body=body, headers=headers)
            response = conn.getresponse()
        except Exception:
            self.close()
            raise
        headers_lc = {k.lower(): v for k, v in response.getheaders()}

        def chunks():
            try:
                total = 0
                while True:
                    chunk = response.read1(65536)
                    if not chunk:
                        return
                    total += len(chunk)
                    if total > self._max_bytes:
                        raise ResponseTooLarge(f"stream exceeds {self._max_bytes} bytes")
                    yield chunk
            finally:
                self.close()

        return response.status, headers_lc, chunks()
