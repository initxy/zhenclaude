"""Stdlib HTTP client for hostile endpoints.

One connection per request, a response size cap, an overall time limit, no
redirects, per-chunk arrival times, and an optional guard that refuses
non-public addresses. The guard resolves the name once and connects to the
address it checked, so a DNS answer cannot change between check and use.
"""

import base64
import http.client
import ipaddress
import socket
import ssl
import time
import urllib.request
from dataclasses import dataclass, field
from urllib.parse import unquote, urlsplit


class ResponseTooLarge(OSError):
    pass


class BlockedAddress(OSError):
    pass


@dataclass
class Response:
    status: int
    headers: dict[str, str]
    body: bytes
    ttfb_ms: int = 0
    total_ms: int = 0
    # (milliseconds since the request was sent, bytes received so far)
    chunks: list[tuple[int, int]] = field(default_factory=list)
    truncated: bool = False  # the connection dropped before the body ended

    def text(self) -> str:
        return self.body.decode("utf-8", "replace")


@dataclass(frozen=True)
class Proxy:
    host: str
    port: int
    authorization: str | None = None


def proxy_from_url(raw: str | None) -> Proxy | None:
    if not raw:
        return None
    parts = urlsplit(raw if "://" in raw else "http://" + raw)
    if not parts.hostname or not parts.port:
        raise ValueError("proxy must be host:port")
    authorization = None
    if parts.username is not None:
        pair = f"{unquote(parts.username)}:{unquote(parts.password or '')}"
        authorization = "Basic " + base64.b64encode(pair.encode()).decode()
    return Proxy(parts.hostname, parts.port, authorization)


def proxy_for(host: str) -> Proxy | None:
    """The environment's HTTPS proxy for a host, honouring NO_PROXY."""
    if urllib.request.proxy_bypass_environment(host):
        return None
    return proxy_from_url(urllib.request.getproxies_environment().get("https"))


NAT64 = ipaddress.ip_network("64:ff9b::/96")


def is_public(address: str) -> bool:
    ip = ipaddress.ip_address(address.split("%", 1)[0])
    if ip.version == 6:
        embedded = ip.ipv4_mapped or ip.sixtofour
        if embedded is None and ip in NAT64:
            embedded = ipaddress.ip_address(int(ip) & 0xFFFFFFFF)
        if embedded is not None:
            return is_public(str(embedded))
    return ip.is_global and not ip.is_multicast and not ip.is_reserved


def resolve_public(host: str, port: int) -> str:
    """Resolve once and return an address to connect to. Every answer has to
    be public: a name that mixes public and private records is refused."""
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    addresses = [info[4][0] for info in infos]
    if not addresses or not all(is_public(a) for a in addresses):
        raise BlockedAddress("接口地址指向内网、本机或保留网段")
    return addresses[0]


class _Connection(http.client.HTTPConnection):
    """HTTP or HTTPS connection to a possibly pinned address."""

    def __init__(self, host: str, port: int, *, tls: bool, address: str,
                 proxy: Proxy | None, timeout: float):
        if proxy:
            super().__init__(proxy.host, proxy.port, timeout=timeout)
            headers = {"Proxy-Authorization": proxy.authorization} if proxy.authorization else {}
            self.set_tunnel(address, port, headers=headers)
        else:
            super().__init__(address, port, timeout=timeout)
        self._server_name = host
        self._tls = tls

    def connect(self):
        super().connect()
        if self._tls:
            context = ssl.create_default_context()
            self.sock = context.wrap_socket(self.sock, server_hostname=self._server_name)


class HTTPClient:
    def __init__(self, base_url: str, *, proxy: Proxy | None = None, timeout: float = 120.0,
                 max_bytes: int = 4 * 1024 * 1024, block_private: bool = False,
                 connector=None, clock=time.monotonic):
        parts = urlsplit(base_url)
        self._tls = parts.scheme == "https"
        self._host = parts.hostname or ""
        self._port = parts.port or (443 if self._tls else 80)
        self._netloc = parts.netloc
        self._prefix = parts.path.rstrip("/")
        self._proxy = proxy if self._tls else None
        self._timeout = timeout
        self._max_bytes = max_bytes
        self._block_private = block_private
        self._connector = connector or self._connect
        self._clock = clock

    @property
    def netloc(self) -> str:
        return self._netloc

    def path(self, path: str) -> str:
        return self._prefix + path

    def _connect(self):
        address = resolve_public(self._host, self._port) if self._block_private else self._host
        connection = _Connection(self._host, self._port, tls=self._tls, address=address,
                                 proxy=self._proxy, timeout=self._timeout)
        connection.connect()
        return connection

    def post(self, path: str, headers: dict[str, str], body: bytes,
             max_seconds: float | None = None) -> Response:
        """POST and read the whole reply. A 3xx is returned, never followed:
        a redirect is evidence itself."""
        limit = min(self._timeout * 2, max_seconds if max_seconds is not None else self._timeout * 2)
        connection = self._connector()
        try:
            started = self._clock()

            def elapsed_ms() -> int:
                return int((self._clock() - started) * 1000)

            connection.request("POST", self.path(path), body=body,
                               headers={"Host": self._netloc, **headers})
            response = connection.getresponse()
            ttfb = None
            received = bytearray()
            chunks: list[tuple[int, int]] = []
            truncated = False
            while True:
                try:
                    chunk = response.read1(65536)
                except (http.client.IncompleteRead, ConnectionResetError):
                    if not received:
                        raise
                    truncated = True
                    break
                if not chunk:
                    break
                received.extend(chunk)
                now = elapsed_ms()
                ttfb = now if ttfb is None else ttfb
                if len(chunks) < 5000:
                    chunks.append((now, len(received)))
                if len(received) > self._max_bytes:
                    raise ResponseTooLarge(f"响应超过 {self._max_bytes} 字节")
                if now > limit * 1000:
                    raise TimeoutError("读取响应超时")
            declared = response.getheader("content-length") or ""
            truncated = truncated or (declared.isdigit() and len(received) < int(declared))
            total = elapsed_ms()
            return Response(response.status, {k.lower(): v for k, v in response.getheaders()},
                            bytes(received), ttfb if ttfb is not None else total,
                            total, chunks, truncated)
        except http.client.HTTPException as exc:
            raise ConnectionError(f"响应不是合法的 HTTP：{type(exc).__name__}") from exc
        finally:
            connection.close()
