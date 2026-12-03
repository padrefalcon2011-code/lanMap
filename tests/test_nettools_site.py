"""Инструмент site («почему не открывается сайт»): probe.web_get, разбор ввода, суждения, run — без сети."""
import contextlib
import copy
import socket
import ssl
import unittest
from unittest import mock

from lanmap import nettools, probe
from lanmap.nettools import site, wincert
from lanmap.util import UserError

IP = "192.0.2.10"
PUBLIC = "203.0.113.5"
NAME = "example.com"


class Clock:
    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t

    def sleep(self, sec):
        self.t += sec


def make_ctx(**kw):
    clock = Clock()
    ctx = nettools.Context(clock=clock, sleep=clock.sleep, guard=probe.Guard(clock=clock), **kw)
    return ctx, clock


class NoNetwork(unittest.TestCase):
    """Любая попытка открыть настоящий сокет или спросить настоящий резолвер — провал теста."""

    def setUp(self):
        def boom(*a, **k):
            raise AssertionError("тест полез в настоящую сеть")
        for target in ("socket.socket", "socket.getaddrinfo", "lanmap.probe._echo2"):
            p = mock.patch(target, boom)
            p.start()
            self.addCleanup(p.stop)


# --- подменные сокеты ------------------------------------------------------------------------------

class FakeSock:
    def __init__(self, connect=None, send=None, recvs=()):
        self.connect_exc, self.send_exc = connect, send
        self.recvs = list(recvs)
        self.sent, self.timeouts = [], []
        self.closed = 0
        self.recv_calls = 0
        self.addr = None

    def settimeout(self, t):
        self.timeouts.append(t)

    def connect(self, addr):
        self.addr = addr
        if self.connect_exc:
            raise self.connect_exc

    def sendall(self, data):
        if self.send_exc:
            raise self.send_exc
        self.sent.append(data)

    def recv(self, n):
        self.recv_calls += 1
        if not self.recvs:
            raise AssertionError("лишний recv: тело не должно читаться")
        item = self.recvs.pop(0)
        if isinstance(item, BaseException):
            raise item
        return item

    def close(self):
        self.closed += 1


class FakeTLS(FakeSock):
    def __init__(self, cert=None, der=b"DER", chain=None, version="TLSv1.3", **kw):
        super().__init__(**kw)
        self.cert, self.der, self.chain, self.ver = cert, der, chain, version

    def version(self):
        return self.ver

    def getpeercert(self, binary_form=False):
        return self.der if binary_form else self.cert

    def get_unverified_chain(self):
        if isinstance(self.chain, BaseException):
            raise self.chain
        return self.chain


CERT = {"subject": ((("commonName", "example.com"),),), "issuer": ((("organizationName", "Example CA"),),),
        "notAfter": "Jan  1 00:00:00 2099 GMT", "subjectAltName": (("DNS", "example.com"),)}
EXPIRED = dict(CERT, notAfter="Jan  1 00:00:00 2020 GMT")
HEAD_200 = b"HTTP/1.1 200 OK\r\nServer: nginx\r\nContent-Type: text/html\r\n\r\n"
EXPECTED_REQUEST = ("GET {path} HTTP/1.1\r\nHost: example.com\r\nUser-Agent: LanMap (site check)\r\n"
                    "Accept: */*\r\nConnection: close\r\n\r\n")


def get(port, sock, *, tls=None, path="/", host=NAME, ip=IP, wrap_calls=None, **kw):
    """probe.web_get на подменных сокетах; tls — FakeTLS или исключение для tls_wrap."""
    def wrap(s, hostname, verify):
        if wrap_calls is not None:
            wrap_calls.append((s, hostname, verify))
        if isinstance(tls, BaseException):
            raise tls
        return tls
    kw.setdefault("guard", probe.Guard(clock=Clock()))
    return probe.web_get(ip, port, host, "tool", path, sock_factory=lambda fam, kind: sock,
                         tls_wrap=wrap if port == 443 else None, **kw)


def cert_error(code, message):
    exc = ssl.SSLCertVerificationError(1, "[SSL: CERTIFICATE_VERIFY_FAILED] " + message)
    exc.verify_code = code
    exc.verify_message = message
    return exc


# --- probe.web_get: отказы сторожа -----------------------------------------------------------------

class WebGetDeniedTest(NoNetwork):
    def call(self, **kw):
        args = dict(ip=IP, port=80, host=NAME, reason="tool")
        args.update(kw)
        sock = FakeSock()
        with self.assertRaises(probe.Denied):
            probe.web_get(args.pop("ip"), args.pop("port"), args.pop("host"), args.pop("reason"),
                          guard=probe.Guard(clock=Clock()), sock_factory=lambda f, k: sock, **args)
        self.assertEqual(sock.closed, 0)
        self.assertIsNone(sock.addr)

    def test_reason(self):
        for reason in ("owner", "config", "anchor", "x", ""):
            with self.subTest(reason=reason):
                self.call(reason=reason)

    def test_port(self):
        for port in (8080, 22, 0, 81, 444):
            with self.subTest(port=port):
                self.call(port=port)

    def test_host(self):
        for host in ("bad host", "-x.example.com", "", "exa_mple.com", "a" * 64 + ".com", None):
            with self.subTest(host=host):
                self.call(host=host)

    def test_path(self):
        for path in ("a", "/a b", "/a\nb", "/a\r\nHost: evil", "/" + "a" * 512, "", None, "/ü"):
            with self.subTest(path=path):
                self.call(path=path)

    def test_path_limit_ok(self):
        sock = FakeSock(recvs=[HEAD_200])
        res = get(80, sock, path="/" + "a" * 511)
        self.assertTrue(res["ok"])

    def test_timeout(self):
        for t in (0.4, 0.0, -1, 15.1, 60):
            with self.subTest(timeout=t):
                self.call(timeout=t)

    def test_timeout_limits_ok(self):
        for t in (0.5, 15):
            with self.subTest(timeout=t):
                sock = FakeSock(recvs=[HEAD_200])
                self.assertTrue(get(80, sock, timeout=t)["ok"])
                self.assertEqual(sock.timeouts, [t])

    def test_host_may_be_the_ip(self):
        sock = FakeSock(recvs=[HEAD_200])
        res = get(80, sock, host=IP)
        self.assertTrue(res["ok"])
        self.assertIn(f"Host: {IP}\r\n".encode(), sock.sent[0])

    def test_service_ip_denied(self):
        for ip in ("127.0.0.1", "0.0.0.0", "224.0.0.1", "255.255.255.255", "example.com"):
            with self.subTest(ip=ip):
                with self.assertRaises(probe.Denied):
                    probe.web_get(ip, 80, NAME, "tool", guard=probe.Guard(clock=Clock()),
                                  sock_factory=lambda f, k: FakeSock())

    def test_guard_rate_per_ip(self):
        clock = Clock()
        guard = probe.Guard(clock=clock)
        first = get(80, FakeSock(recvs=[HEAD_200]), guard=guard)
        self.assertTrue(first["ok"])
        sock = FakeSock()
        with self.assertRaises(probe.Denied):
            get(80, sock, guard=guard)
        self.assertIsNone(sock.addr)
        clock.t += 0.5
        with self.assertRaises(probe.Denied):
            get(80, FakeSock(), guard=guard)
        clock.t += 0.6
        self.assertTrue(get(80, FakeSock(recvs=[HEAD_200]), guard=guard)["ok"])

    def test_other_ip_is_free(self):
        guard = probe.Guard(clock=Clock())
        get(80, FakeSock(recvs=[HEAD_200]), guard=guard)
        self.assertTrue(get(80, FakeSock(recvs=[HEAD_200]), guard=guard, ip="192.0.2.11")["ok"])

    def test_guard_records_target(self):
        guard = probe.Guard(clock=Clock())
        get(80, FakeSock(recvs=[HEAD_200]), guard=guard)
        self.assertEqual([(t["ip"], t["reason"]) for t in guard.targets()], [(IP, "tool")])


# --- probe.web_get: исходы -------------------------------------------------------------------------

class WebGetOutcomeTest(NoNetwork):
    def test_connect_refused(self):
        sock = FakeSock(connect=ConnectionRefusedError())
        res = get(80, sock)
        self.assertEqual((res["stage"], res["ok"], res["why"], res["tcp_ms"]), ("tcp", False, "refused", None))
        self.assertEqual(sock.closed, 1)
        self.assertEqual(sock.addr, (IP, 80))

    def test_connect_timeout(self):
        sock = FakeSock(connect=socket.timeout())
        res = get(443, sock)
        self.assertEqual((res["stage"], res["why"]), ("tcp", "timeout"))
        self.assertEqual(sock.closed, 1)

    def test_connect_unreachable(self):
        sock = FakeSock(connect=OSError(113, "no route"))
        res = get(80, sock)
        self.assertEqual(res["why"], "unreachable")
        self.assertEqual(sock.closed, 1)

    def test_connect_other_error(self):
        sock = FakeSock(connect=OSError(5, "boom"))
        self.assertEqual(get(80, sock)["why"], "error")
        self.assertEqual(sock.closed, 1)

    def test_tls_cert_error(self):
        sock = FakeSock()
        res = get(443, sock, tls=cert_error(10, "certificate has expired"))
        self.assertEqual((res["stage"], res["ok"], res["why"]), ("tls", False, "cert"))
        self.assertEqual(res["tls"], {"verified": False, "code": 10, "error": "certificate has expired"})
        self.assertIsNotNone(res["tcp_ms"])
        self.assertEqual(sock.closed, 1)

    def test_tls_handshake(self):
        exc = ssl.SSLError(1, "[SSL: HANDSHAKE_FAILURE] handshake failure")
        exc.reason = "HANDSHAKE_FAILURE"
        sock = FakeSock()
        res = get(443, sock, tls=exc)
        self.assertEqual((res["stage"], res["why"]), ("tls", "handshake"))
        self.assertIsNone(res["tls"]["verified"])
        self.assertEqual(res["tls"]["error"], "HANDSHAKE_FAILURE")
        self.assertEqual(sock.closed, 1)

    def test_tls_eof_is_reset(self):
        sock = FakeSock()
        res = get(443, sock, tls=ssl.SSLEOFError(8, "EOF occurred in violation of protocol"))
        self.assertEqual((res["stage"], res["why"]), ("tls", "reset"))
        self.assertEqual(sock.closed, 1)

    def test_tls_connection_reset(self):
        sock = FakeSock()
        res = get(443, sock, tls=ConnectionResetError())
        self.assertEqual((res["stage"], res["why"], res["tls"]), ("tls", "reset", None))
        self.assertEqual(sock.closed, 1)

    def test_tls_timeout(self):
        sock = FakeSock()
        res = get(443, sock, tls=socket.timeout())
        self.assertEqual(res["why"], "timeout")
        self.assertEqual(sock.closed, 1)

    def test_https_verified(self):
        sock = FakeSock()
        tls = FakeTLS(cert=CERT, recvs=[HEAD_200])
        calls = []
        res = get(443, sock, tls=tls, wrap_calls=calls)
        self.assertEqual(calls, [(sock, NAME, True)])      # SNI — имя сайта, проверка включена
        self.assertEqual((res["stage"], res["ok"], res["why"]), ("done", True, None))
        t = res["tls"]
        self.assertEqual((t["version"], t["verified"], t["error"]), ("TLSv1.3", True, None))
        self.assertEqual(t["cert"], CERT)
        self.assertIsNone(t["der"])
        self.assertIsNone(t["chain"])
        self.assertEqual(res["http"]["status"], 200)
        self.assertEqual((tls.closed, sock.closed), (1, 1))

    def test_https_unverified(self):
        sock = FakeSock()
        tls = FakeTLS(cert=CERT, der=b"leaf", chain=[b"leaf", b"inter"], recvs=[HEAD_200])
        calls = []
        res = get(443, sock, tls=tls, verify=False, wrap_calls=calls)
        self.assertEqual(calls[0][2], False)
        t = res["tls"]
        self.assertFalse(t["verified"])
        self.assertIsNone(t["cert"])
        self.assertEqual(t["der"], b"leaf")
        self.assertEqual(t["chain"], [b"leaf", b"inter"])
        self.assertEqual((tls.closed, sock.closed), (1, 1))

    def test_chain_fallbacks(self):
        self.assertEqual(probe._chain(FakeTLS(der=b"leaf", chain=ssl.SSLError("x"))), [b"leaf"])
        self.assertEqual(probe._chain(FakeTLS(der=b"leaf", chain=ValueError())), [b"leaf"])
        self.assertIsNone(probe._chain(FakeTLS(der=None, chain=ValueError())))
        self.assertIsNone(probe._chain(FakeTLS(chain=[])))
        self.assertIsNone(probe._chain(FakeTLS(chain=None)))
        self.assertEqual(probe._chain(FakeTLS(chain=[bytearray(b"ab")])), [b"ab"])

        class Old:           # Python без get_unverified_chain
            def getpeercert(self, binary_form=False):
                return b"der"
        self.assertEqual(probe._chain(Old()), [b"der"])

    def test_http_200(self):
        sock = FakeSock(recvs=[HEAD_200 + b"<html>body"])
        res = get(80, sock)
        self.assertEqual((res["stage"], res["ok"], res["why"]), ("done", True, None))
        self.assertIsNone(res["tls"])
        self.assertIsNotNone(res["tcp_ms"])
        h = res["http"]
        self.assertEqual((h["status"], h["reason"], h["server"], h["location"]), (200, "OK", "nginx", None))
        self.assertIn("ms", h)
        self.assertEqual(sock.closed, 1)

    def test_http_301_location(self):
        data = b"HTTP/1.1 301 Moved Permanently\r\nLocation: https://example.com/\r\nSERVER: cloudflare\r\n\r\n"
        res = get(80, FakeSock(recvs=[data]))
        h = res["http"]
        self.assertEqual((h["status"], h["location"], h["server"]), (301, "https://example.com/", "cloudflare"))

    def test_exact_request_https(self):
        sock = FakeSock()
        tls = FakeTLS(cert=CERT, recvs=[HEAD_200])
        get(443, sock, tls=tls, path="/a/b?x=1")
        self.assertEqual(tls.sent, [EXPECTED_REQUEST.format(path="/a/b?x=1").encode("ascii")])
        self.assertEqual(sock.sent, [])                  # сырой сокет после TLS не трогаем

    def test_exact_request_http(self):
        sock = FakeSock(recvs=[HEAD_200])
        get(80, sock)
        self.assertEqual(sock.sent, [EXPECTED_REQUEST.format(path="/").encode("ascii")])
        self.assertEqual(sock.sent[0],
                         b"GET / HTTP/1.1\r\nHost: example.com\r\nUser-Agent: LanMap (site check)\r\n"
                         b"Accept: */*\r\nConnection: close\r\n\r\n")

    def test_body_not_read(self):
        sock = FakeSock(recvs=[HEAD_200 + b"X" * 100])      # второй recv вызвал бы AssertionError
        get(80, sock)
        self.assertEqual(sock.recv_calls, 1)

    def test_head_in_two_chunks(self):
        sock = FakeSock(recvs=[b"HTTP/1.1 204 No Content\r\nServer: a", b"b\r\n\r\n"])
        res = get(80, sock)
        self.assertEqual(sock.recv_calls, 2)
        self.assertEqual((res["http"]["status"], res["http"]["server"]), (204, "ab"))

    def test_head_limit(self):
        chunks = [b"HTTP/1.1 200 OK\r\n"] + [b"X-A: " + b"a" * 4000 + b"\r\n"] * 10
        sock = FakeSock(recvs=chunks)
        get(80, sock)
        self.assertEqual(sock.recv_calls, 6)            # 16 КБ — предел: как перешагнули, больше не читаем
        self.assertEqual(len(sock.recvs), 5)

    def test_empty_response_is_reset(self):
        sock = FakeSock(recvs=[b""])
        res = get(80, sock)
        self.assertEqual((res["stage"], res["ok"], res["why"], res["http"]), ("http", False, "reset", None))
        self.assertEqual(sock.closed, 1)

    def test_garbage(self):
        sock = FakeSock(recvs=[b"\x16\x03\x01 garbage\r\n\r\n"])
        res = get(80, sock)
        self.assertEqual((res["stage"], res["why"]), ("http", "garbage"))
        self.assertEqual(sock.closed, 1)

    def test_garbage_without_end(self):
        res = get(80, FakeSock(recvs=[b"SSH-2.0-x\r\n", b""]))
        self.assertEqual(res["why"], "garbage")

    def test_reset_after_request(self):
        sock = FakeSock(recvs=[ConnectionResetError()])
        res = get(80, sock)
        self.assertEqual((res["stage"], res["why"]), ("http", "reset"))
        self.assertEqual(len(sock.sent), 1)
        self.assertEqual(sock.closed, 1)

    def test_reset_on_send(self):
        sock = FakeSock(send=ConnectionResetError())
        self.assertEqual(get(80, sock)["why"], "reset")
        self.assertEqual(sock.closed, 1)

    def test_recv_timeout(self):
        sock = FakeSock(recvs=[socket.timeout()])
        res = get(80, sock)
        self.assertEqual((res["stage"], res["why"]), ("http", "timeout"))

    def test_other_recv_error(self):
        self.assertEqual(get(80, FakeSock(recvs=[OSError(5, "x")]))["why"], "error")

    def test_https_reset_after_request(self):
        sock = FakeSock()
        tls = FakeTLS(cert=CERT, recvs=[ssl.SSLEOFError(8, "eof")])
        res = get(443, sock, tls=tls)
        self.assertEqual((res["stage"], res["why"]), ("http", "reset"))
        self.assertTrue(res["tls"]["verified"])           # шифрование прошло, оборвалось на запросе
        self.assertEqual((tls.closed, sock.closed), (1, 1))

    def test_reset_after_partial_status_line_still_ok(self):
        sock = FakeSock(recvs=[b"HTTP/1.1 200 OK\r\nServer: x\r\n", ConnectionResetError()])
        res = get(80, sock)
        self.assertTrue(res["ok"])
        self.assertEqual(res["http"]["status"], 200)

    def test_exception_in_getpeercert_still_closes(self):
        sock = FakeSock()
        tls = FakeTLS(recvs=[HEAD_200])
        tls.version = mock.Mock(side_effect=RuntimeError("x"))
        with self.assertRaises(RuntimeError):
            get(443, sock, tls=tls)
        self.assertEqual((tls.closed, sock.closed), (1, 1))

    def test_no_socket_without_denied(self):
        sock = FakeSock()
        with self.assertRaises(probe.Denied):
            get(80, sock, path="x")
        self.assertEqual(sock.closed, 0)


# --- parse_head ------------------------------------------------------------------------------------

class ParseHeadTest(unittest.TestCase):
    def test_basic(self):
        h = probe.parse_head(b"HTTP/1.1 404 Not Found\r\nContent-Type: text/html\r\nX-Y:  z \r\n\r\nbody")
        self.assertEqual((h["status"], h["reason"]), (404, "Not Found"))
        self.assertEqual(h["headers"], {"content-type": "text/html", "x-y": "z"})

    def test_no_reason_and_versions(self):
        self.assertEqual(probe.parse_head(b"HTTP/1.1 204\r\n\r\n")["reason"], "")
        self.assertEqual(probe.parse_head(b"HTTP/2 200\r\n\r\n")["status"], 200)
        self.assertEqual(probe.parse_head(b"HTTP/1.0 301 Moved\r\n\r\n")["status"], 301)

    def test_first_header_wins_and_truncation(self):
        h = probe.parse_head(b"HTTP/1.1 200 OK\r\nServer: a\r\nServer: b\r\nX: " + b"v" * 600 + b"\r\n\r\n")
        self.assertEqual(h["headers"]["server"], "a")
        self.assertEqual(len(h["headers"]["x"]), 512)

    def test_junk_lines_skipped(self):
        h = probe.parse_head(b"HTTP/1.1 200 OK\r\nno colon here\r\n: empty\r\nA: b\r\n\r\n")
        self.assertEqual(h["headers"], {"a": "b"})

    def test_not_http(self):
        for data in (b"", b"SSH-2.0-OpenSSH\r\n\r\n", b"\x16\x03\x01", b"HTTP/1.1 20 OK\r\n\r\n",
                     b"GET / HTTP/1.1\r\n\r\n", b"HTTP/1.1 abc\r\n\r\n", b"<html>"):
            with self.subTest(data=data):
                self.assertIsNone(probe.parse_head(data))


# --- site.parse / normalize ------------------------------------------------------------------------

class ParseTest(unittest.TestCase):
    def test_plain(self):
        self.assertEqual(site.parse("example.com"), ("example.com", "/"))
        self.assertEqual(site.parse("  Example.COM  "), ("example.com", "/"))
        self.assertEqual(site.parse("example.com/"), ("example.com", "/"))
        self.assertEqual(site.parse("http://example.com"), ("example.com", "/"))

    def test_path_and_query(self):
        self.assertEqual(site.parse("example.com/a/b?x=1"), ("example.com", "/a/b?x=1"))
        self.assertEqual(site.parse("example.com?x=1"), ("example.com", "/?x=1"))

    def test_url_encoded_and_fragment_dropped(self):
        self.assertEqual(site.parse("https://Example.com/a b?x=1#frag"), ("example.com", "/a%20b?x=1"))
        self.assertEqual(site.parse("example.com/#top"), ("example.com", "/"))
        self.assertEqual(site.parse("example.com/ü"), ("example.com", "/%C3%BC"))

    def test_scheme_case(self):
        self.assertEqual(site.parse("HTTPS://example.com/x"), ("example.com", "/x"))

    def test_idna(self):
        name, path = site.parse("пример.рф/путь")
        self.assertEqual(name, "xn--e1afmkfd.xn--p1ai")
        self.assertEqual(path, "/%D0%BF%D1%83%D1%82%D1%8C")

    def test_ip(self):
        self.assertEqual(site.parse("http://192.0.2.7/x"), ("192.0.2.7", "/x"))

    def test_normalize(self):
        self.assertEqual(site.normalize("example.com"), "example.com")
        self.assertEqual(site.normalize("example.com/"), "example.com")
        self.assertEqual(site.normalize("https://Example.com/a b?x=1#frag"), "example.com/a%20b?x=1")
        self.assertEqual(site.normalize("пример.рф"), "xn--e1afmkfd.xn--p1ai")

    def test_refused(self):
        bad = ["ftp://example.com", "file:///etc/passwd", "user@example.com", "https://user:pw@example.com/",
               "example.com:8080", "http://example.com:80/", "example.com:", "", "   ", None, 5,
               "192.0.2.1-5", "example.com,example.net", "example.com example.net", "example.com;example.net",
               "*.example.com", "127.0.0.1", "http://127.0.0.1/x", "0.0.0.0", "224.0.0.1", "255.255.255.255",
               "exa\nmple.com", "example.com/" + "a" * 600, "a" * 300 + ".com", "bad_name.example.com"]
        for text in bad:
            with self.subTest(text=text):
                with self.assertRaises(UserError):
                    site.parse(text)

    def test_normalize_refused(self):
        with self.assertRaises(UserError):
            site.normalize("ftp://example.com")


# --- follow ----------------------------------------------------------------------------------------

def ok_res(status=200, loc=None, tcp_ms=5.0):
    return {"stage": "done", "ok": True, "why": None, "tcp_ms": tcp_ms, "tls": None,
            "http": {"status": status, "reason": "x", "location": loc, "server": None, "ms": 7.0}}


def fail_res(why="timeout", stage="tcp"):
    return {"stage": stage, "ok": False, "why": why, "tcp_ms": None, "tls": None, "http": None}


class FollowTest(NoNetwork):
    def setUp(self):
        super().setUp()
        self.ctx, _ = make_ctx()
        self.calls = []

    def fake_web(self, table):
        def web(ip, port, name, path, ctx, verify=True):
            self.calls.append((port, path, verify))
            return copy.deepcopy(table[(port, path)])
        return mock.patch.object(site, "web", web)

    def test_no_redirect(self):
        first = ok_res(200)
        with self.fake_web({}):
            fol = site.follow(first, IP, NAME, "/", 443, self.ctx)
        self.assertEqual(fol, {"final": first, "chain": [], "away": None, "same_site": True, "loop": False})
        self.assertEqual(self.calls, [])

    def test_http_to_https_uses_known(self):
        first = ok_res(301, "https://example.com/")
        known = {(443, "/"): ok_res(200)}
        with self.fake_web({}):                       # новый запрос не нужен — web бы упал на KeyError
            fol = site.follow(first, IP, NAME, "/", 80, self.ctx, known=known)
        self.assertEqual(self.calls, [])
        self.assertIs(fol["final"], known[(443, "/")])
        self.assertEqual(fol["chain"], ["https://example.com/"])
        self.assertIsNone(fol["away"])
        self.assertFalse(fol["loop"])

    def test_same_name_new_path_makes_request(self):
        first = ok_res(302, "/login?next=%2F")
        with self.fake_web({(443, "/login?next=%2F"): ok_res(200)}):
            fol = site.follow(first, IP, NAME, "/", 443, self.ctx)
        self.assertEqual(self.calls, [(443, "/login?next=%2F", True)])
        self.assertEqual(fol["final"]["http"]["status"], 200)
        self.assertEqual(fol["chain"], ["https://example.com/login?next=%2F"])

    def test_verify_false_only_for_443(self):
        first = ok_res(301, "http://example.com/x")
        with self.fake_web({(80, "/x"): ok_res(200)}):
            site.follow(first, IP, NAME, "/", 443, self.ctx, verify=False)
        self.assertEqual(self.calls, [(80, "/x", True)])      # у порта 80 проверки сертификата нет

    def test_foreign_domain_is_away(self):
        first = ok_res(302, "https://example.org/landing")
        with self.fake_web({}):
            fol = site.follow(first, IP, NAME, "/", 443, self.ctx)
        self.assertEqual((fol["away"], fol["same_site"], fol["loop"], fol["chain"]),
                         ("example.org", False, False, []))
        self.assertEqual(self.calls, [])               # на чужое имя LanMap не ходит

    def test_www_is_same_site(self):
        first = ok_res(301, "https://www.example.com/")
        with self.fake_web({}):
            fol = site.follow(first, IP, NAME, "/", 443, self.ctx)
        self.assertEqual((fol["away"], fol["same_site"]), ("www.example.com", True))
        self.assertEqual(self.calls, [])

    def test_from_www_to_bare(self):
        first = ok_res(301, "https://example.com/")
        with self.fake_web({}):
            fol = site.follow(first, IP, "www.example.com", "/", 443, self.ctx)
        self.assertEqual((fol["away"], fol["same_site"]), ("example.com", True))

    def test_lookalike_domain_is_not_same(self):
        first = ok_res(301, "https://notexample.com/")
        with self.fake_web({}):
            fol = site.follow(first, IP, NAME, "/", 443, self.ctx)
        self.assertFalse(fol["same_site"])

    def test_other_port_is_away(self):
        first = ok_res(301, "http://example.com:8080/")
        with self.fake_web({}):
            fol = site.follow(first, IP, NAME, "/", 443, self.ctx)
        self.assertEqual(fol["away"], "example.com")
        self.assertEqual(self.calls, [])

    def test_other_scheme_is_away(self):
        first = ok_res(301, "ftp://example.com/")
        with self.fake_web({}):
            fol = site.follow(first, IP, NAME, "/", 443, self.ctx)
        self.assertIsNotNone(fol["away"])
        self.assertEqual(self.calls, [])

    def test_loop_on_itself(self):
        first = ok_res(301, "http://example.com/")
        with self.fake_web({}):
            fol = site.follow(first, IP, NAME, "/", 80, self.ctx)
        self.assertTrue(fol["loop"])
        self.assertEqual((fol["chain"], self.calls), ([], []))

    def test_loop_two_pages(self):
        table = {(443, "/a"): ok_res(301, "/b"), (443, "/b"): ok_res(301, "/a")}
        with self.fake_web(table):
            fol = site.follow(ok_res(301, "/a"), IP, NAME, "/", 443, self.ctx)
        self.assertTrue(fol["loop"])
        self.assertEqual(fol["chain"], ["https://example.com/a", "https://example.com/b"])

    def test_max_redirects(self):
        def web(ip, port, name, path, ctx, verify=True):
            self.calls.append(path)
            n = int(path.strip("/") or 0)
            return ok_res(301, f"/{n + 1}")
        with mock.patch.object(site, "web", web):
            fol = site.follow(ok_res(301, "/1"), IP, NAME, "/", 443, self.ctx)
        self.assertTrue(fol["loop"])
        self.assertEqual(len(fol["chain"]), site.MAX_REDIRECTS)
        self.assertEqual(len(self.calls), site.MAX_REDIRECTS)

    def test_chain_ends_in_200_within_limit(self):
        table = {(443, f"/{i}"): ok_res(301, f"/{i + 1}") for i in range(1, 4)}
        table[(443, "/4")] = ok_res(200)
        with self.fake_web(table):
            fol = site.follow(ok_res(301, "/1"), IP, NAME, "/", 443, self.ctx)
        self.assertFalse(fol["loop"])
        self.assertEqual(len(fol["chain"]), 4)
        self.assertEqual(fol["final"]["http"]["status"], 200)

    def test_stopped_in_chain(self):
        with mock.patch.object(site, "web", lambda *a, **k: None):
            fol = site.follow(ok_res(301, "/x"), IP, NAME, "/", 443, self.ctx)
        self.assertIsNone(fol["final"])
        self.assertEqual(fol["chain"], ["https://example.com/x"])

    def test_redirect_without_location_or_failed(self):
        for first in (ok_res(301, None), fail_res(), None, ok_res(404)):
            with self.subTest(first=first):
                fol = site.follow(first, IP, NAME, "/", 443, self.ctx)
                self.assertIs(fol["final"], first)
                self.assertEqual((fol["away"], fol["loop"], fol["chain"]), (None, False, []))


# --- site.web --------------------------------------------------------------------------------------

class WebWrapperTest(NoNetwork):
    def test_passes_arguments(self):
        ctx, _ = make_ctx()
        with mock.patch("lanmap.probe.web_get", return_value={"ok": True}) as m:
            res = site.web(IP, 443, NAME, "/p", ctx, verify=False)
        self.assertEqual(res, {"ok": True})
        args, kw = m.call_args
        self.assertEqual(args, (IP, 443, NAME, "tool", "/p", site.TIMEOUT))
        self.assertEqual((kw["verify"], kw["guard"]), (False, ctx.guard))

    def test_denied_becomes_result(self):
        ctx, _ = make_ctx()
        with mock.patch("lanmap.probe.web_get", side_effect=probe.Denied("нельзя")):
            res = site.web(IP, 80, NAME, "/", ctx)
        self.assertEqual((res["stage"], res["ok"], res["why"], res["error"]), ("tcp", False, "denied", "нельзя"))

    def test_stop_gives_none(self):
        ctx, _ = make_ctx()
        ctx.stop.set()
        with mock.patch("lanmap.probe.web_get") as m:
            self.assertIsNone(site.web(IP, 80, NAME, "/", ctx))
        m.assert_not_called()

    def test_waits_for_guard_turn(self):
        ctx, clock = make_ctx()
        ctx.guard.admit(IP, "tool", port=80)
        with mock.patch("lanmap.probe.web_get", return_value={"ok": True}):
            self.assertEqual(site.web(IP, 80, NAME, "/", ctx), {"ok": True})
        self.assertGreaterEqual(clock.t, 1001.0)       # подождал секунду сторожа, а не ворвался


# --- cert_info -------------------------------------------------------------------------------------

class CertInfoTest(unittest.TestCase):
    def test_from_getpeercert(self):
        info = site.cert_info({"tls": {"cert": CERT}})
        self.assertEqual(info["subject"], {"commonName": "example.com"})
        self.assertEqual(info["issuer"], {"organizationName": "Example CA"})
        self.assertEqual(info["san"], ["example.com"])
        self.assertGreater(info["days"], 365)

    def test_expired_days_negative(self):
        self.assertLess(site.cert_info({"tls": {"cert": EXPIRED}})["days"], 0)

    def test_none(self):
        for res in (None, {}, {"tls": None}, {"tls": {"cert": None, "der": None}}):
            with self.subTest(res=res):
                self.assertIsNone(site.cert_info(res))

    def test_from_der(self):
        fake = {"subject": {"commonName": "example.net"}, "issuer": {}, "not_after": "Jan  1 00:00:00 2099 GMT",
                "san": [], "sha256": "x", "temp_left": 1}
        with mock.patch("lanmap.collectors.tcp.decode_cert", return_value=fake) as m:
            info = site.cert_info({"tls": {"cert": None, "der": b"DER"}})
        m.assert_called_once_with(b"DER")
        self.assertNotIn("sha256", info)
        self.assertNotIn("temp_left", info)
        self.assertGreater(info["days"], 365)


# --- judge_tls -------------------------------------------------------------------------------------

def tls_res(why=None, stage="tls", **tls):
    return {"stage": stage, "ok": False, "why": why, "tls": tls or None}


class JudgeTlsTest(unittest.TestCase):
    def test_verified_ok(self):
        res = tls_res(stage="http", verified=True, version="TLSv1.3")
        level, text, hints = site.judge_tls(res, {"issuer": {"organizationName": "Example CA"}, "days": 200})
        self.assertEqual((level, hints), ("ok", []))
        self.assertIn("TLSv1.3", text)
        self.assertIn("Example CA", text)

    def test_verified_without_cert_info(self):
        level, text, _ = site.judge_tls(tls_res(stage="done", verified=True, version=None), None)
        self.assertEqual(level, "ok")
        self.assertIn("TLS", text)
        self.assertIn("неизвестно кем", text)

    def test_expires_soon(self):
        res = tls_res(stage="http", verified=True, version="TLSv1.2")
        level, text, _ = site.judge_tls(res, {"issuer": {"commonName": "CA"}, "days": 10})
        self.assertEqual(level, "warn")
        self.assertIn("истекает через 10 дн.", text)

    def test_boundary_30_days_ok(self):
        res = tls_res(stage="http", verified=True, version="TLSv1.2")
        self.assertEqual(site.judge_tls(res, {"days": 30})[0], "ok")
        self.assertEqual(site.judge_tls(res, {"days": 29})[0], "warn")

    def test_reset_is_name_block(self):
        level, text, hints = site.judge_tls(tls_res("reset"), None)
        self.assertEqual((level, hints), ("bad", ["vpn"]))
        self.assertIn("блокировка по имени", text)

    def test_timeout(self):
        level, text, hints = site.judge_tls(tls_res("timeout"), None)
        self.assertEqual((level, hints), ("bad", ["vpn"]))
        self.assertIn("тишина", text)

    def test_expired(self):
        level, text, hints = site.judge_tls(tls_res("cert", code=10, error="expired"), {"days": -5})
        self.assertEqual(level, "bad")
        self.assertIn("истёк 5 дн. назад", text)
        self.assertIn("wait", hints)

    def test_expired_days_unknown(self):
        level, text, _ = site.judge_tls(tls_res("cert", code=10, error="expired"), None)
        self.assertEqual(level, "bad")
        self.assertIn("истёк", text)
        self.assertNotIn("назад", text)

    def test_expired_but_valid_is_clock(self):
        for days in (0, 100):
            with self.subTest(days=days):
                level, text, hints = site.judge_tls(tls_res("cert", code=10, error="expired"), {"days": days})
                self.assertEqual((level, hints), ("bad", ["clock"]))
                self.assertIn("часы ПК", text)

    def test_not_yet_valid(self):
        level, text, hints = site.judge_tls(tls_res("cert", code=9, error="not yet valid"), {"days": 100})
        self.assertEqual((level, hints), ("bad", ["clock"]))
        self.assertIn("ещё не начал действовать", text)

    def test_other_name(self):
        cert = {"san": ["example.net", "www.example.net", "example.org"], "subject": {}}
        level, text, hints = site.judge_tls(tls_res("cert", code=62, error="hostname mismatch"), cert)
        self.assertEqual((level, hints), ("bad", ["vpn"]))
        self.assertIn("другое имя", text)
        self.assertIn("example.net", text)
        self.assertIn("и ещё 1", text)

    def test_other_name_without_cert(self):
        level, text, _ = site.judge_tls(tls_res("cert", code=62, error="x"), None)
        self.assertEqual(level, "bad")
        self.assertIn("(?)", text)

    def test_untrusted(self):
        for code in sorted(site.CERT_UNTRUSTED):
            with self.subTest(code=code):
                level, text, hints = site.judge_tls(tls_res("cert", code=code, error="x"),
                                                    {"issuer": {"organizationName": "Proxy Inc"}})
                self.assertEqual((level, hints), ("warn", ["antivirus"]))
                self.assertIn("Proxy Inc", text)

    def test_unknown_cert_code(self):
        level, text, hints = site.judge_tls(tls_res("cert", code=7, error="signature failure"), None)
        self.assertEqual((level, hints), ("bad", ["vpn"]))
        self.assertIn("signature failure", text)

    def test_unknown_cert_code_no_message(self):
        _, text, _ = site.judge_tls(tls_res("cert", code=None, error=None), None)
        self.assertIn("причина неизвестна", text)

    def test_handshake(self):
        level, text, hints = site.judge_tls(tls_res("handshake", verified=None, error="WRONG_VERSION"), None)
        self.assertEqual((level, hints), ("bad", ["vpn", "wait"]))
        self.assertIn("WRONG_VERSION", text)

    def test_denied(self):
        res = {"stage": "tcp", "why": "denied", "error": "сторож сказал нет", "tls": None}
        self.assertEqual(site.judge_tls(res, None), ("bad", "сторож сказал нет", []))

    def test_unknown_why(self):
        level, text, hints = site.judge_tls(tls_res("error"), None)
        self.assertEqual((level, text, hints), ("bad", "шифрование не удалось", ["vpn"]))


# --- judge_http ------------------------------------------------------------------------------------

def fol_of(res, chain=(), away=None, same=True, loop=False):
    return {"final": res, "chain": list(chain), "away": away, "same_site": same, "loop": loop}


def http_res(status, ms=12.0):
    return {"stage": "done", "ok": True, "why": None, "http": {"status": status, "ms": ms}}


class JudgeHttpTest(unittest.TestCase):
    def test_200_https(self):
        level, text, hints = site.judge_http(fol_of(http_res(200)), "https")
        self.assertEqual((level, hints), ("ok", []))
        self.assertIn("ответ 200 за 12 мс", text)
        self.assertNotIn("без шифрования", text)

    def test_200_http(self):
        level, text, _ = site.judge_http(fol_of(http_res(200)), "http")
        self.assertEqual(level, "ok")
        self.assertTrue(text.endswith(", без шифрования"))

    def test_2xx_all_ok(self):
        for code in (200, 201, 204, 299):
            with self.subTest(code=code):
                self.assertEqual(site.judge_http(fol_of(http_res(code)), "https")[0], "ok")

    def test_chain_note(self):
        _, text, _ = site.judge_http(fol_of(http_res(200), chain=["a", "b"]), "https")
        self.assertIn("через 2 перех.", text)

    def test_no_ms(self):
        res = {"stage": "done", "ok": True, "http": {"status": 200, "ms": None}}
        _, text, _ = site.judge_http(fol_of(res), "https")
        self.assertNotIn("мс", text)

    def test_401(self):
        level, text, hints = site.judge_http(fol_of(http_res(401)), "https")
        self.assertEqual((level, hints), ("ok", []))
        self.assertIn("401", text)

    def test_403(self):
        level, text, hints = site.judge_http(fol_of(http_res(403)), "https")
        self.assertEqual((level, hints), ("warn", ["browser", "vpn"]))
        self.assertIn("не пускает", text)

    def test_404_410(self):
        for code in (404, 410):
            with self.subTest(code=code):
                level, text, hints = site.judge_http(fol_of(http_res(code)), "https")
                self.assertEqual((level, hints), ("warn", ["typo"]))
                self.assertIn(str(code), text)

    def test_429(self):
        level, _, hints = site.judge_http(fol_of(http_res(429)), "https")
        self.assertEqual((level, hints), ("warn", ["wait"]))

    def test_451(self):
        level, text, hints = site.judge_http(fol_of(http_res(451)), "https")
        self.assertEqual((level, hints), ("bad", ["vpn"]))
        self.assertIn("451", text)

    def test_other_4xx(self):
        level, text, hints = site.judge_http(fol_of(http_res(418)), "https")
        self.assertEqual((level, hints), ("warn", ["browser"]))
        self.assertIn("418", text)

    def test_5xx(self):
        for code in (500, 502, 503, 599):
            with self.subTest(code=code):
                level, text, hints = site.judge_http(fol_of(http_res(code)), "https")
                self.assertEqual((level, hints), ("bad", ["wait"]))
                self.assertIn("сломан сам сайт", text)

    def test_redirect_to_same_site_ok(self):
        level, text, _ = site.judge_http(fol_of(http_res(301), away="www.example.com"), "https")
        self.assertEqual(level, "ok")
        self.assertIn("www.example.com", text)

    def test_redirect_foreign(self):
        level, text, hints = site.judge_http(fol_of(http_res(302), away="example.org", same=False), "https")
        self.assertEqual((level, hints), ("warn", ["vpn", "browser"]))
        self.assertIn("чужой адрес example.org", text)
        self.assertIn("заглушка", text)

    def test_loop(self):
        level, text, hints = site.judge_http(fol_of(http_res(301), loop=True), "https")
        self.assertEqual((level, hints), ("warn", ["browser", "wait"]))
        self.assertIn("по кругу", text)

    def test_redirect_without_address(self):
        level, text, _ = site.judge_http(fol_of(http_res(301)), "https")
        self.assertEqual(level, "warn")
        self.assertIn("301", text)

    def test_stopped(self):
        self.assertEqual(site.judge_http(fol_of(None), "https"), ("warn", "остановлено", []))

    def test_failed_after_redirect(self):
        cases = [("tcp", "timeout", "после перехода соединение не прошло: тишина"),
                 ("tcp", "refused", "после перехода соединение не прошло: отказ (порт закрыт)"),
                 ("tls", "reset", "сайт переводит на https, а шифрование там не прошло")]
        for stage, why, expected in cases:
            with self.subTest(stage=stage, why=why):
                level, text, _ = site.judge_http(fol_of({"ok": False, "stage": stage, "why": why}), "https")
                self.assertEqual((level, text), ("bad", expected))

    def test_failed_on_request(self):
        cases = {"reset": "обрывается после запроса", "timeout": "молчит в ответ на запрос",
                 "garbage": "не по протоколу HTTP", "error": "оборвалось на запросе"}
        for why, fragment in cases.items():
            with self.subTest(why=why):
                level, text, hints = site.judge_http(fol_of({"ok": False, "stage": "http", "why": why}), "https")
                self.assertEqual(level, "bad")
                self.assertIn(fragment, text)
                self.assertTrue(hints)


# --- wincert ---------------------------------------------------------------------------------------

class WinApi:
    """Подменный crypt32: ничего настоящего не вызывается."""

    def __init__(self, leaf=1, store=2, chain_ok=1, policy_ok=1, error=0, boom=None):
        self.leaf, self.store, self.chain_ok, self.policy_ok, self.error, self.boom = leaf, store, chain_ok, policy_ok, error, boom
        self.freed = []
        self.hosts = []

    def CertCreateCertificateContext(self, enc, der, n):
        if self.boom:
            raise self.boom
        return self.leaf

    def CertOpenStore(self, *a):
        return self.store

    def CertAddEncodedCertificateToStore(self, *a):
        return 1

    def CertGetCertificateChain(self, *a):
        return self.chain_ok

    def CertVerifyCertificateChainPolicy(self, kind, chain, policy, status):
        status._obj.dwError = self.error
        return self.policy_ok

    def CertFreeCertificateChain(self, chain):
        self.freed.append("chain")

    def CertFreeCertificateContext(self, leaf):
        self.freed.append("leaf")

    def CertCloseStore(self, store, flags):
        self.freed.append("store")


class WincertTest(NoNetwork):
    def test_empty_list(self):
        self.assertIsNone(wincert.verify_chain([], NAME))
        self.assertIsNone(wincert.verify_chain([], NAME, api=WinApi()))
        self.assertIsNone(wincert.verify_chain(None, NAME))

    def test_api_raises_oserror(self):
        api = WinApi(boom=OSError("нет crypt32"))
        self.assertIsNone(wincert.verify_chain([b"leaf"], NAME, api=api))
        self.assertEqual(api.freed, [])

    def test_api_raises_value_error(self):
        self.assertIsNone(wincert.verify_chain([b"leaf"], NAME, api=WinApi(boom=ValueError("x"))))

    def test_no_leaf_or_store(self):
        self.assertIsNone(wincert.verify_chain([b"leaf"], NAME, api=WinApi(leaf=0)))
        api = WinApi(store=0)
        self.assertIsNone(wincert.verify_chain([b"leaf"], NAME, api=api))
        self.assertEqual(api.freed, ["leaf"])

    def test_chain_build_fails(self):
        api = WinApi(chain_ok=0)
        self.assertIsNone(wincert.verify_chain([b"leaf", b"inter"], NAME, api=api))
        self.assertEqual(sorted(api.freed), ["leaf", "store"])      # ресурсы освобождены

    def test_policy_call_fails(self):
        self.assertIsNone(wincert.verify_chain([b"leaf"], NAME, api=WinApi(policy_ok=0)))

    def test_ok(self):
        res = wincert.verify_chain([b"leaf", b"inter"], NAME, api=WinApi(error=0))
        self.assertEqual(res, {"ok": True, "code": None, "error": None, "win": 0})

    def test_errors(self):
        cases = {0x800B0109: 20, 0x800B010A: 20, 0x800B010F: 62, 0x800B0101: 10, 0x800B0110: None,
                 0x80092010: None}
        for err, code in cases.items():
            with self.subTest(err=hex(err)):
                res = wincert.verify_chain([b"leaf"], NAME, api=WinApi(error=err))
                self.assertFalse(res["ok"])
                self.assertEqual((res["code"], res["win"]), (code, err))
                self.assertTrue(res["error"])

    def test_unknown_error(self):
        res = wincert.verify_chain([b"leaf"], NAME, api=WinApi(error=0x12345678))
        self.assertEqual(res, {"ok": False, "code": None, "error": "ошибка Windows 0x12345678", "win": 0x12345678})


# --- site.run --------------------------------------------------------------------------------------

def https_ok(status=200, loc=None, cert=CERT):
    return {"stage": "done", "ok": True, "why": None, "tcp_ms": 10.0,
            "tls": {"version": "TLSv1.3", "verified": True, "error": None, "ms": 20.0, "cert": cert, "der": None,
                    "chain": None},
            "http": {"status": status, "reason": "OK", "location": loc, "server": "x", "ms": 30.0}}


def http_ok(status=200, loc=None):
    return {"stage": "done", "ok": True, "why": None, "tcp_ms": 5.0, "tls": None,
            "http": {"status": status, "reason": "OK", "location": loc, "server": "x", "ms": 15.0}}


def tcp_fail(why="timeout"):
    return {"stage": "tcp", "ok": False, "why": why, "tcp_ms": None, "tls": None, "http": None}


def tls_reset():
    return {"stage": "tls", "ok": False, "why": "reset", "tcp_ms": 10.0, "tls": None, "http": None}


def cert_fail(code, message="unable to get local issuer certificate"):
    return {"stage": "tls", "ok": False, "why": "cert", "tcp_ms": 10.0,
            "tls": {"verified": False, "code": code, "error": message}, "http": None}


def unverified_view(cert=None, chain=(b"leaf",), status=200):
    return {"stage": "done", "ok": True, "why": None, "tcp_ms": 10.0,
            "tls": {"version": "TLSv1.3", "verified": False, "error": None, "ms": 20.0, "cert": cert, "der": None,
                    "chain": list(chain)},
            "http": {"status": status, "reason": "OK", "location": None, "server": "x", "ms": 30.0}}


def https_silent():
    return {"stage": "http", "ok": False, "why": "timeout", "tcp_ms": 10.0,
            "tls": {"version": "TLSv1.3", "verified": True, "error": None, "ms": 20.0, "cert": CERT, "der": None,
                    "chain": None},
            "http": None}


def denied_res():
    return {"stage": "tcp", "ok": False, "why": "denied", "error": "Адрес проверялся 0 с назад", "tcp_ms": None,
            "tls": None, "http": None}


class WebScript:
    def __init__(self, table):
        self.table, self.calls = table, []

    def __call__(self, ip, port, name, path, ctx, verify=True):
        self.calls.append((ip, port, name, path, verify))
        for key in ((port, path, verify), (port, path)):
            if key in self.table:
                value = self.table[key]
                if isinstance(value, BaseException):
                    raise value
                return copy.deepcopy(value)
        raise AssertionError(f"неожиданный запрос {(port, path, verify)}")


class RunTest(NoNetwork):
    def run_site(self, target=NAME, *, resolve=(PUBLIC,), ask=None, web=None, win=None, ctx=None, sources=None):
        ctx = ctx or make_ctx()[0]
        script = WebScript(web or {})
        self.script, self.ctx = script, ctx
        if ask is None:
            found = [] if isinstance(resolve, BaseException) else list(resolve or ())
            ask = lambda ip, name, qtype, c: {"ok": True, "rcode": 0, "answers": found,  # noqa: E731
                                              "addrs": found, "ms": 5}
        resolver = mock.Mock(side_effect=resolve) if isinstance(resolve, BaseException) else \
            mock.Mock(return_value=list(resolve))
        self.resolver = resolver
        self.asks = []

        def ask_logged(ip, name, qtype, c):
            self.asks.append((ip, name, qtype))
            return ask(ip, name, qtype, c)
        self.win = mock.Mock(return_value=win)
        with contextlib.ExitStack() as stack:
            stack.enter_context(mock.patch("lanmap.probe.resolve", resolver))
            stack.enter_context(mock.patch("lanmap.nettools.dns.sources",
                                           return_value=sources or [{"ip": "198.51.100.53", "labels": ["публичный"]}]))
            stack.enter_context(mock.patch("lanmap.nettools.dns.ask", ask_logged))
            stack.enter_context(mock.patch("lanmap.nettools.settings.load", return_value={}))
            stack.enter_context(mock.patch("lanmap.nettools.site.web", script))
            stack.enter_context(mock.patch("lanmap.nettools.wincert.verify_chain", self.win))
            return site.run(target, {}, ctx)

    def steps(self, res):
        return {r["step"]: r for r in res["rows"]}

    # (а)
    def test_all_good(self):
        res = self.run_site(resolve=(PUBLIC,), web={(443, "/"): https_ok(), (80, "/"): http_ok(301, "https://example.com/")})
        self.assertEqual(res["level"], "ok")
        self.assertIsNone(res["summary"]["step"])
        self.assertEqual(res["summary"]["hint"], [])
        self.assertIn("сайт открывается", res["verdict"])
        self.assertEqual((res["summary"]["ip"], res["summary"]["ip_from"]), (PUBLIC, "Windows"))
        self.assertEqual(self.script.calls[0][:4], (PUBLIC, 443, NAME, "/"))
        self.assertEqual([r["step"] for r in res["rows"]], ["DNS", "Соединение", "Шифрование", "Ответ сайта"])
        self.assertTrue(all(r["level"] == "ok" for r in res["rows"]))
        self.assertEqual(res["tool"], "site")
        self.assertIsNotNone(res["summary"]["cert"])
        self.assertIsNone(res["summary"]["redirect"]["away"])

    def test_all_good_with_path(self):
        res = self.run_site("example.com/a%20b", web={(443, "/a%20b"): https_ok(), (80, "/a%20b"): http_ok()})
        self.assertEqual(res["level"], "ok")
        self.assertEqual(res["summary"]["path"], "/a%20b")

    def test_redirect_same_site_is_ok(self):
        res = self.run_site(web={(443, "/"): https_ok(301, "https://www.example.com/"), (80, "/"): http_ok()})
        self.assertEqual(res["level"], "ok")
        self.assertEqual(res["summary"]["redirect"]["away"], "www.example.com")
        self.assertTrue(res["summary"]["redirect"]["same_site"])

    def test_redirect_foreign_is_warn(self):
        res = self.run_site(web={(443, "/"): https_ok(302, "https://example.org/stub"), (80, "/"): http_ok()})
        self.assertEqual((res["level"], res["summary"]["step"]), ("warn", "http"))
        self.assertIn("чужой адрес example.org", res["verdict"])
        self.assertTrue(res["summary"]["hint"])

    def test_403_and_500(self):
        res = self.run_site(web={(443, "/"): https_ok(403), (80, "/"): http_ok()})
        self.assertEqual((res["level"], res["summary"]["step"]), ("warn", "http"))
        self.assertTrue(res["summary"]["hint"])
        res = self.run_site(web={(443, "/"): https_ok(500), (80, "/"): http_ok()})
        self.assertEqual((res["level"], res["summary"]["step"]), ("bad", "http"))
        self.assertIn(site.HINTS["wait"], res["summary"]["hint"])

    # (б)
    def test_name_not_found_anywhere(self):
        nx = lambda ip, name, qtype, c: {"ok": True, "rcode": 3, "answers": [], "addrs": [], "ms": 4}  # noqa: E731
        res = self.run_site(resolve=UserError("Имя не найдено"), ask=nx)
        self.assertEqual((res["level"], res["summary"]["step"]), ("bad", "dns"))
        self.assertTrue(res["verdict"].startswith("DNS: "))
        self.assertIn("такого имени нет", res["verdict"])
        self.assertIn(site.HINTS["typo"], res["summary"]["hint"])
        self.assertEqual(self.script.calls, [])                  # до сайта не дошли
        self.assertIsNone(res["summary"]["ip"])
        self.assertEqual(res["rows"][0]["level"], "bad")
        self.assertEqual(len(res["rows"]), 1)

    def test_dns_silent_everywhere(self):
        silent = lambda ip, name, qtype, c: {"ok": False, "rcode": None, "answers": [], "ms": None}  # noqa: E731
        res = self.run_site(resolve=UserError("Имя не разрешилось за 3 с"), ask=silent)
        self.assertEqual((res["level"], res["summary"]["step"]), ("bad", "dns"))
        self.assertIn(site.HINTS["net"], res["summary"]["hint"])
        self.assertEqual(self.script.calls, [])

    def test_windows_silent_other_dns_know(self):
        known = lambda ip, name, qtype, c: {"ok": True, "rcode": 0, "answers": [PUBLIC], "addrs": [PUBLIC], "ms": 4}  # noqa: E731
        res = self.run_site(resolve=UserError("Имя не найдено"), ask=known,
                            web={(443, "/"): https_ok(), (80, "/"): http_ok()})
        self.assertEqual((res["level"], res["summary"]["step"]), ("bad", "dns"))
        self.assertEqual((res["summary"]["ip"], res["summary"]["ip_from"]), (PUBLIC, "другой DNS"))
        self.assertIn("по адресу от другого DNS: сайт отвечает", res["verdict"])
        self.assertTrue(res["summary"]["hint"])

    # (в)
    def test_windows_returns_zero_address(self):
        ask = lambda ip, name, qtype, c: {"ok": True, "rcode": 0, "answers": [PUBLIC], "addrs": [PUBLIC], "ms": 4}  # noqa: E731
        res = self.run_site(resolve=("0.0.0.0",), ask=ask,
                            web={(443, "/"): https_ok(), (80, "/"): http_ok()})
        self.assertEqual((res["level"], res["summary"]["step"]), ("bad", "dns"))
        self.assertIn("заблокирован на этом ПК", res["verdict"])
        self.assertEqual((res["summary"]["ip"], res["summary"]["ip_from"]), (PUBLIC, "публичный DNS"))
        self.assertTrue(self.script.calls)
        self.assertTrue(all(c[0] == PUBLIC for c in self.script.calls))
        self.assertIn(site.HINTS["local"], res["summary"]["hint"])
        self.assertIn(site.HINTS["dns"], res["summary"]["hint"])

    def test_windows_returns_loopback_and_nobody_knows(self):
        ask = lambda ip, name, qtype, c: {"ok": True, "rcode": 3, "answers": [], "addrs": [], "ms": 4}  # noqa: E731
        res = self.run_site(resolve=("127.0.0.1",), ask=ask)
        self.assertEqual((res["level"], res["summary"]["step"]), ("bad", "dns"))
        self.assertIn("заблокирован на этом ПК", res["verdict"])
        self.assertEqual(self.script.calls, [])

    def test_windows_returns_bogus_service_address(self):
        ask = lambda ip, name, qtype, c: {"ok": True, "rcode": 0, "answers": [PUBLIC], "addrs": [PUBLIC], "ms": 4}  # noqa: E731
        res = self.run_site(resolve=("169.254.1.1",), ask=ask, web={(443, "/"): https_ok(), (80, "/"): http_ok()})
        self.assertEqual((res["level"], res["summary"]["step"]), ("bad", "dns"))
        self.assertIn("служебный адрес", res["verdict"])
        self.assertEqual(res["summary"]["ip"], PUBLIC)

    # (г)
    def test_nothing_answers(self):
        res = self.run_site(web={(443, "/"): tcp_fail("timeout"), (80, "/"): tcp_fail("timeout")})
        self.assertEqual((res["level"], res["summary"]["step"]), ("bad", "tcp"))
        self.assertIn("тишина", res["verdict"])
        self.assertIn(site.HINTS["vpn"], res["summary"]["hint"])
        self.assertIn(site.HINTS["wait"], res["summary"]["hint"])
        self.assertEqual(self.steps(res)["Соединение"]["level"], "bad")

    def test_both_refused(self):
        res = self.run_site(web={(443, "/"): tcp_fail("refused"), (80, "/"): tcp_fail("refused")})
        self.assertEqual((res["level"], res["summary"]["step"]), ("bad", "tcp"))
        self.assertIn("отказом", res["verdict"])
        self.assertIn(site.HINTS["wait"], res["summary"]["hint"])

    def test_refused_and_silent_mix(self):
        res = self.run_site(web={(443, "/"): tcp_fail("timeout"), (80, "/"): tcp_fail("refused")})
        self.assertIn("тишина", res["verdict"])

    def test_guard_denied(self):
        res = self.run_site(web={(443, "/"): denied_res(), (80, "/"): denied_res()})
        self.assertEqual((res["level"], res["summary"]["step"]), ("bad", "tcp"))
        self.assertEqual(res["verdict"], "Адрес проверялся 0 с назад")

    # (д)
    def test_tls_reset_but_http_works(self):
        res = self.run_site(web={(443, "/"): tls_reset(), (80, "/"): http_ok(200)})
        self.assertEqual((res["level"], res["summary"]["step"]), ("bad", "tls"))
        self.assertIn("без шифрования (http) сайт отвечает", res["verdict"])
        self.assertIn("блокировка по имени", res["verdict"])
        self.assertIn(site.HINTS["vpn"], res["summary"]["hint"])
        self.assertEqual(self.steps(res)["Шифрование"]["level"], "bad")

    def test_tls_reset_and_http_redirects_to_https(self):
        res = self.run_site(web={(443, "/"): tls_reset(), (80, "/"): http_ok(301, "https://example.com/")})
        self.assertEqual((res["level"], res["summary"]["step"]), ("bad", "tls"))
        self.assertIn("сайт переводит на https, а там", res["verdict"])

    def test_tls_reset_and_http_dead(self):
        res = self.run_site(web={(443, "/"): tls_reset(), (80, "/"): tcp_fail("refused")})
        self.assertEqual((res["level"], res["summary"]["step"]), ("bad", "tls"))
        self.assertTrue(res["summary"]["hint"])

    # (е)
    def test_openssl_unknown_root_windows_ok(self):
        res = self.run_site(web={(443, "/", True): cert_fail(20), (443, "/", False): unverified_view(),
                                 (80, "/"): http_ok()},
                            win={"ok": True, "code": None, "error": None, "win": 0})
        self.assertEqual(res["level"], "ok")
        self.assertIsNone(res["summary"]["step"])
        self.assertEqual(self.win.call_args.args, ([b"leaf"], NAME))
        self.assertTrue(res["summary"]["windows_check"]["ok"])
        self.assertIn("сертификат в порядке", self.steps(res)["Шифрование"]["text"])
        self.assertEqual(self.steps(res)["Шифрование"]["level"], "ok")
        self.assertEqual([c[4] for c in self.script.calls if c[1] == 443], [True, False])

    def test_openssl_unknown_root_windows_unavailable(self):
        res = self.run_site(web={(443, "/", True): cert_fail(20), (443, "/", False): unverified_view(),
                                 (80, "/"): http_ok()}, win=None)
        self.assertEqual((res["level"], res["summary"]["step"]), ("warn", "tls"))
        self.assertIn("не подтверждён", res["verdict"])
        self.assertIn(site.HINTS["antivirus"], res["summary"]["hint"])

    def test_openssl_unknown_root_windows_says_other_name(self):
        res = self.run_site(web={(443, "/", True): cert_fail(20), (443, "/", False): unverified_view(),
                                 (80, "/"): http_ok()},
                            win={"ok": False, "code": 62, "error": "сертификат выдан на другое имя", "win": 1})
        self.assertEqual((res["level"], res["summary"]["step"]), ("bad", "tls"))
        self.assertIn("другое имя", res["verdict"])

    def test_expired_certificate(self):
        res = self.run_site(web={(443, "/", True): cert_fail(10, "certificate has expired"),
                                 (443, "/", False): unverified_view(cert=EXPIRED), (80, "/"): http_ok()})
        self.assertEqual((res["level"], res["summary"]["step"]), ("bad", "tls"))
        self.assertIn("истёк", res["verdict"])
        self.assertFalse(self.win.called)               # код 10 не из «недоверенных» — Windows не спрашиваем
        self.assertLess(res["summary"]["cert"]["days"], 0)
        self.assertIn(site.HINTS["clock"], res["summary"]["hint"])

    def test_cert_second_attempt_fails_to_connect(self):
        res = self.run_site(web={(443, "/", True): cert_fail(20), (443, "/", False): tcp_fail("timeout"),
                                 (80, "/"): http_ok()})
        self.assertEqual(res["summary"]["step"], "tls")
        self.assertEqual(res["level"], "warn")

    # (ж)
    def test_443_closed_80_redirects_to_https(self):
        res = self.run_site(web={(443, "/"): tcp_fail("timeout"), (80, "/"): http_ok(301, "https://example.com/")})
        self.assertEqual((res["level"], res["summary"]["step"]), ("bad", "tcp"))
        self.assertIn("переводит на https, а порт 443 не отвечает", res["verdict"])
        self.assertEqual(res["summary"]["redirect"]["chain"], ["https://example.com/"])
        self.assertEqual(self.steps(res)["Шифрование"]["level"], "warn")
        self.assertIn(site.HINTS["vpn"], res["summary"]["hint"])

    def test_443_closed_80_works(self):
        res = self.run_site(web={(443, "/"): tcp_fail("refused"), (80, "/"): http_ok(200)})
        self.assertEqual((res["level"], res["summary"]["step"]), ("warn", "tcp"))
        self.assertIn("только без шифрования", res["verdict"])

    def test_443_closed_80_404(self):
        res = self.run_site(web={(443, "/"): tcp_fail("refused"), (80, "/"): http_ok(404)})
        self.assertEqual((res["level"], res["summary"]["step"]), ("warn", "http"))
        self.assertIn(site.HINTS["typo"], res["summary"]["hint"])

    # (з)
    def test_https_silent_http_ok(self):
        res = self.run_site(web={(443, "/"): https_silent(), (80, "/"): http_ok(200)})
        self.assertEqual((res["level"], res["summary"]["step"]), ("warn", "http"))
        self.assertIn("по https сайт не отвечает на запрос", res["verdict"])
        self.assertIn(site.HINTS["wait"], res["summary"]["hint"])
        self.assertIn(site.HINTS["vpn"], res["summary"]["hint"])

    def test_https_silent_http_also_dead(self):
        res = self.run_site(web={(443, "/"): https_silent(), (80, "/"): tcp_fail("refused")})
        self.assertEqual(res["level"], "bad")
        self.assertEqual(res["summary"]["step"], "http")
        self.assertIn("молчит", res["verdict"])

    # (и)
    def test_ip_target_skips_dns(self):
        boom = lambda *a, **k: (_ for _ in ()).throw(AssertionError("DNS не нужен"))  # noqa: E731
        res = self.run_site("http://192.0.2.7/x", ask=boom,
                            web={(443, "/x"): https_ok(), (80, "/x"): http_ok()})
        self.resolver.assert_not_called()
        self.assertEqual(self.asks, [])
        self.assertEqual(res["level"], "ok")
        self.assertEqual((res["summary"]["ip"], res["summary"]["ip_from"]), ("192.0.2.7", "введён"))
        self.assertIn("DNS не нужен", res["rows"][0]["text"])
        self.assertEqual(self.script.calls[0][:4], ("192.0.2.7", 443, "192.0.2.7", "/x"))

    def test_ipv6_target_refused(self):
        with self.assertRaises(UserError):
            self.run_site("[2001:db8::1]")
        self.assertEqual(self.script.calls, [])

    def test_bad_input(self):
        with self.assertRaises(UserError):
            self.run_site("ftp://example.com")

    # (к)
    def test_stop_before_start(self):
        ctx, _ = make_ctx()
        ctx.stop.set()
        res = self.run_site("192.0.2.7", ctx=ctx)
        self.assertEqual(res["level"], "warn")
        self.assertIn("остановлено", res["verdict"])
        self.assertEqual(res["stopped"], "owner")
        self.assertEqual(self.script.calls, [])
        self.assertIsNone(res["summary"]["step"])

    def test_stop_during_checks(self):
        ctx, _ = make_ctx()

        def stopper(ip, port, name, path, c, verify=True):
            ctx.stop.set()
            return None
        with contextlib.ExitStack() as stack:
            stack.enter_context(mock.patch("lanmap.nettools.site.web", stopper))
            res = site.run("192.0.2.7", {}, ctx)
        self.assertEqual(res["level"], "warn")
        self.assertIn("остановлено", res["verdict"])

    def test_stop_between_https_and_http(self):
        ctx, _ = make_ctx()
        script = WebScript({(443, "/"): https_ok()})

        def web(ip, port, name, path, c, verify=True):
            res = script(ip, port, name, path, c, verify)
            ctx.stop.set()
            return res
        with mock.patch("lanmap.nettools.site.web", web):
            res = site.run("192.0.2.7", {}, ctx)
        self.assertEqual(len(script.calls), 1)          # порт 80 после «Стоп» не трогаем
        self.assertEqual(res["stopped"], "owner")

    # прочее
    def test_dns_warning_when_one_resolver_lies(self):
        def ask(ip, name, qtype, c):
            addr = "0.0.0.0" if ip == "198.51.100.53" else PUBLIC
            return {"ok": True, "rcode": 0, "answers": [addr], "addrs": [addr], "ms": 3}
        two = [{"ip": "198.51.100.53", "labels": ["роутер"]}, {"ip": "198.51.100.54", "labels": ["публичный"]}]
        res = self.run_site(resolve=(PUBLIC,), ask=ask, sources=two, web={(443, "/"): https_ok(), (80, "/"): http_ok()})
        self.assertEqual(self.steps(res)["DNS"]["level"], "warn")
        self.assertEqual((res["level"], res["summary"]["step"]), ("warn", "dns"))

    def test_result_shape(self):
        res = self.run_site(web={(443, "/"): https_ok(), (80, "/"): http_ok()})
        for key in ("tool", "target", "level", "verdict", "summary", "rows", "raw", "stopped", "seconds"):
            self.assertIn(key, res)
        self.assertIn(res["level"], nettools.LEVELS)
        raw = res["summary"]["raw"]
        self.assertNotIn("cert", raw["https"]["tls"])
        self.assertNotIn("der", raw["https"]["tls"])
        self.assertNotIn("chain", raw["https"]["tls"])

    def test_hints_are_text_from_table(self):
        res = self.run_site(web={(443, "/"): tls_reset(), (80, "/"): tcp_fail("refused")})
        for hint in res["summary"]["hint"]:
            self.assertIn(hint, site.HINTS.values())
        self.assertEqual(len(res["summary"]["hint"]), len(set(res["summary"]["hint"])))


# --- nettools.run("site") и text -------------------------------------------------------------------

class ToolIntegrationTest(NoNetwork):
    def test_registered(self):
        self.assertIn("site", nettools.TOOLS)
        self.assertEqual(nettools.TOOLS["site"][0], "site")
        self.assertEqual(nettools.TOOLS["site"][1], "url")
        self.assertIs(nettools.module("site"), site)

    def test_target_normalized(self):
        seen = []

        def fake(target, opts, ctx):
            seen.append((target, opts))
            return nettools.result("site", target, "ok", "ok", ctx=ctx)
        ctx, _ = make_ctx()
        with mock.patch.object(site, "run", fake):
            res = nettools.run("site", "https://example.com/x", None, ctx)
        self.assertEqual(seen[0][0], "example.com/x")
        self.assertEqual(seen[0][1]["tool"], "site")
        self.assertEqual(res["target"], "example.com/x")

    def test_host_only_target(self):
        seen = []
        with mock.patch.object(site, "run", lambda t, o, c: seen.append(t) or nettools.result("site", t, "ok", "x")):
            nettools.run("site", "HTTP://Example.COM", None, make_ctx()[0])
        self.assertEqual(seen, ["example.com"])

    def test_no_target(self):
        for target in (None, "", "   "):
            with self.subTest(target=target):
                with self.assertRaises(UserError):
                    nettools.run("site", target, None, make_ctx()[0])

    def test_bad_target(self):
        for target in ("ftp://example.com", "127.0.0.1", "example.com:8080", "a@example.com"):
            with self.subTest(target=target):
                with self.assertRaises(UserError):
                    nettools.run("site", target, None, make_ctx()[0])

    def test_full_run_through_nettools(self):
        script = WebScript({(443, "/x"): https_ok(), (80, "/x"): http_ok()})
        with mock.patch("lanmap.nettools.site.web", script):
            res = nettools.run("site", "https://192.0.2.7/x", {}, make_ctx()[0])
        self.assertEqual((res["level"], res["target"]), ("ok", "192.0.2.7/x"))
        lines = nettools.text(res)
        self.assertTrue(lines[0].startswith("✓ "))


class TextTest(unittest.TestCase):
    RES = {"tool": "site", "level": "bad", "verdict": "x",
           "rows": [{"step": "DNS", "level": "ok", "text": "имя находится"},
                    {"step": "Соединение", "level": "warn", "text": "частично"},
                    {"step": "Шифрование", "level": "bad", "text": "обрыв"}],
           "summary": {"host": "example.com", "path": "/a", "ip": PUBLIC, "ip_from": "публичный DNS",
                       "hint": ["Проверь VPN", "Подожди"],
                       "redirect": {"chain": ["https://example.com/b"], "away": None, "same_site": True}}}

    def test_lines(self):
        lines = site.text(self.RES)
        self.assertEqual(lines[0], f"  сайт: example.com/a → {PUBLIC}, адрес от: публичный DNS")
        self.assertIn("  ✓ DNS: имя находится", lines)
        self.assertIn("  ! Соединение: частично", lines)
        self.assertIn("  ✗ Шифрование: обрыв", lines)
        self.assertIn("    → https://example.com/b", lines)
        self.assertEqual(lines[lines.index("  Что попробовать:") + 1:], ["    • Проверь VPN", "    • Подожди"])

    def test_no_hints_no_header(self):
        res = {"rows": [], "summary": {"host": "example.com", "path": "/", "ip": PUBLIC, "ip_from": "Windows",
                                       "hint": [], "redirect": None}}
        lines = site.text(res)
        self.assertEqual(lines, [f"  сайт: example.com → {PUBLIC}"])

    def test_ip_from_typed_hidden(self):
        res = {"rows": [], "summary": {"host": "192.0.2.7", "path": "/", "ip": "192.0.2.7", "ip_from": "введён"}}
        self.assertEqual(site.text(res), ["  сайт: 192.0.2.7 → 192.0.2.7"])

    def test_without_ip(self):
        res = {"rows": [{"step": "DNS", "level": "bad", "text": "нет"}], "summary": {"ip": None, "hint": []}}
        self.assertEqual(site.text(res), ["  ✗ DNS: нет"])

    def test_nettools_text_uses_module(self):
        res = dict(self.RES, tool="site", stopped=None)
        lines = nettools.text(res)
        self.assertTrue(lines[0].startswith("✗ "))
        self.assertIn("  Что попробовать:", lines)


if __name__ == "__main__":
    unittest.main()
