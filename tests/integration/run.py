#!/usr/bin/env python3
"""Integration tests: real XRootD daemons and clients around the plugin.

Usage: run.py <path to libXrdOfsOpenVerify.so> [unittest options]

Needs XRootD 6.2 or later (xrootd, cmsd, xrdcp, xrdfs), openssl and a user other than root. Everything runs on loopback
addresses: a redirector with the plugin and its cmsd, one data server that cmsd knows, two sites that only
Rucio or the locator can find, and a fake Rucio. Files that are found nowhere go to site B, like to the transit
redirector in production. Each file contains the address of its server.
"""

import concurrent.futures
import http.client
import http.server
import json
import os
import pathlib
import shutil
import signal
import socket
import socketserver
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.parse

PLUGIN = ""
cluster = None
REDIRECTOR = "127.0.0.1"
CMSD_SERVER = "127.0.0.2"
SITE_A = "127.0.0.3"
SITE_B = "127.0.0.4"
LATE_SITE = "127.0.0.5"  # down until a test starts it
HTTPS_SITE = "127.0.0.6"
TOKEN_SITE = "127.0.0.7"
SILENT_SERVER = "127.0.0.8"


def free_port():
    with socket.socket() as s:
        s.bind(("", 0))
        return s.getsockname()[1]


def wait_for(what, check, seconds=60):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if check():
            return
        time.sleep(0.2)
    raise TimeoutError(f"no {what} after {seconds} s")


def listening(host, port):
    with socket.socket() as s:
        s.settimeout(1)
        return s.connect_ex((host, port)) == 0


def endpoint(scheme, host, port, **attributes):
    """A protocol of an RSE as Rucio describes it."""
    return {"scheme": scheme, "hostname": host, "port": port, "prefix": "/", "domains": {"wan": {"read": 1}},
            "extended_attributes": attributes}


def country_database(country):
    """A MaxMind database with one node, so that every IPv4 address is in this country."""
    def text(value):
        return bytes([0x40 + len(value)]) + value.encode()

    def short(value):
        return bytes([0xA1, value])

    data = b"\xe1" + text("country") + b"\xe1" + text("iso_code") + text(country)
    metadata = {"node_count": b"\xc1\x01", "record_size": short(24), "ip_version": short(4),
                "binary_format_major_version": short(2), "binary_format_minor_version": short(0),
                "build_epoch": b"\x01\x02\x01", "database_type": text("Test"), "languages": b"\x00\x04",
                "description": b"\xe0"}
    # Both records point to the start of the data, after 16 zeros.
    return (b"\x00\x00\x11" * 2 + bytes(16) + data + b"\xab\xcd\xefMaxMind.com" + bytes([0xE0 + len(metadata)])
            + b"".join(text(key) + value for key, value in metadata.items()))


class TokenSite(http.server.ThreadingHTTPServer):
    """An HTTPS site. Downloads need the bearer token `secret`, in the header or in the URL. HEAD also works with a
    certificate, for the locator."""

    daemon_threads = True

    def __init__(self, certificate, key, ca, root):
        super().__init__((HTTPS_SITE, 0), self.Handler)
        self.root = root
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(certificate, key)
        context.load_verify_locations(ca)
        context.verify_mode = ssl.CERT_OPTIONAL
        self.socket = context.wrap_socket(self.socket, server_side=True)
        threading.Thread(target=self.serve_forever, daemon=True).start()

    class Handler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *args):
            pass

        def do_GET(self):
            url = urllib.parse.urlsplit(self.path)
            tokens = [self.headers.get("Authorization", ""), *urllib.parse.parse_qs(url.query).get("authz", [])]
            allowed = "Bearer secret" in tokens or self.command == "HEAD" and self.connection.getpeercert()
            file = (self.server.root / url.path.lstrip("/")).resolve()
            exists = file.is_relative_to(self.server.root.resolve()) and file.is_file()
            content = file.read_bytes() if exists else b""
            first, last = 0, len(content) - 1
            byte_range = self.headers.get("Range", "")
            if byte_range:
                start, _, end = byte_range.removeprefix("bytes=").partition("-")
                first, last = int(start), min(int(end or last), last)
            body = content[first:last + 1] if allowed else b""
            self.send_response(403 if not allowed else 404 if not exists else 206 if byte_range else 200)
            if body and byte_range:
                self.send_header("Content-Range", f"bytes {first}-{last}/{len(content)}")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            if self.command == "GET":
                self.wfile.write(body)

        do_HEAD = do_GET


class SiteRedirector(socketserver.ThreadingTCPServer):
    """The XRootD redirector of a site. It sends stats to the first server that is not in `tried`, and opens to the
    last one. Real ones on loopback addresses cannot tell their servers apart."""

    daemon_threads = True

    def __init__(self, *servers):
        super().__init__(("127.0.0.1", 0), self.Handler)
        self.servers = servers
        threading.Thread(target=self.serve_forever, daemon=True).start()

    class Handler(socketserver.StreamRequestHandler):
        def reply(self, stream, status, body=b""):
            self.wfile.write(stream + struct.pack(">Hi", status, len(body)) + body)

        def handle(self):
            OK, ERROR, REDIRECT = 0, 4003, 4004
            OPEN, PROTOCOL, LOGIN, STAT, NOT_FOUND = 3010, 3006, 3007, 3017, 3011
            self.rfile.read(20)
            self.reply(b"\0\0", OK, struct.pack(">ii", 0x310, 0))
            while header := self.rfile.read(24):
                stream, request, size = header[:2], *struct.unpack(">H16xi", header[2:])
                path = self.rfile.read(size).decode(errors="replace")
                if request == PROTOCOL:
                    self.reply(stream, OK, struct.pack(">ii", 0x310, 2))  # a manager
                elif request == LOGIN:
                    self.reply(stream, OK, bytes(16))
                elif request in (OPEN, STAT):
                    tried = ",".join(urllib.parse.parse_qs(path.partition("?")[2]).get("tried", [])).split(",")
                    servers = [server for server in self.server.servers if server[0] not in tried]
                    if servers:
                        host, port = servers[0 if request == STAT else -1]
                        self.reply(stream, REDIRECT, struct.pack(">i", port) + host.encode())
                    else:
                        self.reply(stream, ERROR, struct.pack(">i", NOT_FOUND) + b"no server has the file\0")
                else:
                    self.reply(stream, ERROR, struct.pack(">i", 3013) + b"not supported\0")


class SlowServer(socketserver.ThreadingTCPServer):
    """Passes requests on to a server and needs a second for each open. Like a real server, it handles the requests of
    a connection one after the other."""

    daemon_threads = True

    def __init__(self, *target):
        super().__init__(("127.0.0.1", 0), self.Handler)
        self.target = target
        threading.Thread(target=self.serve_forever, daemon=True).start()

    class Handler(socketserver.StreamRequestHandler):
        def handle(self):
            with socket.create_connection(self.server.target) as server:
                threading.Thread(target=self.replies, args=(server,), daemon=True).start()
                server.sendall(self.rfile.read(20))
                while header := self.rfile.read(24):
                    request, size = struct.unpack(">2xH16xi", header)
                    body = self.rfile.read(size)
                    if request == 3010:  # open
                        time.sleep(1)
                    server.sendall(header + body)

        def replies(self, server):
            try:
                while data := server.recv(65536):
                    self.connection.sendall(data)
            except OSError:
                pass  # closed


class FakeRucio(http.server.ThreadingHTTPServer):
    """Knows the replicas in `replicas` (lfn -> list of endpoints in order of priority) and the sites."""

    daemon_threads = True

    def __init__(self):
        super().__init__(("127.0.0.1", 0), self.Handler)
        self.replicas = {}
        self.down = False
        self.sites = {}
        self.url = f"http://127.0.0.1:{self.server_address[1]}"
        threading.Thread(target=self.serve_forever, daemon=True).start()

    class Handler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *args):
            pass

        def reply(self, status, rows=(), headers=()):
            body = "".join(json.dumps(row) + "\n" for row in rows).encode()
            self.send_response(status)
            for name, value in headers:
                self.send_header(name, value)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            sites = self.server.sites
            name = self.path.removeprefix("/rses/")
            if self.path == "/auth/x509_proxy":
                self.reply(200, headers=[("X-Rucio-Auth-Token", "token")])
            elif self.server.down:
                self.reply(503)
            elif self.path == "/rses/":
                self.reply(200, [{"rse": rse, "rse_type": "DISK"} for rse in sites])
            elif name in sites:
                self.reply(200, [{"rse": name, "protocols": sites[name]}])
            else:
                self.reply(404)

        def do_POST(self):
            request = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            if self.server.down:
                return self.reply(503)
            rows = []
            for did in request["dids"]:
                pfns = {}
                for priority, endpoint in enumerate(self.server.replicas.get(did["name"], []), 1):
                    for scheme in request["schemes"]:
                        slash = "//" if scheme == "root" else ""
                        pfns[f"{scheme}://{endpoint}{slash}{did['name']}"] = {
                            "rse": f"T2_{priority}", "type": "DISK", "priority": priority}
                if pfns:
                    rows.append({"scope": did["scope"], "name": did["name"], "pfns": pfns})
            self.reply(200, rows)


class Cluster:
    def __init__(self, folder):
        self.folder = folder
        self.processes = {}
        self.rucio = FakeRucio()
        self.ports = {host: free_port() for host in (REDIRECTOR, CMSD_SERVER, SITE_A, SITE_B, LATE_SITE, TOKEN_SITE)}
        self.cmsd_port = free_port()
        self.metrics_path = folder / "metrics.prom"
        self.make_certificates()
        self.token_site = TokenSite(folder / "host.pem", folder / "host.key", folder / "ca/ca.pem",
                                    self.root(HTTPS_SITE))
        a, b = ((host, self.ports[host]) for host in (SITE_A, SITE_B))
        rules = [{"proto": "root", "path": "/+store/(.*)", "out": "/store/tfc/$1"}]
        self.rucio.sites = {
            "T2_DE_A": [endpoint("root", *a), endpoint("davs", *a)],
            "T2_US_B": [endpoint("root", *b), endpoint("davs", *b)],
            "T2_TFC": [endpoint("root", *a, tfc=rules, tfc_proto="root")],
            "T2_TOKEN": [endpoint("davs", *self.token_site.server_address)],
        }

        # For servers and clients that use tokens over TLS. The servers accept any token.
        self.token_login = f"""
xrd.tls {folder}/host.pem {folder}/host.key
xrd.tlsca certdir {folder}/ca
xrootd.tls login
xrootd.seclib libXrdSec.so
sec.protocol ztn -tokenlib none
sec.protbind * only ztn
"""
        self.manager = f"all.manager {REDIRECTOR}:{self.cmsd_port}\n"
        self.configure_redirector()
        self.configure("server", CMSD_SERVER, f"""
all.role server
{self.manager}oss.localroot {self.root(CMSD_SERVER)}
xrootd.chksum max 2 adler32
if exec xrootd
xrootd.redirect {SITE_A}:{self.ports[SITE_A]} /store/moved
fi
""")
        for name, host in (("site_a", SITE_A), ("site_b", SITE_B), ("late_site", LATE_SITE)):
            self.configure(name, host, f"""
oss.localroot {self.root(host)}
http.cert {folder}/host.pem
http.key {folder}/host.key
http.cadir {folder}/ca
""")
            if host != LATE_SITE:
                self.start("xrootd", name)
        (folder / "gridmap").touch()
        self.configure("closed_site", SITE_A, f"""
oss.localroot {self.root(SITE_A)}
xrootd.seclib libXrdSec.so
sec.protparm gsi -certdir:{folder}/ca -cert:{folder}/host.pem -key:{folder}/host.key
sec.protparm gsi -crl:0 -gmapopt:2 -gridmap:{folder}/gridmap
sec.protocol gsi
sec.protbind * only gsi
""")
        self.configure("token_site", TOKEN_SITE, f"oss.localroot {self.root(TOKEN_SITE)}\n{self.token_login}")
        self.start("xrootd", "token_site")
        self.put(CMSD_SERVER, "/store/ready")
        self.start("cmsd", "redirector")
        self.start("cmsd", "server")
        self.start("xrootd", "server")

    def configure_redirector(self, login=""):
        self.configure("redirector", REDIRECTOR, f"""
all.role manager
{self.manager}xrd.port {self.cmsd_port} if exec cmsd
cms.delay startup 1 lookup 1 qdl 2 servers 1
if exec xrootd
xrootd.fslib ++ {PLUGIN}
http.desthttps yes
http.header2cgi Authorization authz
xrootd.chksum max 2 adler32
xrootd.redirect {SITE_B}:{self.ports[SITE_B]} ? /store
{login}
fi
""")

    def make_certificates(self):
        def openssl(*args):
            subprocess.run(["openssl", *args], cwd=self.folder, check=True, capture_output=True)

        (self.folder / "ca").mkdir()
        new_key = ("-newkey", "rsa:2048", "-nodes")
        openssl("req", "-x509", *new_key, "-keyout", "ca.key", "-out", "ca/ca.pem", "-subj", "/CN=Test CA",
                "-addext", "keyUsage=critical,keyCertSign,cRLSign")
        openssl("rehash", "ca")
        # XRootD clients only compare DNS names.
        names = ",".join(f"IP:{host},DNS:{host}" for host in (REDIRECTOR, SITE_A, SITE_B, HTTPS_SITE, TOKEN_SITE))
        (self.folder / "extensions").write_text(f"subjectAltName={names}\nauthorityKeyIdentifier=keyid\n")
        for name in ("host", "user"):
            openssl("req", *new_key, "-keyout", f"{name}.key", "-out", f"{name}.csr", "-subj", f"/CN={name}")
            openssl("x509", "-req", "-in", f"{name}.csr", "-CA", "ca/ca.pem", "-CAkey", "ca.key", "-CAcreateserial",
                    "-out", f"{name}.pem", "-extfile", "extensions")
        proxy = self.folder / "proxy"
        proxy.write_text((self.folder / "user.pem").read_text() + (self.folder / "user.key").read_text())
        proxy.chmod(0o600)

    def root(self, host):
        return self.folder / "data" / host

    def put(self, host, lfn, content=None):
        path = self.root(host) / lfn.lstrip("/")
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(host if content is None else content)

    def configure(self, name, host, text):
        self.root(host).mkdir(parents=True, exist_ok=True)
        new = self.folder / f"{name}.new"
        new.write_text(f"""
all.export /
all.adminpath {self.folder}/{name}
all.pidpath {self.folder}/{name}
xrd.network nodnr
if exec xrootd
xrd.port {self.ports[host]}
xrd.protocol http:{self.ports[host]} libXrdHttp.so
fi
{text}""")
        new.rename(self.folder / f"{name}.cfg")  # a daemon may be reading the old one

    def start(self, daemon, name, **settings):
        # Settings of the caller must not change the tests.
        env = {k: v for k, v in os.environ.items() if not k.startswith(("XRD", "X509"))}
        env.update(settings)
        log = open(self.folder / f"{name}.{daemon}.log", "a")
        self.processes[daemon, name] = subprocess.Popen(
            [daemon, "-c", str(self.folder / f"{name}.cfg")], cwd=self.folder, env=env, stdout=log, stderr=log)
        log.close()

    def stop(self, daemon, name):
        process = self.processes.pop((daemon, name))
        process.send_signal(signal.SIGTERM)
        try:
            process.wait(20)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()

    def start_redirector(self, settings, token_login=False):
        """With `token_login`, root clients need a token, and HTTP clients use HTTPS."""
        self.https = token_login
        self.configure_redirector(self.token_login if token_login else "")
        self.metrics_path.unlink(missing_ok=True)
        (self.folder / "state").mkdir(exist_ok=True)
        self.start("xrootd", "redirector", **{
            "X509_USER_PROXY": str(self.folder / "proxy"),
            "X509_CERT_DIR": str(self.folder / "ca"),
            "XRD_CONNECTIONRETRY": "1",
            "XRD_CONNECTIONWINDOW": "1",
            "XRD_TIMEOUTRESOLUTION": "1",
            "XRD_OPENVERIFY_METRICS_INSTANCE": "test",
            "XRD_OPENVERIFY_METRICS_PATH": str(self.metrics_path),
            "XRD_OPENVERIFY_RUCIO": "1",
            "XRD_OPENVERIFY_RUCIO_ACCOUNT": "test",
            "XRD_OPENVERIFY_RUCIO_AUTH_URL": self.rucio.url,
            "XRD_OPENVERIFY_RUCIO_SELECT": "priority",
            "XRD_OPENVERIFY_RUCIO_URL": self.rucio.url,
            "STATE_DIRECTORY": str(self.folder / "state"),
            **settings,
        })
        wait_for("redirector", lambda: listening(REDIRECTOR, self.ports[REDIRECTOR]))
        if "XRD_OPENVERIFY_LOCATE" in settings:
            endpoints = sum(len(protocols) for protocols in self.rucio.sites.values())
            wait_for("sites in the locator", lambda: self.metric("locator_sites") == endpoints)
        wait_for("data server in cmsd", lambda: self.read("/store/ready") == CMSD_SERVER)

    def metric(self, name, **labels):
        """The sum of all series with these labels."""
        total = 0
        if self.metrics_path.exists():
            for line in self.metrics_path.read_text().splitlines():
                series, _, value = line.rpartition(" ")
                family, _, rest = series.partition("{")
                if family == f"xrootd_openverify_{name}" and all(f'{k}="{v}"' in rest for k, v in labels.items()):
                    total += float(value)
        return total

    def url(self, lfn):
        return f"root://{REDIRECTOR}:{self.ports[REDIRECTOR]}/{lfn}"

    def read(self, lfn, **settings):
        """The server that sent the file, or None."""
        done = subprocess.run(["xrdcp", "--silent", self.url(lfn), "-"], capture_output=True, text=True, timeout=90,
                              env={**os.environ, "X509_CERT_DIR": str(self.folder / "ca"),
                                   **({"BEARER_TOKEN": "secret"} if self.https else {}), **settings})
        return done.stdout if done.returncode == 0 else None

    def xrdfs(self, *command):
        """The output of a command, or None."""
        done = subprocess.run(["xrdfs", f"root://{REDIRECTOR}:{self.ports[REDIRECTOR]}", *command],
                              capture_output=True, text=True, timeout=90)
        return done.stdout if done.returncode == 0 else None

    def http(self, method, lfn, **headers):
        """Status and target of the redirect."""
        address = (REDIRECTOR, self.ports[REDIRECTOR])
        if self.https:
            context = ssl.create_default_context(cafile=self.folder / "ca/ca.pem")
            connection = http.client.HTTPSConnection(*address, context=context, timeout=90)
        else:
            connection = http.client.HTTPConnection(*address, timeout=90)
        connection.request(method, lfn, headers={k.replace("_", "-"): v for k, v in headers.items()})
        reply = connection.getresponse()
        connection.close()
        return reply.status, reply.getheader("Location", "")

    def close(self):
        for daemon, name in list(self.processes):
            self.stop(daemon, name)
        self.rucio.shutdown()
        self.token_site.shutdown()


def setUpModule():
    global cluster
    folder = pathlib.Path(tempfile.mkdtemp(prefix="openverify-"))
    cluster = Cluster(folder)


def tearDownModule():
    cluster.close()


class PluginTest(unittest.TestCase):
    """Each class restarts the redirector with its settings. Each test uses its own files."""

    settings = {}
    token_login = False

    @classmethod
    def setUpClass(cls):
        cluster.rucio.down = False
        cls.addClassCleanup(cluster.stop, "xrootd", "redirector")
        cluster.start_redirector(cls.settings, cls.token_login)

    def setUp(self):
        self.rucio = cluster.rucio
        self.folder = f"/store/mc/{type(self).__name__}/{self._testMethodName}"
        self.lfn = f"{self.folder}/1.root"
        self.a = f"{SITE_A}:{cluster.ports[SITE_A]}"
        self.b = f"{SITE_B}:{cluster.ports[SITE_B]}"
        self.https_site = f"{HTTPS_SITE}:{cluster.token_site.server_address[1]}"
        self.token_site = f"{TOKEN_SITE}:{cluster.ports[TOKEN_SITE]}"

    def tearDown(self):
        self.rucio.down = False
        self.assertIsNone(cluster.processes["xrootd", "redirector"].poll(), "the redirector stopped")

    def wait_for_metric(self, name, **labels):
        # The plugin writes its metrics once per second.
        wait_for(f"{name} {labels}", lambda: cluster.metric(name, **labels) > 0, 20)

    def assert_redirect(self, reply, endpoint, path):
        status, location = reply
        self.assertIn(status, (302, 307))
        self.assertTrue(location.startswith(f"https://{endpoint}{path}"), location)


class CommonTests:
    """For both modes of the locator."""

    def test_rucio_copy(self):
        cluster.put(SITE_A, self.lfn)
        cluster.put(CMSD_SERVER, self.lfn)
        self.rucio.replicas[self.lfn] = [self.a]
        self.assertEqual(cluster.read(self.lfn), SITE_A)
        self.assertEqual(cluster.read(self.lfn), SITE_A)
        self.wait_for_metric("open_outcome_total", outcome="rucio_verified")
        self.wait_for_metric("open_outcome_total", outcome="rucio_cache")

    def test_missing_rucio_copy_is_skipped(self):
        cluster.put(SITE_B, self.lfn)
        self.rucio.replicas[self.lfn] = [self.a, self.b]
        self.assertEqual(cluster.read(self.lfn), SITE_B)

    def test_empty_copy_is_skipped(self):
        cluster.put(SITE_A, self.lfn, "")
        cluster.put(SITE_B, self.lfn)
        self.rucio.replicas[self.lfn] = [self.a, self.b]
        self.assertEqual(cluster.read(self.lfn), SITE_B)

    def test_site_that_is_down_is_skipped(self):
        cluster.put(SITE_B, self.lfn)
        self.rucio.replicas[self.lfn] = [f"127.0.0.9:{free_port()}", self.b]
        self.assertEqual(cluster.read(self.lfn), SITE_B)

    def test_site_that_the_client_tried_is_skipped(self):
        cluster.put(SITE_A, self.lfn)
        cluster.put(SITE_B, self.lfn)
        self.rucio.replicas[self.lfn] = [self.a, self.b]
        self.assertEqual(cluster.read(f"{self.lfn}?tried={SITE_A}&triedrc=ioerr"), SITE_B)

    def test_site_prefix_in_the_request(self):
        cluster.put(SITE_A, self.lfn)
        self.rucio.replicas[self.lfn] = [self.a]
        self.assertEqual(cluster.read(f"/eos/cms{self.lfn}"), SITE_A)

    def test_no_good_rucio_copy_uses_cmsd(self):
        cluster.put(CMSD_SERVER, self.lfn)
        self.rucio.replicas[self.lfn] = [self.a, self.b]
        self.assertEqual(cluster.read(self.lfn), CMSD_SERVER)

    def test_not_in_rucio_uses_cmsd(self):
        cluster.put(CMSD_SERVER, self.lfn)
        self.assertEqual(cluster.read(self.lfn), CMSD_SERVER)

    def test_rucio_down_uses_cmsd(self):
        cluster.put(CMSD_SERVER, self.lfn)
        self.rucio.down = True
        self.assertEqual(cluster.read(self.lfn), CMSD_SERVER)

    def test_client_that_has_all_copies(self):
        """CMSSW sends resel if it can read the file and wants a second server. There is none, so it gets an error."""
        cluster.put(SITE_A, self.lfn)
        cluster.put(CMSD_SERVER, self.lfn)
        self.rucio.replicas[self.lfn] = [self.a]
        self.assertIsNone(cluster.read(f"{self.lfn}?tried={SITE_A}&triedrc=resel"))
        self.wait_for_metric("open_outcome_total", outcome="no_other_source")
        self.assertEqual(cluster.read(f"{self.lfn}?tried={SITE_A}&triedrc=ioerr"), CMSD_SERVER)

    def test_missing_file(self):
        self.assertIsNone(cluster.read(self.lfn))

    def test_requests_that_cmsd_answers(self):
        """Everything that is not an open for reading still works through cmsd."""
        source = cluster.folder / "upload"
        source.write_text("upload")
        on_disk = cluster.root(CMSD_SERVER) / self.lfn.lstrip("/")
        cluster.put(CMSD_SERVER, f"{self.folder}/other.root")
        subprocess.run(["xrdcp", "--silent", source, cluster.url(self.lfn)], check=True, timeout=90)
        self.assertEqual(on_disk.read_text(), "upload")
        self.assertIn("Size:   6", cluster.xrdfs("stat", self.lfn))
        self.assertIn("IsDir", cluster.xrdfs("stat", self.folder))
        # xrdfs asks where the folder is and lists it there.
        self.assertIn(self.lfn, cluster.xrdfs("ls", self.folder))
        self.assertIn(f":{cluster.ports[CMSD_SERVER]} ", cluster.xrdfs("locate", self.lfn))
        self.assertIn("adler32", cluster.xrdfs("query", "checksum", self.lfn))
        self.assertIsNotNone(cluster.xrdfs("statvfs", "/store"))
        self.assertIsNotNone(cluster.xrdfs("chmod", self.lfn, "rw-r--r--"))
        self.assertIsNotNone(cluster.xrdfs("truncate", self.lfn, "3"))
        self.assertEqual(on_disk.read_text(), "upl")
        self.assertIsNotNone(cluster.xrdfs("mv", self.lfn, f"{self.lfn}.new"))
        self.assertIsNotNone(cluster.xrdfs("rm", f"{self.lfn}.new"))
        self.assertFalse(on_disk.with_name("1.root.new").exists())
        self.assertIsNotNone(cluster.xrdfs("mkdir", f"{self.folder}/sub"))
        self.assertIsNotNone(cluster.xrdfs("rmdir", f"{self.folder}/sub"))
        cluster.xrdfs("prepare", "-s", self.lfn)
        cluster.xrdfs("xattr", f"{self.folder}/other.root", "list")
        for request in ("open_write", "stat", "locate", "checksum", "statfs", "modify", "prepare", "xattr"):
            self.wait_for_metric("requests_total", request=request)

    def test_http_rucio_copy(self):
        cluster.put(SITE_B, self.lfn)
        self.rucio.replicas[self.lfn] = [self.a, self.b]
        reply = cluster.http("GET", self.lfn)
        self.assert_redirect(reply, self.b, self.lfn)
        context = ssl.create_default_context(cafile=cluster.folder / "ca/ca.pem")
        site = http.client.HTTPSConnection(SITE_B, cluster.ports[SITE_B], context=context, timeout=30)
        site.request("GET", reply[1].split(self.b, 1)[1])
        self.assertEqual(site.getresponse().read().decode(), SITE_B)
        site.close()

    def test_http_requests_without_data(self):
        cluster.put(SITE_B, self.lfn)
        self.rucio.replicas[self.lfn] = [self.b]
        self.assert_redirect(cluster.http("HEAD", self.lfn), self.b, self.lfn)
        # The site returns the checksum.
        self.assert_redirect(cluster.http("HEAD", self.lfn, Want_Digest="adler32"), self.b, self.lfn)
        self.assert_redirect(cluster.http("PROPFIND", self.lfn, Depth="0"), self.b, self.lfn)
        self.wait_for_metric("requests_total", request="stat", result="rucio")

    def test_http_is_read_only(self):
        self.assertEqual(cluster.http("PUT", self.lfn, Content_Length="0")[0], 403)
        self.assertEqual(cluster.http("MKCOL", self.folder)[0], 403)
        self.wait_for_metric("requests_total", request="open_write", result="http_refused")
        self.wait_for_metric("requests_total", request="modify", result="http_refused")

    def test_http_token(self):
        cluster.put(HTTPS_SITE, self.lfn)
        self.rucio.replicas[self.lfn] = [self.https_site]
        reply = cluster.http("GET", self.lfn, Authorization="Bearer secret")
        self.assert_redirect(reply, self.https_site, self.lfn)
        other = f"{self.folder}/2.root"
        cluster.put(HTTPS_SITE, other)
        self.rucio.replicas[other] = [self.https_site]
        self.assertEqual(cluster.http("GET", other, Authorization="Bearer wrong")[0], 502)

    def test_token_in_the_url(self):
        cluster.put(TOKEN_SITE, self.lfn)
        self.rucio.replicas[self.lfn] = [self.token_site]
        self.assertEqual(cluster.read(f"{self.lfn}?authz=Bearer%20secret", BEARER_TOKEN="secret"), TOKEN_SITE)

    def test_http_without_rucio(self):
        self.rucio.down = True
        self.assertEqual(cluster.http("GET", self.lfn)[0], 504)

    def test_http_never_uses_cmsd(self):
        cluster.put(CMSD_SERVER, self.lfn)
        self.assertEqual(cluster.http("GET", self.lfn)[0], 502)


class ShadowTest(CommonTests, PluginTest):
    settings = {"XRD_OPENVERIFY_LOCATE": "shadow", "XRD_OPENVERIFY_LOCATE_PREFIX": "/store"}

    def test_locator_does_not_change_the_answer(self):
        cluster.put(SITE_A, self.lfn)
        self.assertIsNone(cluster.read(self.lfn))
        self.wait_for_metric("locator_lookups_total", protocol="root", locator="found")

    def test_transit(self):
        cluster.put(SITE_B, self.lfn)
        self.assertEqual(cluster.read(self.lfn), SITE_B)
        self.wait_for_metric("open_outcome_total", outcome="transit")


class LiveTest(CommonTests, PluginTest):
    settings = {"XRD_OPENVERIFY_LOCATE": "live"}

    def test_locator_before_cmsd(self):
        cluster.put(SITE_A, self.lfn)
        cluster.put(CMSD_SERVER, self.lfn)
        self.assertEqual(cluster.read(self.lfn), SITE_A)

    def test_directory_of_a_known_file(self):
        for name in ("1.root", "2.root"):
            cluster.put(SITE_A, f"{self.folder}/{name}")
            self.assertEqual(cluster.read(f"{self.folder}/{name}"), SITE_A)
        self.wait_for_metric("locator_via_total", protocol="root", via="directory", locator="found")

    def test_bad_copy_at_a_site(self):
        cluster.put(SITE_A, self.lfn, "")
        cluster.put(SITE_B, self.lfn)
        self.assertEqual(cluster.read(self.lfn), SITE_B)

    def test_site_with_its_own_paths(self):
        cluster.put(SITE_A, self.lfn.replace("/store/", "/store/tfc/"))
        self.assertEqual(cluster.read(self.lfn), SITE_A)

    def test_locator_without_rucio(self):
        cluster.put(SITE_B, self.lfn)
        self.rucio.down = True
        self.assertEqual(cluster.read(self.lfn), SITE_B)

    def test_stat(self):
        cluster.put(SITE_A, self.lfn)
        self.assertIn(f"Size:   {len(SITE_A)}", cluster.xrdfs("stat", self.lfn))
        self.wait_for_metric("requests_total", request="stat", result="locator")

    def test_http_locator(self):
        for method in ("GET", "HEAD", "PROPFIND"):
            lfn = f"{self.folder}/{method}/1.root"
            cluster.put(SITE_A, lfn)
            self.assert_redirect(cluster.http(method, lfn), self.a, lfn)
        self.wait_for_metric("requests_total", request="stat", result="locator")

    def test_http_locator_without_rucio(self):
        cluster.put(SITE_B, self.lfn)
        self.rucio.down = True
        self.assert_redirect(cluster.http("GET", self.lfn), self.b, self.lfn)

    def test_http_bad_copy_at_a_site(self):
        cluster.put(SITE_A, self.lfn, "")
        cluster.put(SITE_B, self.lfn)
        self.assert_redirect(cluster.http("GET", self.lfn), self.b, self.lfn)

    def test_http_locator_token(self):
        """The locator finds the file with its own certificate. The read check needs the token of the client."""
        cluster.put(HTTPS_SITE, self.lfn)
        reply = cluster.http("GET", self.lfn, Authorization="Bearer secret")
        self.assert_redirect(reply, self.https_site, self.lfn)
        other = f"{self.folder}/2.root"
        cluster.put(HTTPS_SITE, other)
        self.assertEqual(cluster.http("GET", other, Authorization="Bearer wrong")[0], 502)


class TokenLoginTest(PluginTest):
    """Root clients log in with a token, and HTTP clients use HTTPS."""

    settings = {"XRD_OPENVERIFY_LOCATE": "live"}
    token_login = True

    def test_token_of_the_login(self):
        cluster.put(TOKEN_SITE, self.lfn)
        self.rucio.replicas[self.lfn] = [self.token_site]
        self.assertEqual(cluster.read(self.lfn), TOKEN_SITE)

    def test_login_without_a_token(self):
        cluster.put(SITE_A, self.lfn)
        self.rucio.replicas[self.lfn] = [self.a]
        # XrdCl also looks for a token in $XDG_RUNTIME_DIR and /tmp, but not after a file that it cannot open.
        self.assertIsNone(cluster.read(self.lfn, BEARER_TOKEN="", BEARER_TOKEN_FILE="/dev/null/token"))

    def test_locator(self):
        cluster.put(SITE_A, self.lfn)
        self.assertEqual(cluster.read(self.lfn), SITE_A)

    def test_https(self):
        cluster.put(HTTPS_SITE, self.lfn)
        self.rucio.replicas[self.lfn] = [self.https_site]
        reply = cluster.http("GET", self.lfn, Authorization="Bearer secret")
        self.assert_redirect(reply, self.https_site, self.lfn)

    def test_https_locator(self):
        cluster.put(SITE_A, self.lfn)
        self.assert_redirect(cluster.http("GET", self.lfn), self.a, self.lfn)


class CountryTest(PluginTest):
    """All clients are in the US, like site B."""

    @classmethod
    def setUpClass(cls):
        database = cluster.folder / "countries.mmdb"
        database.write_bytes(country_database("US"))
        cls.settings = {
            "XRD_OPENVERIFY_GEOIP_DB": str(database),
            "XRD_OPENVERIFY_LOCATE": "live",
            "XRD_OPENVERIFY_RUCIO_SELECT": "geoip",
        }
        super().setUpClass()

    def new_file(self, number, *sites):
        """A new directory each time, so that the locator asks all sites."""
        lfn = f"{self.folder}/{number}/1.root"
        for site in sites:
            cluster.put(site, lfn)
        return lfn

    def test_locator(self):
        for number in range(5):
            self.assertEqual(cluster.read(self.new_file(number, SITE_A, SITE_B)), SITE_B)

    def test_http_locator(self):
        for number in range(5):
            lfn = self.new_file(number, SITE_A, SITE_B)
            self.assert_redirect(cluster.http("GET", lfn), self.b, lfn)

    def test_no_copy_in_the_country(self):
        self.assertEqual(cluster.read(self.new_file(0, SITE_A)), SITE_A)

    def test_bad_copy_in_the_country(self):
        cluster.put(SITE_B, self.lfn, "")
        cluster.put(SITE_A, self.lfn)
        self.assertEqual(cluster.read(self.lfn), SITE_A)


class RedirectorTest(PluginTest):
    """Rucio lists a redirector as the endpoint of site A."""

    settings = {"XRD_OPENVERIFY_LOCATE_REDIRECTORS": f"{SITE_A},127.0.0.1"}

    def test_it_is_the_last_choice(self):
        for site in SITE_A, SITE_B:
            cluster.put(site, self.lfn)
        self.rucio.replicas[self.lfn] = [self.a, self.b]
        self.assertEqual(cluster.read(self.lfn), SITE_B)

    def test_it_has_the_only_copy(self):
        cluster.put(SITE_A, self.lfn)
        self.rucio.replicas[self.lfn] = [self.a]
        self.assertEqual(cluster.read(self.lfn), SITE_A)

    def test_a_check_for_cmsd_does_not_count(self):
        """Files from cmsd may come from another federation."""
        cluster.put(CMSD_SERVER, self.lfn)
        self.rucio.down = True
        self.assertEqual(cluster.read(self.lfn), CMSD_SERVER)
        self.rucio.down = False
        # cmsd knows its server by the address of the connection.
        self.rucio.replicas[self.lfn] = [f"127.0.0.1:{cluster.ports[CMSD_SERVER]}"]
        self.assertEqual(cluster.read(self.lfn), CMSD_SERVER)
        self.wait_for_metric("verify_probes_total", source="rucio", host="127.0.0.1", result="success")


class SilentServerTest(PluginTest):
    """Redirectors of sites send stats to a server that accepts connections and does not reply."""

    settings = {
        "XRD_CONNECTIONWINDOW": "120",  # the default, so that XrdCl does not give up on the server before the locator
        "XRD_OPENVERIFY_LOCATE": "live",
        "XRD_OPENVERIFY_LOCATE_TIMEOUT": "3",
    }

    @classmethod
    def setUpClass(cls):
        silent = socket.create_server((SILENT_SERVER, 0))
        cls.addClassCleanup(silent.close)
        cluster.start("xrootd", "late_site")
        cls.addClassCleanup(cluster.stop, "xrootd", "late_site")
        cls.good, cls.silent = (LATE_SITE, cluster.ports[LATE_SITE]), silent.getsockname()
        cls.redirector, other = SiteRedirector(cls.good), SiteRedirector(cls.silent)
        for rse, redirector in ("T2_ONE_SILENT", cls.redirector), ("T2_SILENT", other):
            cls.addClassCleanup(redirector.server_close)
            cls.addClassCleanup(redirector.shutdown)
            cluster.rucio.sites[rse] = [endpoint("root", *redirector.server_address)]
            cls.addClassCleanup(cluster.rucio.sites.pop, rse)
        super().setUpClass()

    def read_next(self, exists=True):
        """A new directory each time, so that the locator asks all sites."""
        self.count = getattr(self, "count", 0) + 1
        lfn = f"{self.folder}/{self.count}/1.root"
        if exists:
            cluster.put(LATE_SITE, lfn)
        return cluster.read(lfn)

    def test_silent_server(self):
        self.assertEqual(self.read_next(), LATE_SITE)
        self.redirector.servers = [self.silent, self.good]
        for _ in range(2):
            self.assertEqual(self.read_next(), LATE_SITE)
        self.assertIsNone(self.read_next(exists=False))
        self.wait_for_metric("locator_site_answers_total", rse="T2_ONE_SILENT", result="absent")
        self.assertEqual(cluster.metric("locator_site_answers_total", rse="T2_ONE_SILENT", result="no_reply"), 0)
        # After its only server, the redirector of the other site has no more.
        self.wait_for_metric("locator_site_answers_total", rse="T2_SILENT", result="absent")


class RestartTest(PluginTest):
    """Starts while Rucio is down."""

    settings = {"XRD_OPENVERIFY_LOCATE": "live"}

    @classmethod
    def setUpClass(cls):
        (cluster.folder / "state/openverify-sites.json").unlink(missing_ok=True)
        cluster.start_redirector(cls.settings)
        cluster.stop("xrootd", "redirector")
        cluster.rucio.down = True
        cls.addClassCleanup(cluster.stop, "xrootd", "redirector")
        cluster.start_redirector(cls.settings)

    def test_sites_are_kept(self):
        self.rucio.down = True
        cluster.put(SITE_A, self.lfn)
        self.assertEqual(cluster.read(self.lfn), SITE_A)


class OptionsTest(PluginTest):
    """Prefixes, direct redirects, the audit and the order by country, without the locator."""

    @classmethod
    def setUpClass(cls):
        cls.audit = cluster.folder / "audit.jsonl"
        cls.settings = {
            "XRD_OPENVERIFY_AUDIT": "1",
            "XRD_OPENVERIFY_AUDIT_INCLUDE_SKIPPED": "1",
            "XRD_OPENVERIFY_AUDIT_PATH": str(cls.audit),
            "XRD_OPENVERIFY_AUDIT_TRACE_PERCENT": "100",
            "XRD_OPENVERIFY_DIRECT_SERVER": "1",
            "XRD_OPENVERIFY_RUCIO_IGNORE_PREFIX": "/store/ignore",
            "XRD_OPENVERIFY_RUCIO_SELECT": "geoip",
            "XRD_OPENVERIFY_SKIP_PREFIX": "/store/skip",
        }
        super().setUpClass()

    def records(self, lfn, suffix=""):
        path = pathlib.Path(f"{self.audit}{suffix}")
        return [r for r in map(json.loads, path.read_text().splitlines()) if r["lfn"] == lfn]

    def test_ignored_prefix(self):
        lfn = "/store/ignore/1.root"
        cluster.put(SITE_A, lfn)
        cluster.put(CMSD_SERVER, lfn)
        self.rucio.replicas[lfn] = [self.a]
        self.assertEqual(cluster.read(lfn), CMSD_SERVER)
        self.assertEqual([r["reason"] for r in self.records(lfn)], ["skipped"])

    def test_skipped_prefix(self):
        """There is no check, so the client is sent to an empty file."""
        lfn = "/store/skip/1.root"
        cluster.put(CMSD_SERVER, lfn, "")
        self.assertEqual(cluster.read(lfn), "")
        self.wait_for_metric("open_outcome_total", outcome="skip")
        self.assertEqual(self.records(lfn), [])

    def test_audit(self):
        cluster.put(CMSD_SERVER, self.lfn)
        self.rucio.replicas[self.lfn] = [self.a]
        self.assertEqual(cluster.read(f"{self.lfn}?tried={SITE_B}&triedrc=ioerr"), CMSD_SERVER)
        record, = self.records(self.lfn)
        self.assertEqual((record["reason"], record["disposition"]), ("exhausted", "verified"))
        self.assertTrue(record["cmsd_host"].endswith(f":{cluster.ports[CMSD_SERVER]}"), record)
        self.assertTrue(self.records(self.lfn, ".trace.jsonl"))
        self.assertEqual(self.audit.stat().st_mode & 0o777, 0o600)

    def test_direct_server(self):
        """The server that cmsd names redirects to site A. The client is sent there at once."""
        lfn = "/store/moved/1.root"
        cluster.put(CMSD_SERVER, lfn)
        cluster.put(SITE_A, lfn)
        self.assertEqual(cluster.read(lfn, XRD_REDIRECTLIMIT="1"), SITE_A)
        self.assertTrue(self.records(lfn)[0]["data_server"].startswith(SITE_A))

    def test_client_without_a_country(self):
        cluster.put(SITE_A, self.lfn)
        self.rucio.replicas[self.lfn] = [self.a]
        self.assertEqual(cluster.read(self.lfn), SITE_A)
        self.wait_for_metric("rucio_geo_total", level="unknown")


class ObserveTest(PluginTest):
    """Nothing changes for clients."""

    settings = {"XRD_OPENVERIFY_OBSERVE": "1"}

    def test_rucio_is_not_used(self):
        cluster.put(SITE_A, self.lfn)
        cluster.put(CMSD_SERVER, self.lfn)
        self.rucio.replicas[self.lfn] = [self.a]
        self.assertEqual(cluster.read(self.lfn), CMSD_SERVER)

    def test_bad_copy_is_only_counted(self):
        cluster.put(CMSD_SERVER, self.lfn, "")
        self.assertEqual(cluster.read(self.lfn), "")
        self.wait_for_metric("verify_failures_total", reason="openverify_empty_file")


class RecoveryTest(PluginTest):
    """Sites that were down are used again."""

    settings = {
        "XRD_OPENVERIFY_LOCATE": "live",
        "XRD_OPENVERIFY_EWMA_ALPHA_FAIL": "0.9",
        "XRD_OPENVERIFY_EWMA_ALPHA_SUCCESS": "0.9",
        "XRD_OPENVERIFY_MIN_ATTEMPTS": "2",
        "XRD_OPENVERIFY_PROBE_COOLDOWN": "3",
    }

    def read_next(self):
        """A new file each time, with copies at the late site and at site B."""
        self.count = getattr(self, "count", 0) + 1
        lfn = f"{self.folder}/{self.count}.root"
        cluster.put(LATE_SITE, lfn)
        cluster.put(SITE_B, lfn)
        self.rucio.replicas[lfn] = [f"{LATE_SITE}:{cluster.ports[LATE_SITE]}", self.b]
        return cluster.read(lfn)

    def test_bad_site(self):
        for _ in range(5):
            self.assertEqual(self.read_next(), SITE_B)
        self.wait_for_metric("redirects_avoided_total", reason="quarantine")
        cluster.start("xrootd", "late_site")
        self.addCleanup(cluster.stop, "xrootd", "late_site")
        wait_for("recovery of the site", lambda: self.read_next() == LATE_SITE)

    def found_at_site_a(self, protocol):
        """A new directory each time, so that the locator asks all sites."""
        self.count = getattr(self, "count", 0) + 1
        lfn = f"{self.folder}/{self.count}/1.root"
        cluster.put(SITE_A, lfn)
        if protocol == "root":
            return cluster.read(lfn) == SITE_A
        return cluster.http("GET", lfn)[1].startswith(f"https://{self.a}{lfn}")

    def check_locator(self, protocol, instead=None):
        """Site A is avoided while it is down, or replaced by another server, and used again after that."""
        cluster.stop("xrootd", "site_a")
        if instead:
            cluster.start("xrootd", instead)
        try:
            for _ in range(3):
                self.assertFalse(self.found_at_site_a(protocol))
            self.wait_for_metric("locator_site_avoided", protocol=protocol, rse="T2_DE_A")
        finally:
            if instead:
                cluster.stop("xrootd", instead)
            cluster.start("xrootd", "site_a")
        wait_for("recovery of the site", lambda: self.found_at_site_a(protocol))

    def test_locator_site_that_is_down(self):
        self.check_locator("root")

    def test_http_locator_site_that_is_down(self):
        self.check_locator("davs")

    def test_locator_site_that_refuses_the_login(self):
        self.check_locator("root", instead="closed_site")


class SlowServerTest(PluginTest):
    settings = {"XRD_OPENVERIFY_VERIFY_TIMEOUT": "4"}

    def test_checks_do_not_wait_for_each_other(self):
        server = SlowServer(SITE_A, cluster.ports[SITE_A])
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        lfns = [f"{self.folder}/{n}.root" for n in range(8)]
        for lfn in lfns:
            cluster.put(SITE_A, lfn)
            self.rucio.replicas[lfn] = ["{}:{}".format(*server.server_address)]
        with concurrent.futures.ThreadPoolExecutor(len(lfns)) as pool:
            self.assertEqual(list(pool.map(cluster.read, lfns)), [SITE_A] * len(lfns))
        wait_for("all checks", lambda: cluster.metric("verify_probes_total", source="rucio", result="success") == 8, 20)
        self.assertEqual(cluster.metric("verify_probes_total", source="rucio", result="failure"), 0)


class LoadTest(PluginTest):
    settings = {
        "XRD_OPENVERIFY_MAX_INFLIGHT": "2",
        "XRD_OPENVERIFY_MAX_INFLIGHT_PER_HOST": "1",
        "XRD_OPENVERIFY_MAX_WAITERS": "1",
        "XRD_OPENVERIFY_VERIFY_TIMEOUT": "4",
    }

    def read_all(self, lfns):
        with concurrent.futures.ThreadPoolExecutor(len(lfns)) as pool:
            return list(pool.map(cluster.read, lfns))

    def test_one_check_for_many_clients(self):
        cluster.put(SITE_A, self.lfn)
        self.rucio.replicas[self.lfn] = [self.a]
        self.assertEqual(self.read_all([self.lfn] * 20), [SITE_A] * 20)
        self.wait_for_metric("verify_probes_total", source="rucio", host=SITE_A)
        time.sleep(2)  # for a count that is not written yet
        self.assertEqual(cluster.metric("verify_probes_total", source="rucio", host=SITE_A), 1)

    def test_full_queue(self):
        """Two sites accept connections but never reply, so their checks take all the slots."""
        good = [f"{self.folder}/good{n}.root" for n in range(6)]
        slow = [f"{self.folder}/slow{n}.root" for n in range(3)]
        for lfn in good + slow:
            cluster.put(SITE_B, lfn)
            self.rucio.replicas[lfn] = [self.b]
        with socket.create_server(("127.0.0.8", 0)) as one, socket.create_server(("127.0.0.9", 0)) as two:
            for lfn, server in zip(slow, (one, two, one)):
                self.rucio.replicas[lfn].insert(0, "{}:{}".format(*server.getsockname()))
            with concurrent.futures.ThreadPoolExecutor(2) as pool:
                first = pool.map(cluster.read, slow[:2])
                time.sleep(1)
                # One check per site at a time, so this client gets the other copy. The queue has room for one
                # client. The others are sent to the site without a check.
                self.assertEqual(self.read_all(good + slow[2:]), [SITE_B] * 7)
                self.assertEqual(list(first), [SITE_B] * 2)
        self.wait_for_metric("redirects_avoided_total", reason="host_busy")
        self.wait_for_metric("queue_admissions_total", result="queue_full")
        self.wait_for_metric("open_outcome_total", outcome="rucio_unverified")


if __name__ == "__main__":
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    if os.geteuid() == 0:
        sys.exit("XRootD does not run as root. Use another user.")
    PLUGIN = str(pathlib.Path(sys.argv.pop(1)).resolve(strict=True))
    passed = unittest.main(verbosity=2, exit=False).result.wasSuccessful()
    if cluster and passed:
        shutil.rmtree(cluster.folder)
    elif cluster:
        print("Logs:", cluster.folder, file=sys.stderr)
    sys.exit(not passed)
