#!/usr/bin/env python3
"""Integration tests: real XRootD daemons and clients around the plugin.

Usage: run.py <path to libXrdOfsOpenVerify.so> [unittest options]

Needs xrootd, cmsd, xrdcp, xrdfs and openssl, and a user other than root. Everything runs on loopback
addresses: a redirector with the plugin and its cmsd, one data server that cmsd knows, two sites that only
Rucio or the locator can find, and a fake Rucio. Files that are found nowhere go to site B, like to the transit
redirector in production. Each file contains the address of its server.
"""

import http.client
import http.server
import json
import os
import pathlib
import re
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest

PLUGIN = ""
folders = []
REDIRECTOR = "127.0.0.1"
CMSD_SERVER = "127.0.0.2"
SITE_A = "127.0.0.3"
SITE_B = "127.0.0.4"


def free_port():
    with socket.socket() as s:
        s.bind(("", 0))
        return s.getsockname()[1]


def xrootd_version():
    text = subprocess.run(["xrootd", "-v"], capture_output=True, text=True)
    major, minor = re.search(r"v?(\d+)\.(\d+)", text.stdout + text.stderr).groups()
    return int(major), int(minor)


needs_full_url_redirects = unittest.skipIf(
    shutil.which("xrootd") and xrootd_version() < (6, 2), "HTTP redirects to a full URL need XRootD 6.2")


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


class FakeRucio(http.server.ThreadingHTTPServer):
    """Knows the replicas in `replicas` (lfn -> list of endpoints in order of priority) and both sites."""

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
                host, port = sites[name]
                wan = {"wan": {"read": 1}}
                protocols = [{"scheme": s, "hostname": host, "port": port, "prefix": "/", "domains": wan}
                             for s in ("root", "davs")]
                self.reply(200, [{"rse": name, "protocols": protocols}])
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
        self.ports = {host: free_port() for host in (REDIRECTOR, CMSD_SERVER, SITE_A, SITE_B)}
        self.cmsd_port = free_port()
        self.metrics_path = folder / "metrics.prom"
        self.make_certificates()
        self.rucio.sites = {"T2_A": (SITE_A, self.ports[SITE_A]), "T2_B": (SITE_B, self.ports[SITE_B])}

        manager = f"all.manager {REDIRECTOR}:{self.cmsd_port}\n"
        self.configure("redirector", REDIRECTOR, f"""
all.role manager
{manager}xrd.port {self.cmsd_port} if exec cmsd
cms.delay startup 1 lookup 1 qdl 2 servers 1
if exec xrootd
xrootd.fslib ++ {PLUGIN}
http.desthttps yes
xrootd.redirect {SITE_B}:{self.ports[SITE_B]} ? /store
fi
""")
        self.configure("server", CMSD_SERVER, f"all.role server\n{manager}oss.localroot {self.root(CMSD_SERVER)}\n")
        for name, host in (("site_a", SITE_A), ("site_b", SITE_B)):
            self.configure(name, host, f"""
oss.localroot {self.root(host)}
http.cert {folder}/host.pem
http.key {folder}/host.key
http.cadir {folder}/ca
""")
            self.start("xrootd", name)
        self.put(CMSD_SERVER, "/store/ready")
        self.start("cmsd", "redirector")
        self.start("cmsd", "server")
        self.start("xrootd", "server")

    def make_certificates(self):
        def openssl(*args):
            subprocess.run(["openssl", *args], cwd=self.folder, check=True, capture_output=True)

        (self.folder / "ca").mkdir()
        new_key = ("-newkey", "rsa:2048", "-nodes")
        openssl("req", "-x509", *new_key, "-keyout", "ca.key", "-out", "ca/ca.pem", "-subj", "/CN=Test CA",
                "-addext", "keyUsage=critical,keyCertSign,cRLSign")
        openssl("rehash", "ca")
        (self.folder / "extensions").write_text(
            f"subjectAltName=IP:{SITE_A},IP:{SITE_B}\nauthorityKeyIdentifier=keyid\n")
        for name in ("host", "user"):
            openssl("req", *new_key, "-keyout", f"{name}.key", "-out", f"{name}.csr", "-subj", f"/CN={name}")
            openssl("x509", "-req", "-in", f"{name}.csr", "-CA", "ca/ca.pem", "-CAkey", "ca.key", "-CAcreateserial",
                    "-out", f"{name}.pem", "-extfile", "extensions")
        proxy = self.folder / "proxy"
        proxy.write_text((self.folder / "user.pem").read_text() + (self.folder / "user.key").read_text())
        proxy.chmod(0o600)

    def root(self, host):
        return self.folder / "data" / host

    def put(self, host, lfn):
        path = self.root(host) / lfn.lstrip("/")
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(host)

    def configure(self, name, host, text):
        self.root(host).mkdir(parents=True, exist_ok=True)
        (self.folder / f"{name}.cfg").write_text(f"""
all.export /store
all.adminpath {self.folder}/{name}
all.pidpath {self.folder}/{name}
xrd.network nodnr
if exec xrootd
xrd.port {self.ports[host]}
xrd.protocol http:{self.ports[host]} libXrdHttp.so
fi
{text}""")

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

    def start_redirector(self, locate):
        self.metrics_path.unlink(missing_ok=True)
        self.start("xrootd", "redirector", **{
            "X509_USER_PROXY": str(self.folder / "proxy"),
            "X509_CERT_DIR": str(self.folder / "ca"),
            "XRD_CONNECTIONRETRY": "1",
            "XRD_CONNECTIONWINDOW": "1",
            "XRD_TIMEOUTRESOLUTION": "1",
            "XRD_OPENVERIFY_LOCATE": locate,
            "XRD_OPENVERIFY_LOCATE_PREFIX": "/store",
            "XRD_OPENVERIFY_METRICS_INSTANCE": "test",
            "XRD_OPENVERIFY_METRICS_PATH": str(self.metrics_path),
            "XRD_OPENVERIFY_RUCIO": "1",
            "XRD_OPENVERIFY_RUCIO_ACCOUNT": "test",
            "XRD_OPENVERIFY_RUCIO_AUTH_URL": self.rucio.url,
            "XRD_OPENVERIFY_RUCIO_SELECT": "priority",
            "XRD_OPENVERIFY_RUCIO_URL": self.rucio.url,
        })
        wait_for("redirector", lambda: listening(REDIRECTOR, self.ports[REDIRECTOR]))
        wait_for("sites in the locator", lambda: self.metric('locator_sites{protocol="davs"}') == 2)
        wait_for("data server in cmsd", lambda: self.read("/store/ready") == CMSD_SERVER)

    def metric(self, series):
        """The value of a series, 0 if there is none."""
        if self.metrics_path.exists():
            for line in self.metrics_path.read_text().splitlines():
                name, _, value = line.rpartition(" ")
                if name.replace(',xrootd_instance="test"', "") == f"xrootd_openverify_{series}":
                    return float(value)
        return 0

    def url(self, lfn):
        return f"root://{REDIRECTOR}:{self.ports[REDIRECTOR]}/{lfn}"

    def read(self, lfn):
        """The server that sent the file, or None."""
        done = subprocess.run(["xrdcp", "--silent", self.url(lfn), "-"], capture_output=True, text=True, timeout=90)
        return done.stdout if done.returncode == 0 else None

    def http_get(self, lfn):
        """Status and target of the redirect."""
        connection = http.client.HTTPConnection(REDIRECTOR, self.ports[REDIRECTOR], timeout=90)
        connection.request("GET", lfn)
        reply = connection.getresponse()
        connection.close()
        return reply.status, reply.getheader("Location", "")

    def close(self):
        for daemon, name in list(self.processes):
            self.stop(daemon, name)
        self.rucio.shutdown()


class PluginTest(unittest.TestCase):
    """Tests for both modes of the locator. Each test uses its own files."""

    locate = ""

    @classmethod
    def setUpClass(cls):
        if not cls.locate:
            raise unittest.SkipTest("only the subclasses run")
        cls.folder = pathlib.Path(tempfile.mkdtemp(prefix="openverify-"))
        folders.append(cls.folder)
        try:
            cls.cluster = Cluster(cls.folder)
            cls.addClassCleanup(cls.cluster.close)
            cls.cluster.start_redirector(cls.locate)
        except BaseException:
            cls.print_logs()
            raise

    @classmethod
    def print_logs(cls):
        for log in sorted(cls.folder.glob("*.log")):
            print(f"=== {log.name}", *log.read_text(errors="replace").splitlines()[-60:], sep="\n", file=sys.stderr)

    def setUp(self):
        self.rucio = self.cluster.rucio
        self.lfn = f"/store/mc/{self._testMethodName}/1.root"
        self.a = f"{SITE_A}:{self.cluster.ports[SITE_A]}"
        self.b = f"{SITE_B}:{self.cluster.ports[SITE_B]}"

    def tearDown(self):
        self.rucio.down = False
        self.assertIsNone(self.cluster.processes["xrootd", "redirector"].poll(), "the redirector stopped")


class CommonTests:
    def test_rucio_copy(self):
        self.cluster.put(SITE_A, self.lfn)
        self.cluster.put(CMSD_SERVER, self.lfn)
        self.rucio.replicas[self.lfn] = [self.a]
        self.assertEqual(self.cluster.read(self.lfn), SITE_A)

    def test_missing_rucio_copy_is_skipped(self):
        self.cluster.put(SITE_B, self.lfn)
        self.rucio.replicas[self.lfn] = [self.a, self.b]
        self.assertEqual(self.cluster.read(self.lfn), SITE_B)

    def test_site_that_is_down_is_skipped(self):
        self.cluster.put(SITE_B, self.lfn)
        self.rucio.replicas[self.lfn] = [f"127.0.0.9:{free_port()}", self.b]
        self.assertEqual(self.cluster.read(self.lfn), SITE_B)

    def test_no_good_rucio_copy_uses_cmsd(self):
        self.cluster.put(CMSD_SERVER, self.lfn)
        self.rucio.replicas[self.lfn] = [self.a, self.b]
        self.assertEqual(self.cluster.read(self.lfn), CMSD_SERVER)

    def test_not_in_rucio_uses_cmsd(self):
        self.cluster.put(CMSD_SERVER, self.lfn)
        self.assertEqual(self.cluster.read(self.lfn), CMSD_SERVER)

    def test_rucio_down_uses_cmsd(self):
        self.cluster.put(CMSD_SERVER, self.lfn)
        self.rucio.down = True
        self.assertEqual(self.cluster.read(self.lfn), CMSD_SERVER)

    def test_missing_file(self):
        self.assertIsNone(self.cluster.read(self.lfn))

    @needs_full_url_redirects
    def test_http_rucio_copy(self):
        self.cluster.put(SITE_B, self.lfn)
        self.rucio.replicas[self.lfn] = [self.a, self.b]
        status, location = self.cluster.http_get(self.lfn)
        self.assertIn(status, (302, 307))
        self.assertTrue(location.startswith(f"https://{self.b}{self.lfn}"), location)
        context = ssl.create_default_context(cafile=self.folder / "ca/ca.pem")
        site = http.client.HTTPSConnection(SITE_B, self.cluster.ports[SITE_B], context=context, timeout=30)
        site.request("GET", location.split(self.b, 1)[1])
        self.assertEqual(site.getresponse().read().decode(), SITE_B)
        site.close()

    def test_http_without_rucio(self):
        self.rucio.down = True
        self.assertEqual(self.cluster.http_get(self.lfn)[0], 504)

    def test_http_never_uses_cmsd(self):
        self.cluster.put(CMSD_SERVER, self.lfn)
        self.assertEqual(self.cluster.http_get(self.lfn)[0], 502)


class ShadowTest(CommonTests, PluginTest):
    locate = "shadow"

    def test_locator_only_compares(self):
        self.cluster.put(SITE_A, self.lfn)
        self.assertIsNone(self.cluster.read(self.lfn))
        wait_for("comparison", lambda: self.cluster.metric(
            'locator_lookups_total{protocol="root",cmsd="missing",locator="found"}') >= 1)

    def test_transit(self):
        self.cluster.put(SITE_B, self.lfn)
        self.assertEqual(self.cluster.read(self.lfn), SITE_B)
        wait_for("count", lambda: self.cluster.metric('open_outcome_total{outcome="transit"}') >= 1)

    def test_locator_agrees_with_cmsd(self):
        self.cluster.put(CMSD_SERVER, self.lfn)
        self.cluster.put(SITE_A, self.lfn)
        self.assertEqual(self.cluster.read(self.lfn), CMSD_SERVER)
        wait_for("comparison", lambda: self.cluster.metric(
            'locator_lookups_total{protocol="root",cmsd="found",locator="found"}') >= 1)


class LiveTest(CommonTests, PluginTest):
    locate = "live"

    def test_locator_before_cmsd(self):
        self.cluster.put(SITE_A, self.lfn)
        self.cluster.put(CMSD_SERVER, self.lfn)
        self.assertEqual(self.cluster.read(self.lfn), SITE_A)

    def test_locator_without_rucio(self):
        self.cluster.put(SITE_B, self.lfn)
        self.rucio.down = True
        self.assertEqual(self.cluster.read(self.lfn), SITE_B)

    def test_stat(self):
        self.cluster.put(SITE_A, self.lfn)
        server = f"root://{REDIRECTOR}:{self.cluster.ports[REDIRECTOR]}"
        done = subprocess.run(["xrdfs", server, "stat", self.lfn], capture_output=True, text=True, timeout=90)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertRegex(done.stdout, rf"Size: +{len(SITE_A)}\b")

    @needs_full_url_redirects
    def test_http_locator(self):
        self.cluster.put(SITE_A, self.lfn)
        status, location = self.cluster.http_get(self.lfn)
        self.assertIn(status, (302, 307))
        self.assertTrue(location.startswith(f"https://{self.a}{self.lfn}"), location)


if __name__ == "__main__":
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    if os.geteuid() == 0:
        sys.exit("XRootD does not run as root. Use another user.")
    PLUGIN = str(pathlib.Path(sys.argv.pop(1)).resolve(strict=True))
    passed = unittest.main(verbosity=2, exit=False).result.wasSuccessful()
    for folder in folders:
        if passed:
            shutil.rmtree(folder)
        else:
            print("Logs:", folder, file=sys.stderr)
    sys.exit(not passed)
