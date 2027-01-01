#!/usr/bin/env python3
"""Measures how long the redirector takes to answer an open, on loopback addresses.

Usage: benchmark.py <path to libXrdOfsOpenVerify.so>

Uses the servers of run.py and prints JSON. The client speaks the root protocol itself, so a time is the time from
the request to the redirect, without the login and without the open at the site. There is no network delay, so
this is the cost of the software. Over a real network, add the round trips to Rucio and to the site.
"""

import concurrent.futures
import json
import pathlib
import socket
import statistics
import struct
import sys
import tempfile
import threading
import time

import run

FILES = 500


class Client:
    """One logged-in connection."""

    def __init__(self, host, port):
        self.socket = socket.create_connection((host, port), timeout=60)
        self.socket.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        self.socket.sendall(struct.pack(">5i", 0, 0, 0, 4, 2012))
        self.reply()
        self.socket.sendall(struct.pack(">2sHi8sBBBBi", b"\0\1", 3007, 1, b"bench", 0, 0, 5, 0, 0))
        assert self.reply()[0] == 0

    def receive(self, size):
        data = b""
        while len(data) < size:
            part = self.socket.recv(size - len(data))
            if not part:
                raise ConnectionError("closed by the server")
            data += part
        return data

    def reply(self):
        _, status, size = struct.unpack(">2sHi", self.receive(8))
        return status, self.receive(size)

    def open(self, lfn):
        """Milliseconds until the redirect, and its target."""
        path = f"/{lfn}".encode()
        request = struct.pack(">2sHHH12si", b"\0\1", 3010, 0, 0x10, b"", len(path)) + path
        start = time.perf_counter()
        self.socket.sendall(request)
        status, body = self.reply()
        elapsed = (time.perf_counter() - start) * 1000
        if status == 4005:  # wait
            time.sleep(struct.unpack(">i", body[:4])[0])
            return self.open(lfn)
        assert status == 4004, (lfn, status, body)
        port, = struct.unpack(">i", body[:4])
        return elapsed, f"{body[4:].decode()}:{port}"  # the port is -1 after a full URL


class Cluster(run.Cluster):
    plugin = True

    def configure(self, name, host, text):
        if not self.plugin:
            text = text.replace(f"xrootd.fslib ++ {run.PLUGIN}\n", "")
        super().configure(name, host, text)


def summary(times):
    cuts = statistics.quantiles(times, n=100)
    return {"opens": len(times), "p50_ms": round(cuts[49], 3), "p95_ms": round(cuts[94], 3),
            "p99_ms": round(cuts[98], 3)}


def measure(client, lfns, port):
    times = []
    for lfn in lfns:
        elapsed, target = client.open(lfn)
        assert f":{port}" in target, (lfn, target)
        times.append(elapsed)
    return summary(times)


def main():
    # Otherwise each reply of the fake Rucio waits 40 ms for a delayed TCP ACK.
    run.FakeRucio.Handler.disable_nagle_algorithm = True
    run.PLUGIN = str(pathlib.Path(sys.argv[1]).resolve())
    cluster = Cluster(pathlib.Path(tempfile.mkdtemp(prefix="openverify-benchmark-")))
    results = {}
    try:
        port, site = cluster.ports[run.REDIRECTOR], cluster.ports[run.SITE_B]
        good, bad = (f"{host}:{cluster.ports[host]}" for host in (run.SITE_B, run.SITE_A))

        def files(name, *copies):
            lfns = [f"/store/mc/{name}/{i}.root" for i in range(FILES)]
            for lfn in lfns:
                cluster.put(run.SITE_B, lfn)
                cluster.rucio.replicas[lfn] = list(copies)
            return lfns

        known = [f"/store/mc/cmsd/{i}.root" for i in range(FILES)]
        for lfn in known:
            cluster.put(run.CMSD_SERVER, lfn)
        cluster.plugin = False
        cluster.start_redirector({})
        client = Client(run.REDIRECTOR, port)
        with concurrent.futures.ThreadPoolExecutor(50) as pool:  # cmsd looks for a new file for a second
            list(pool.map(lambda lfn: Client(run.REDIRECTOR, port).open(lfn), known))
        results["cmsd_known_location"] = measure(client, known, cluster.ports[run.CMSD_SERVER])
        cluster.stop("xrootd", "redirector")

        cluster.plugin = True
        # The bad site stays out of quarantine, to measure the checks themselves.
        cluster.start_redirector({"XRD_OPENVERIFY_MIN_ATTEMPTS": "1000000"})
        client = Client(run.REDIRECTOR, port)
        first = files("good", good)
        measure(client, files("warmup", good), site)
        results["first_open"] = measure(client, first, site)
        results["repeated_open"] = measure(client, first, site)
        second = files("bad", bad, good)
        results["first_open_bad_copy"] = measure(client, second, site)
        results["repeated_open_bad_copy"] = measure(client, second, site)

        # Many clients open one new file at the same moment.
        count = 200
        lfn = files("shared", good)[0]
        clients = [Client(run.REDIRECTOR, port) for _ in range(count)]
        time.sleep(2)  # metrics are written once per second
        before = {m: cluster.metric(m) for m in ("verify_probes_total", "opens_total")}
        barrier = threading.Barrier(count)

        def together(c):
            barrier.wait()
            return c.open(lfn)[0]

        with concurrent.futures.ThreadPoolExecutor(count) as pool:
            times = list(pool.map(together, clients))
        time.sleep(3)
        results["same_file_at_once"] = {
            **summary(times), "checks": cluster.metric("verify_probes_total") - before["verify_probes_total"],
            "opens_seen": cluster.metric("opens_total") - before["opens_total"]}

        # Answers per second from the cache.
        count, seconds = 16, 5
        clients = [Client(run.REDIRECTOR, port) for _ in range(count)]
        end = time.monotonic() + seconds

        def loop(c):
            done = 0
            while time.monotonic() < end:
                c.open(first[done % 50])
                done += 1
            return done

        with concurrent.futures.ThreadPoolExecutor(count) as pool:
            results["cached_opens_per_second"] = round(sum(pool.map(loop, clients)) / seconds)
        cluster.stop("xrootd", "redirector")

        # With the default settings, count the checks until the bad site is left out.
        cluster.start_redirector({})
        client = Client(run.REDIRECTOR, port)
        time.sleep(2)
        measure(client, files("quarantine", bad, good), site)
        time.sleep(3)
        host = {"host": run.SITE_A}
        results["quarantine"] = {
            "opens": FILES, "checks_of_bad_site": cluster.metric("verify_probes_total", **host),
            "skipped": cluster.metric("redirects_avoided_total", reason="quarantine")}
    finally:
        cluster.close()
    print(json.dumps(results, indent=2))


if __name__ == "__main__":
    main()
