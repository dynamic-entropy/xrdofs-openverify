# XrdOfsOpenVerify

An XRootD plugin for redirectors. It checks that a copy of a file can be read before it sends a client there.

A normal redirector sends a client to a server that says it has the file, also if the file there is empty or cannot be
read. OpenVerify first opens the file and reads its first and last byte. If that fails, it tries the
next copy. It compares no checksum.

The [website](https://dynamic-entropy.github.io/xrdofs-openverify/) explains the design with diagrams and measurements.

## How it works

For each file that a client opens to read, the plugin looks for copies in this order:

1. In Rucio, if it is configured.
2. At the sites themselves, with the optional [locator](docs/locator.md).
3. With cmsd, like a normal redirector. HTTP clients skip this step.

It sends the client to the first copy that passes the check. Results are cached for a short time, and sites that often
fail are avoided until they work again. If nothing can be checked, for example because too many checks are running, the
client can still get an unchecked redirect. See [Request handling](docs/request-handling.md).

## Installation

There are RPMs for EL9 and EL10 on x86_64. They need XRootD 6, and version 6.2 or later for HTTP clients.

```bash
sudo tee /etc/yum.repos.d/openverify.repo <<EOF
[openverify]
name=OpenVerify
baseurl=https://dynamic-entropy.github.io/yum/el$(rpm -E %rhel)/x86_64
enabled=1
gpgcheck=0
EOF
sudo dnf install xrdofs-openverify
```

Load the plugin in the configuration of the redirector, and restart the daemon:

```
xrootd.fslib ++ libXrdOfsOpenVerify.so
```

## Configuration

Settings are environment variables of the daemon, for example in `sudo systemctl edit xrootd@clustered`.

Start in observe mode. It checks the redirects of cmsd and writes metrics, but does not change any redirect:

```ini
[Service]
Environment=XRD_OPENVERIFY_OBSERVE=1
Environment=XRD_OPENVERIFY_METRICS_PATH=/var/lib/node_exporter/textfile/openverify.prom
```

Then replace `XRD_OPENVERIFY_OBSERVE` with the settings for Rucio:

```ini
Environment=XRD_OPENVERIFY_RUCIO=1
Environment=XRD_OPENVERIFY_RUCIO_ACCOUNT=your_account
Environment=X509_USER_PROXY=/path/to/proxy
Environment=X509_CERT_DIR=/etc/grid-security/certificates
```

CMS global redirectors also need `XRD_OPENVERIFY_SKIP_PREFIX=/store/test/xrootd`, see [SAM tests](docs/sam-aaa.md).

## Documentation

| Page | Content |
|------|---------|
| [Configuration](docs/configuration.md) | Settings and their defaults |
| [Request handling](docs/request-handling.md) | Rucio, cmsd and HTTP, and what happens if checks fail |
| [Locator](docs/locator.md) | Finding files that are not in Rucio, without cmsd |
| [Metrics](docs/prometheus.md) | Prometheus metrics, queries and Grafana dashboards |
| [Troubleshooting](docs/troubleshooting.md) | Symptoms, log messages and what to do |
| [Audit log](docs/audit.md) | A record of the files that only cmsd found |
| [SAM tests](docs/sam-aaa.md) | The test files of CMS under `/store/test/xrootd` |

## Development

You need a C++20 compiler, CMake 3.15 or later, and the development packages of XRootD 6, libcurl 7.68 or later,
nlohmann-json 3.2 or later and libmaxminddb. One unit test also needs a GeoIP database. On EL9 and EL10, enable EPEL,
CRB and the [XRootD repository](https://xrootd.web.cern.ch/repo/stable/), then install:

```bash
sudo dnf install cmake gcc-c++ make xrootd-server-devel libcurl-devel nlohmann-json-devel libmaxminddb-devel geolite2-country
```

Then build:

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=RelWithDebInfo
cmake --build build --parallel
```

Run the unit tests, and the integration tests with real XRootD servers on the local machine:

```bash
ctest --test-dir build --output-on-failure
python3 tests/integration/run.py build/libXrdOfsOpenVerify.so
```

The integration tests need the server and client packages of XRootD 6.2 or later, `openssl` and a user other than root.
GitHub runs all tests for each pull request.

To release a version, set it in `xrdofs-openverify.spec` and push the tag `v<version>`. GitHub then builds, tests and
publishes the RPMs. To only build an RPM, run `./build-all-rpms.sh`.

The website is in `site/` and is published by a push to `master`.

## License

[MIT](LICENSE)
