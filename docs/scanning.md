# Scanning and modules

Profiles select module families; individual settings control network behavior.
All discovered targets are rechecked against scope.

## Discovery

Discovery supports bounded CIDR expansion, DNS records, reverse and wildcard
DNS, RDAP, optional ICMP/TCP/UDP liveness, IPv6, ARP, virtual hosts, and offline
imports for passive DNS, certificate transparency, packet traits, and historical
URLs. With `discovery.enable_live_historical_harvest`, bounded live harvests
cover the Wayback CDX API, the Common Crawl index (collection metadata plus one
result page), and the OTX URL list, always limited to in-scope hosts. Timeouts
are not treated as proof that a host is dead.

## Port and service enumeration

TCP connect and UDP scanning are bounded by configured ports, timeouts, and
per-host concurrency. Banner and protocol responses feed service and CPE
fingerprinting. Raw techniques require explicit configuration and platform
privileges; connect fallback behavior remains evidence-labelled.

UDP service probes include DNS, NTP, SNMP, TFTP, IKE, RPC/Portmap, NetBIOS
Name Service, SIP, mDNS, SSDP, and RADIUS authentication/accounting. Each
probe is sent only to an in-scope configured UDP port and requires a
protocol-shaped response before the service is recorded.

## HTTP and TLS

The HTTP pipeline supports bounded crawling, first-party JavaScript analysis,
API discovery, directory enumeration with wildcard baselining, technology
detection, redirect safety, source-map analysis, optional cookie jars,
operator-supplied authenticated sessions, screenshots, HTTP/3 confirmation,
and selected gRPC reflection.

Normal HTTP enumeration sends safe methods and records evidence indicators; it
does not claim active vulnerability exploitation.

## Specialized protocols

Opt-in modules cover SMB/LDAP/SNMP capability discovery, cloud/container and
database endpoints, and read-only SSH/FTP/SMTP capabilities. SSH enumeration
records the server identification and the KEX, host-key, cipher, MAC, and
compression algorithms from its KEXINIT and reports publicly deprecated
algorithms. Configure each family independently and provide credentials only
through environment or secret-manager references where supported.

## Passive intelligence

`passive_intel.enabled` is the master switch: a provider runs only when it is
listed in `passive_intel.sources` (or switched on with
`passive_intel.provider_controls`) inside a configuration where passive
intelligence is enabled. Credentials never belong in YAML. Each provider reads
its own environment variable (`SHODAN_API_KEY`, `CENSYS_API_ID` plus
`CENSYS_API_SECRET`, `SECURITYTRAILS_API_KEY`, `VIRUSTOTAL_API_KEY`,
`GITHUB_TOKEN`, `GITLAB_TOKEN`, `PASTE_MONITOR_URL`, and so on); `wayback`,
`bucket`, and `circl_cve` need none. `configs/passive-intel.example.yaml` is a
commented, runnable starting point covering every source and its credential,
provider controls, version pins, and pacing.

Supported providers include VirusTotal, Shodan, Censys, SecurityTrails, FOFA,
Hunter.io, WhoisXML API, Have I Been Pwned, GitHub, GitLab, DNSDB, CIRCL CVE
Search, and configured offline/unauthenticated sources. Provider controls offer
enable overrides, version pins, pacing, retry bounds, quota discovery, and
local or explicit remote diagnostics. Run `make doctor` for the offline
preflight (it names missing variables without printing values) and
`make doctor-remote` only when a bounded provider probe is authorized. A validated provider response can be
reused within `passive_intel.cache_ttl_seconds` (default 300; `0` disables
reuse), and a cached body is still recorded as this scan's evidence with its
provider attribution.

## Advanced enumeration

The enumeration pipeline additionally provides:

- **Structured SNMP MIB walking.** When `specialized.enable_snmp_mib_walk` is
  set and an operator supplies community strings, bounded RFC 1213 and
  HOST-RESOURCES-MIB subtrees are walked to inventory interfaces, IP and route
  tables, ARP caches, mounted storage, installed software, and running
  processes. Default communities are never guessed.
- **Extended database enumeration.** Non-intrusive handshakes and version
  extraction cover Cassandra (9042), ClickHouse (8123/9000), InfluxDB (8086),
  Oracle TNS (1521), and MSSQL (1433) alongside MySQL, PostgreSQL, and Redis.
- **Cloud storage discovery.** `specialized.enable_cloud_bucket_discovery`
  derives bounded candidate names from the target domain and checks AWS S3,
  Azure Blob, Google Cloud Storage, and DigitalOcean Spaces for anonymous
  listing.
- **CDN, WAF, and load-balancer fingerprinting.** Edge providers and load
  balancers are identified passively from response headers and cookies,
  including decoding of F5 BIG-IP persistence cookies.
- **Web authentication and token analysis.** OIDC/OAuth and SAML metadata,
  SSO provider identification, MFA prompt heuristics, and passive JWT checks
  for `alg=none`, missing signatures, and missing or expired claims.
- **Passive web misconfiguration analysis.** Captured responses are analyzed for
  CORS misconfigurations, clickjacking exposure, and missing cookie security
  attributes.

## Findings and prioritization

Imported NVD, Nuclei, OpenVAS, and Nessus evidence can be correlated with CPEs,
KEV, EPSS, and public-exploit indicators. Risk scores, exposure chains, and
recommendations are deterministic and preserve uncertainty.

## Tier 4

Intrusive checks require a second authorization boundary. See
[Tier 4 active testing](tier4_active_testing.md) for technique names and the
honest runner-status matrix.
