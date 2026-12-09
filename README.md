# Wazuh + Suricata Network Intrusion Detection

A containerized network intrusion detection stack: **Suricata 7** inspects
traffic on a monitored network segment, and **Wazuh 4.14** collects,
correlates and visualizes its alerts, with MITRE ATT&CK mapping. Everything
runs from one Docker Compose file, and all configuration lives in
version-controlled files under `config/`.

The stack ships with a small simulated environment (a target host and an
attack-simulation host) to exercise the detections end to end. Every scenario
below was run against this stack and the listed alerts were observed.

## Contents

1. [Features](#features)
2. [Architecture](#architecture)
3. [Quick start](#quick-start)
4. [Repository layout](#repository-layout)
5. [Detection rules](#detection-rules)
6. [How an alert flows](#how-an-alert-flows)
7. [Attack scenarios](#attack-scenarios)
8. [Detection gaps](#detection-gaps)
9. [Using the dashboard](#using-the-dashboard)
10. [Implementation notes](#implementation-notes)
11. [Troubleshooting](#troubleshooting)
12. [Operations reference](#operations-reference)
13. [Security notice](#security-notice)

---

## Features

- **Network IDS:** Suricata in passive (af-packet) mode on a dedicated bridge,
  with the Emerging Threats Open ruleset plus custom rules (53,151 rules).
- **SIEM pipeline:** Wazuh manager ingests Suricata's `eve.json`, applies a
  custom rule tree, and ships alerts to the Wazuh indexer (OpenSearch) over TLS.
- **Custom detections:** threshold-based port-scan and SSH brute-force
  signatures, plus low-severity protocol-visibility rules (ICMP, DNS, HTTP,
  HTTPS, TCP), tuned to keep alert volume low.
- **MITRE ATT&CK mapping:** T1046 (Network Service Discovery), T1110 (Brute
  Force), T1018 (Remote System Discovery).
- **Configuration as code:** every config file is on the host under
  `config/<service>/` and bind-mounted; nothing is edited inside containers.
- **Full TLS** between manager, indexer and dashboard with a private CA.

---

## Architecture

```
 ┌──────────────────┐     traffic      ┌──────────────────┐
 │ attack-sim       │ ───────────────▶ │ target           │
 │ 172.30.0.30      │                  │ 172.30.0.20      │
 │ Debian: nmap,    │                  │ Alpine: OpenSSH, │
 │ ssh, dig, curl   │                  │ python3          │
 └────────┬─────────┘                  └─────────┬────────┘
          └────────── br-monitored bridge ───────┘
                        172.30.0.0/24
                             │  af-packet capture (passive copy)
                             ▼
                 ┌───────────────────────┐
                 │ suricata (host net)   │  53,151 rules → eve.json
                 └───────────┬───────────┘
                             │  shared volume: suricata-logs (read-only for Wazuh)
                             ▼
                 ┌───────────────────────┐
                 │ wazuh.manager   .11   │  logcollector → analysisd → alerts.json
                 │                       │  → Filebeat
                 └───────────┬───────────┘
                             │  HTTPS (mutual TLS)
                             ▼
                 ┌───────────────────────┐
                 │ wazuh.indexer   .10   │  OpenSearch: wazuh-alerts-4.x-YYYY.MM.DD
                 └───────────┬───────────┘
                             │  HTTPS
                             ▼
                 ┌───────────────────────┐
                 │ wazuh.dashboard .12   │  https://localhost
                 └───────────────────────┘
```

| Service | Image | Address | Ports |
|---|---|---|---|
| `wazuh.indexer` | `wazuh/wazuh-indexer:4.14.8` | 172.30.0.10 | 9200 |
| `wazuh.manager` | `wazuh/wazuh-manager:4.14.8` | 172.30.0.11 | 1514, 1515, 55000 |
| `wazuh.dashboard` | `wazuh/wazuh-dashboard:4.14.8` | 172.30.0.12 | 443 → 5601 |
| `suricata` | `jasonish/suricata:7.0` | host network | sniffs `br-monitored` |
| `target` | `alpine:latest` | 172.30.0.20 | SSH 22 |
| `attack-sim` | `debian:latest` | 172.30.0.30 | — |

**IDS, not IPS.** Suricata watches a copy of the traffic and never blocks;
every alert carries `"action":"allowed"`. Turning it into an IPS would mean
running it inline (NFQUEUE or af-packet IPS mode) with `drop` rules. Wazuh's
own response feature, Active Response, needs a Wazuh agent on the protected
host. Neither is configured here.

---

## Quick start

### Prerequisites

- Docker Engine with Compose V2, on Linux (tested on Arch Linux under WSL2).
- About 4 GB of free RAM (the indexer alone takes 1 GB of heap).
- The indexer needs a higher memory-map limit:
  ```sh
  sudo sysctl -w vm.max_map_count=262144
  ```
  Make it permanent with a file in `/etc/sysctl.d/`.
- Port 443, 9200, 1514, 1515 and 55000 free on the host.

### 1. Generate certificates

Certificates are not committed. Generate a private CA and node certificates
for the IPs in `config/certs.yml`:

```sh
docker compose -f generate-indexer-certs.yml run --rm generator
sudo chmod 644 certs/*
```

Mode `644` lets the indexer (UID 1000), manager (UID 999) and dashboard
(UID 1000) all read the same files; see
[Implementation notes](#implementation-notes). The generator runs as root, so
`sudo` may be needed.

### 2. Start the stack

```sh
docker compose up -d
```

Allow 1–2 minutes: the indexer initializes its security index on first
start, and `target` / `attack-sim` install their packages each time they are
created.

### 3. Check health

```sh
docker compose ps                                                     # 6 services Up
curl -sk -u admin:admin 'https://172.30.0.10:9200/_cluster/health?pretty'
docker exec suricata grep "rules successfully loaded" /var/log/suricata/suricata.log
```

- Cluster status **yellow** is expected on a single node (one audit-log
  replica cannot be placed); green is fine too.
- Suricata should report `53151 rules successfully loaded, 0 rules failed`.

### 4. Open the dashboard

Browse to **https://localhost**, accept the self-signed certificate, and log
in with `admin` / `admin`.

### 5. Generate a first alert

```sh
docker exec attack-sim ping -c 4 172.30.0.20
```

Within about 15 seconds, Wazuh rule **100111** ("ICMP traffic from
172.30.0.30 to 172.30.0.20") appears under **Threat Hunting → Events**.

---

## Repository layout

```
.
├── docker-compose.yml                 # the whole stack
├── generate-indexer-certs.yml         # one-shot certificate generator
├── config/
│   ├── certs.yml                      # node names and IPs for certificate SANs
│   ├── suricata/rules/local.rules     # custom Suricata rules
│   ├── wazuh_indexer/wazuh.indexer.yml
│   ├── wazuh_manager/
│   │   ├── wazuh_manager.conf         # ossec.conf, incl. the eve.json input
│   │   ├── local_rules.xml            # custom Wazuh rules
│   │   └── local_internal_options.conf
│   └── wazuh_dashboard/opensearch_dashboards.yml
└── certs/                             # generated, git-ignored
```

| Host file | Container path |
|---|---|
| `config/suricata/rules/local.rules` | `suricata:/custom-rules/local.rules` (read-only) |
| `config/wazuh_manager/wazuh_manager.conf` | `wazuh.manager:/wazuh-config-mount/etc/ossec.conf` |
| `config/wazuh_manager/local_rules.xml` | `wazuh.manager:/var/ossec/etc/rules/local_rules.xml` |
| `config/wazuh_manager/local_internal_options.conf` | `wazuh.manager:/var/ossec/etc/local_internal_options.conf` |
| `config/wazuh_indexer/wazuh.indexer.yml` | `wazuh.indexer:/usr/share/wazuh-indexer/config/opensearch.yml` |
| `config/wazuh_dashboard/opensearch_dashboards.yml` | `wazuh.dashboard:/usr/share/wazuh-dashboard/config/opensearch_dashboards.yml` |

After editing a rule file, restart the service that reads it:
`docker compose restart suricata` or `docker compose restart wazuh.manager`.

---

## Detection rules

### Suricata — `config/suricata/rules/local.rules`

Custom rules use SIDs in the locally reserved range (1000000–1999999) and the
Emerging Threats message style `LOCAL <CATEGORY> ...`.

| SID | Message | Logic |
|---|---|---|
| 1000002 | `LOCAL SCAN Possible TCP SYN Port Scan` | ≥ 20 bare SYNs from one source to `$HOME_NET` within 10 s |
| 1000003 | `LOCAL SCAN Possible SSH Brute Force Attempt` | ≥ 5 SYNs from one source to port 22 within 60 s |
| 1000101 | `LOCAL POLICY ICMP Traffic Observed` | any ICMP |
| 1000102 | `LOCAL POLICY DNS Query Observed (UDP/53)` | any UDP to port 53 |
| 1000103 | `LOCAL POLICY HTTP Connection Attempt (TCP/80)` | SYN to port 80 |
| 1000104 | `LOCAL POLICY HTTPS Connection Attempt (TCP/443)` | SYN to port 443 |
| 1000105 | `LOCAL POLICY TCP Connection Attempt (SYN)` | any SYN; at most 1 alert per source per minute |

Anatomy of the SSH rule:

```
alert tcp any any -> $HOME_NET 22 (msg:"LOCAL SCAN Possible SSH Brute Force Attempt";
  flags:S,12; threshold: type both, track by_src, count 5, seconds 60;
  classtype:attempted-admin; sid:1000003; rev:2;)
```

| Part | Meaning |
|---|---|
| `alert tcp any any -> $HOME_NET 22` | action, protocol, source address/port, direction, destination |
| `flags:S,12` | exactly SYN; `,12` ignores the CWR/ECE bits some stacks set |
| `threshold: type both, track by_src, count 5, seconds 60` | count per source IP; alert once when 5 matches occur within 60 s, then stay quiet for the rest of the window |
| `classtype:attempted-admin` | category; sets priority 1 |
| `sid` / `rev` | unique signature ID and revision |

**Tuning choices.** The HTTP/HTTPS rules match only the opening SYN, so one
connection attempt is one alert (without `flags:S` they alert on every packet
in both directions). The generic TCP rule is rate-limited to one alert per
source per minute; without it, a 1,000-port scan produces about 1,000 alerts
and the stack's own internal traffic floods the index. The scan itself is
still reported by the threshold rule 1000002.

### Wazuh — `config/wazuh_manager/local_rules.xml`

```
86600  level 0   built-in: any Suricata eve.json event
 └── 86601  level 3   built-in: Suricata event_type "alert"
      └── 100200  level 5   Suricata: <signature>            (every Suricata alert)
           ├── 100101  level 8   Network port scan detected        SID 1000002   T1046
           ├── 100102  level 10  Possible SSH brute force attack   SID 1000003   T1110
           ├── 100103  level 10  Emerging Threats scan signature   ^ET SCAN      T1046
           ├── 100111  level 3   ICMP traffic                      SID 1000101   T1018
           ├── 100112  level 5   DNS query                         SID 1000102
           ├── 100113  level 5   HTTP connection attempt           SID 1000103
           ├── 100114  level 5   HTTPS connection attempt          SID 1000104
           └── 100115  level 3   TCP connection attempt            SID 1000105   T1046
```

- Wazuh walks down the tree and reports the deepest matching rule; among
  siblings the first match wins. That is why the specific rules are children
  of 100200 rather than of 86601: as siblings, 100200 would always win.
- Each child matches the Suricata SID exactly, for example
  `<field name="alert.signature_id">^1000003$</field>`; the anchors stop
  `1000003` from also matching `10000031`.
- `flow`, `dns`, `tls` and `stats` events stop at level-0 rules, so normal
  traffic metadata creates no alerts.
- Alerts are stored from level 3 up (`<log_alert_level>3</log_alert_level>`).

---

## How an alert flows

1. `attack-sim` sends packets to `target` across `br-monitored`.
2. Suricata, on the host network namespace, captures a copy of every packet
   on that bridge with af-packet. `-k none` disables checksum validation,
   because virtual interfaces leave checksums to (absent) NIC offload.
3. A rule matches; Suricata appends an `alert` event to
   `/var/log/suricata/eve.json`:
   ```json
   {"event_type":"alert","in_iface":"br-monitored","src_ip":"172.30.0.30","dest_ip":"172.30.0.20",
    "dest_port":22,"proto":"TCP","alert":{"action":"allowed","signature_id":1000003,
    "signature":"LOCAL SCAN Possible SSH Brute Force Attempt",
    "category":"Attempted Administrator Privilege Gain","severity":1}}
   ```
4. The file lives on the `suricata-logs` volume, mounted read-only in the
   manager. **logcollector** tails it (`<log_format>json</log_format>`).
5. **analysisd** decodes the JSON (fields appear as `data.*` in the
   dashboard) and evaluates the rule tree.
6. Matching alerts go to `/var/ossec/logs/alerts/alerts.json`, and
   **Filebeat** ships them to the indexer.
7. The dashboard queries `wazuh-alerts-*`.

End-to-end latency is typically 5–15 seconds. Log files are in UTC; the
dashboard shows the browser's time zone.

---

## Attack scenarios

Run from the repository root. `docker exec attack-sim <cmd>` runs inside the
attack-simulation container. Results below are from a test run on
2026-12-09; each scenario was run after a pause of over 60 seconds, so no
threshold or rate-limit window was still open.

### Summary

| # | Scenario | Command | Wazuh alerts observed |
|---|---|---|---|
| 1 | SYN port scan | `nmap -sS -T4 172.30.0.20` | 100101, 100113, 100114, 100115 |
| 2 | ICMP echo | `ping -c 4 172.30.0.20` | 100111 ×2 |
| 3 | DNS query | `dig @172.30.0.20 example.com +tries=1 +time=2` | 100112 |
| 4 | HTTP request | `curl http://172.30.0.20/` (with a test web server) | 100113, 100115, 100200 (ET INFO Python SimpleHTTP ServerBanner) |
| 5 | HTTPS attempt | `curl -k https://172.30.0.20/` | 100114, 100115 |
| 6 | SSH brute force | 7 wrong passwords with `sshpass` | **100102**, 100115, 100200 ×3 (SSH protocol anomalies) |
| 7 | Successful SSH login | 1 correct password | 100115 only — see [gaps](#detection-gaps) |
| 8 | Aggressive scan | `nmap -A -T4 172.30.0.20` | 100101, **100102**, 100111 ×2, 100113, 100114, 100115, 100200 ×10 (ICMPv4 unknown code) |
| 9 | Xmas scan | `nmap -sX -T4 172.30.0.20` | none — see [gaps](#detection-gaps) |
| 10 | UDP scan | `nmap -sU --top-ports 20 -T4 172.30.0.20` | 100112, 100200 (ET DOS Possible SSDP Amplification Scan) |

### 1. TCP SYN port scan — T1046

A SYN ("half-open") scan sends only the first packet of the TCP handshake: a
`SYN/ACK` reply means open, `RST` means closed, silence means filtered. The
connection never completes, so applications on the target never log it, but
on the wire it is hundreds of SYNs from one source in under a second.

```sh
docker exec attack-sim nmap -sS -T4 172.30.0.20
```

nmap probes the 1,000 most common ports in about 0.3 s and finds `22/tcp
open`. Suricata fires SID 1000002 once (after the 20th SYN in 10 s) → Wazuh
**100101** (level 8). The scan also touches ports 80 and 443 and trips the
rate-limited generic SYN rule, which adds 100113, 100114 and one 100115.

### 2–5. Protocol visibility

```sh
docker exec attack-sim ping -c 4 172.30.0.20                                  # → 100111
docker exec attack-sim dig @172.30.0.20 example.com +tries=1 +time=2          # → 100112

docker exec -d target python3 -m http.server 80                               # temporary web server
docker exec attack-sim curl -s -o /dev/null -w '%{http_code}\n' http://172.30.0.20/   # → 100113
docker exec target pkill -f http.server

docker exec attack-sim curl -vk --max-time 3 https://172.30.0.20/             # → 100114
```

- `target` runs no DNS server; `dig` times out, but the query crosses the
  wire and that is all the rule needs.
- Nothing listens on 443 either; `curl` reports *connection refused*, but
  the SYN still matches 1000104.
- The HTTP test also triggers an Emerging Threats rule,
  `ET INFO Python SimpleHTTP ServerBanner`, which identifies the server
  software from its response headers.

### 6. SSH password brute force — T1110

Each SSH login attempt is a new TCP connection to port 22, so a burst of
guesses is visible on the network even though the passwords themselves are
encrypted.

```sh
docker exec attack-sim sh -c 'for p in 123456 admin root toor letmein qwerty password; do echo "trying $p"; sshpass -p $p ssh -o StrictHostKeyChecking=no -o ConnectTimeout=3 root@172.30.0.20 true && echo "SUCCESS: $p"; done'
```

The fifth connection within 60 s fires SID 1000003 → Wazuh **100102**
(level 10, Credential Access / Brute Force).

Later attempts end with `Connection closed` or `Connection reset`: OpenSSH 10
on the target applies **PerSourcePenalties** and refuses a source after failed
logins. The target's own log shows it:

```sh
docker logs -f --tail 0 target
# Failed password for root from 172.30.0.30 port 38228 ssh2
# drop connection #0 from [172.30.0.30]:49386 on [172.30.0.20]:22 penalty: failed authentication
```

The aborted handshakes also produce Suricata protocol-anomaly alerts
(`SURICATA SSH invalid banner`, `SURICATA Applayer Detect protocol only one
direction`) under 100200.

### 7. Successful login

```sh
docker exec attack-sim sh -c 'sshpass -p "Password123!" ssh -o StrictHostKeyChecking=no root@172.30.0.20 "echo LOGGED IN as \$(whoami) on \$(hostname)"'
```

Wait 60 s after scenario 6 so the OpenSSH penalty expires. The output is
`LOGGED IN as root on target`. The network sees one connection: below the
brute-force threshold, and encrypted, so it cannot be told apart from a failed
one. Only the generic 100115 fires.

### 8. Aggressive scan — version and OS detection

`nmap -A` combines a SYN scan, service version probes (`-sV`), OS
fingerprinting (`-O`), default scripts (`-sC`) and a traceroute.

```sh
docker exec attack-sim nmap -A -T4 172.30.0.20
```

It takes about 12 s and triggers most rules at once. Two results are worth
noting:

- **100102 (SSH brute force) fires although no password was tried.** Version
  detection and scripts open more than five connections to port 22. The
  rule counts connections, so this is a false positive by design and shows the
  limit of threshold-based signatures.
- OS detection sends ICMP packets with deliberately invalid codes, which
  Suricata reports as `SURICATA ICMPv4 unknown code` (10 alerts, under 100200).

---

## Detection gaps

Knowing what is *not* detected matters as much as the alerts.

- **Stealth scans (`-sX`, `-sN`, `-sF`) raise no alert.** They send FIN,
  NULL or Xmas flag combinations instead of SYN. The custom scan rule matches
  only SYNs, and the Emerging Threats rules that would catch these do not
  apply (next point). A signature only catches what it describes.
- **Most Emerging Threats scan rules cannot fire, so Wazuh 100103 stays
  silent.** Suricata's default `HOME_NET` is `192.168.0.0/16, 10.0.0.0/8,
  172.16.0.0/12`, which contains `attack-sim` (172.30.0.30). Most ET rules are
  written `$EXTERNAL_NET -> $HOME_NET`, so traffic from an "internal" source
  never matches; for example `ET SCAN Potential SSH Scan` (SID 2001219). That
  is why the custom rules use `any` as source. Fix for a real deployment: set
  `HOME_NET` to the protected ranges only. Not applied or tested here.
- **Encrypted content and successful logins.** Suricata sees SSH connections
  but not credentials or outcomes. A **Wazuh agent on the target** (host-based
  detection) would see `Failed password` / `Accepted password` and fire
  Wazuh's built-in SSH authentication and "brute force followed by success"
  rules. No agent is deployed, so every alert shows agent `wazuh.manager`
  (ID 000).

---

## Using the dashboard

Open **https://localhost** and use the **☰** menu:

| Menu path | Use |
|---|---|
| **Threat intelligence → Threat Hunting** | Alert overview with charts; the **Events** tab lists alerts |
| **Explore → Discover** | Raw search over `wazuh-alerts-*` |
| **Threat intelligence → MITRE ATT&CK** | Alerts by tactic and technique |

The home page only shows counts by severity; all custom rules are level
3–10, so most appear under *Low* (0–6) and *Medium* (7–11).

### Useful queries (DQL)

| Query | Shows |
|---|---|
| `rule.groups:suricata` | All Suricata alerts |
| `rule.id:(100101 or 100102)` | Scans and brute force |
| `rule.id:(100111 or 100112 or 100113 or 100114 or 100115)` | Protocol visibility rules |
| `data.src_ip:172.30.0.30 or data.dest_ip:172.30.0.30` | Only simulated attack traffic |
| `rule.level >= 8` | Higher-severity alerts |
| `rule.mitre.id:T1110` | By MITRE technique |
| `data.alert.signature_id:1000003` | By Suricata SID |

Useful columns: `rule.id`, `rule.level`, `rule.description`, `data.src_ip`,
`data.dest_ip`, `data.dest_port`, `data.alert.signature`.

Some policy alerts come from the stack itself (the manager fetching updates
over HTTPS, the dashboard connecting to the manager, package downloads by the
test containers). Filter on the `attack-sim` address to hide them.

### Watching live from a terminal

```sh
docker exec suricata tail -f /var/log/suricata/fast.log                                  # Suricata alerts
docker exec wazuh-suricata-lab-wazuh.manager-1 tail -f /var/ossec/logs/alerts/alerts.log # Wazuh alerts
docker logs -f --tail 0 target                                                           # target's SSH log
docker exec suricata tail -f /var/log/suricata/eve.json | jq -c 'select(.event_type=="alert") | {src_ip, dest_ip, dest_port, sig: .alert.signature}'
```

---

## Implementation notes

Issues found while building the stack, and how the configuration handles them.

| Issue | Resolution |
|---|---|
| Indexer 4.14.8 reads certs from `config/certs/` and its config from `config/opensearch.yml`; older guides' paths are silently ignored and the node falls back to demo certificates | Mounts use `/usr/share/wazuh-indexer/config/certs/` and `.../config/opensearch.yml` |
| `plugins.security.check_sn` is rejected by OpenSearch 2.19 | Not set |
| Filebeat 7.10 adds a `_type` field when the indexer reports its real version (2.19), and every alert is rejected with HTTP 400 | `compatibility.override_main_response_version: true` makes the indexer report 7.10.2 |
| `wazuh-certs-generator` writes IP-only SANs, so hostname verification fails | All TLS clients connect by IP (`https://172.30.0.10:9200`) |
| Indexer, manager and dashboard run as different UIDs and share certificate files | Certificates are mode 644 (the "insecure permissions" warning is expected) |
| A Compose network `name:` is not the Linux interface name, so Suricata cannot find the bridge | `driver_opts: com.docker.network.bridge.name: br-monitored` pins it |
| The Suricata image chowns `/etc/suricata` at start, and a read-only mount there causes a restart loop | Custom rules are mounted at `/custom-rules/` and loaded with `-s` |
| Suricata `stats` events have about 460 fields, above the default JSON decoder limit of 256 (about 1,500 errors per minute) | `analysisd.decoder_order_size=1024` in `local_internal_options.conf` |
| Dashboard 4.14 has no `/app/wazuh` route | `uiSettings.overrides.defaultRoute: /app/wz-home` |
| The indexer seeds its security index with default credentials on first start | Compose credentials match them (see [Security notice](#security-notice)) |

---

## Troubleshooting

| Symptom | Likely cause | Check / fix |
|---|---|---|
| `suricata` keeps restarting | Bridge missing, or a read-only mount under `/etc/suricata` | `docker logs --tail 20 suricata`; `ip -br link show br-monitored` |
| Nothing in `fast.log` | Threshold window still open, or no traffic | Wait 10 s (scan) / 60 s (SSH, generic SYN); `docker exec suricata tail -3 /var/log/suricata/stats.log` |
| Alert in `fast.log` but not in Wazuh | Manager not reading `eve.json` | `docker exec wazuh-suricata-lab-wazuh.manager-1 grep eve.json /var/ossec/logs/ossec.log \| tail -3` should show `Analyzing file` |
| Alert in `alerts.log` but not in the dashboard | Time range or index pattern | Time picker → *Last 15 minutes* → Refresh; index pattern `wazuh-alerts-*` |
| Manager log shows `400 ... unknown parameter [_type]` | Indexer version override missing | `curl -sk -u admin:admin https://172.30.0.10:9200/ \| grep number` must print `7.10.2` |
| Manager log shows `x509: certificate is valid for 172.30.0.10, not wazuh.indexer` | TLS URL uses a hostname | Use the IP |
| `nmap: not found`, or SSH `Connection refused` | Test containers still installing packages | Wait 30 s; `docker logs --tail 5 attack-sim` / `target` |
| Dashboard shows "Application Not Found" | Old `/app/wazuh` bookmark | Go to `https://localhost/` |

---

## Operations reference

```sh
docker compose ps                       # status
docker compose stop                     # stop, keep everything
docker compose start                    # start again
docker compose restart wazuh.manager    # after editing manager config or Wazuh rules
docker compose restart suricata         # after editing Suricata rules
docker exec wazuh-suricata-lab-wazuh.manager-1 /var/ossec/bin/wazuh-analysisd -t   # validate Wazuh rules
```

- **Never run `docker compose down -v`:** it deletes the indexer data and
  security index.
- Do not rename the project folder or set a Compose project `name:`. Volume
  names are prefixed with the project name, so the stack would start on new,
  empty volumes.
- Changes to single-file bind mounts (for example rule files) are picked up
  on container restart. Editors that replace the file are not seen by a
  running container until then.

| Address | Host | Credentials |
|---|---|---|
| 172.30.0.10 | wazuh.indexer (9200) | `admin` / `admin` |
| 172.30.0.11 | wazuh.manager (1514, 1515, 55000) | API `wazuh-wui` |
| 172.30.0.12 | wazuh.dashboard (443 on the host) | `admin` / `admin` |
| 172.30.0.20 | target (SSH 22) | `root` / `Password123!` |
| 172.30.0.30 | attack-sim | — |

---

## Security notice

This repository is a demonstration environment. Before exposing any part of
it beyond a local machine:

- Change the indexer's default internal-user passwords (`admin`,
  `kibanaserver`) with `securityadmin.sh`, and the Wazuh API password, then
  update `docker-compose.yml` to match.
- Remove the `target` and `attack-sim` services; `target` deliberately allows
  root login with a weak password.
- Keep `certs/` private; it contains the CA private key.
