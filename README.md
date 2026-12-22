# monrustic-check-scripts

Monitoring check scripts written in Rust. These are standalone binaries that ship as part of [monrustic](https://github.com/gyptazy/monrustic) but can also be compiled and used independently with **Nagios**, **Icinga**, and any compatible monitoring system that follows the Nagios plugin API (exit codes 0–3, performance data via `|`).

## Checks

| Binary | Target |
|---|---|
| `check_forgejo` | Forgejo (Git hosting) |
| `check_synapse` | Synapse Matrix homeserver |
| `check_proxmox_ve` | Proxmox VE cluster |
| `check_proxmox_backup` | Proxmox Backup Server |
| `check_xenorchestra` | XenOrchestra / XCP-ng |
| `check_truenas` | TrueNAS (SCALE/CORE) |
| `check_zsvirt` | ZStack / ZSVirt |

---

## Building

```bash
cargo build --release
```

Binaries are placed in `target/release/`.

---

## check_forgejo

Checks the installed Forgejo version against the latest release published on `code.forgejo.org` and measures API response time.

- Major or minor version behind → **CRITICAL**
- Patch version behind → **WARNING**
- Response time exceeds threshold → **WARNING** / **CRITICAL**

| Option | Default | Description |
|---|---|---|
| `-H, --host` | *(required)* | Forgejo hostname |
| `--scheme` | `https` | `http` or `https` |
| `--port` | `0` | Port (0 = 443 for https, 80 for http) |
| `--token` | — | API token (optional, for private instances) |
| `--no-verify-tls` | `false` | Skip TLS certificate verification |
| `--warn-ms` | `2000` | Response time warning threshold (ms) |
| `--crit-ms` | `8000` | Response time critical threshold (ms) |

**Example**

```bash
check_forgejo -H forgejo.example.com --token mytoken --warn-ms 1000 --crit-ms 5000
```

---

## check_synapse

Checks a Synapse Matrix homeserver by probing `/health`, the federation version endpoint, and the client versions endpoint.

- `/health` returns non-OK → **CRITICAL**
- Federation or client version endpoint fails → **WARNING**
- Response time exceeds threshold → **WARNING** / **CRITICAL**

| Option | Default | Description |
|---|---|---|
| `-H, --host` | *(required)* | Synapse hostname |
| `--scheme` | `http` | `http` or `https` |
| `--port` | `8008` | Synapse port |
| `--no-verify-tls` | `false` | Skip TLS certificate verification |
| `--warn-ms` | `2000` | Response time warning threshold (ms) |
| `--crit-ms` | `8000` | Response time critical threshold (ms) |

**Example**

```bash
check_synapse -H matrix.example.com --scheme https --port 443
```

---

## check_proxmox_ve

Checks a Proxmox VE cluster: quorum state, node online/offline counts, expected node count, and HA maintenance mode. Supports both API token and username/password authentication.

- Cluster not quorate → **CRITICAL**
- Node(s) offline → configurable (**WARNING** or **CRITICAL**)
- Node count mismatch → **CRITICAL**
- Node in HA maintenance → **WARNING**
- Response time exceeds threshold → **WARNING** / **CRITICAL**

| Option | Default | Description |
|---|---|---|
| `-H, --host` | *(required)* | PVE hostname |
| `--port` | `8006` | PVE API port |
| `--token-id` | — | API token ID (`user@realm!tokenid`) |
| `--token-secret` | — | API token secret |
| `--username` | — | Username (`user@realm`) |
| `--password` | — | Password |
| `--no-verify-tls` | `false` | Skip TLS certificate verification |
| `--node` | *(local)* | Node name to check for HA maintenance |
| `--expected-nodes` | `0` | Expected node count (0 = disabled) |
| `--offline-state` | `critical` | State when a node is offline: `warning` or `critical` |
| `--warn-ms` | `2000` | Response time warning threshold (ms) |
| `--crit-ms` | `8000` | Response time critical threshold (ms) |

**Example**

```bash
check_proxmox_ve -H pve.example.com --token-id monitor@pve!nagios --token-secret abc123 --expected-nodes 3
```

---

## check_proxmox_backup

Checks a Proxmox Backup Server: datastore disk usage and failed backup tasks within a configurable time window. Supports API token and username/password authentication.

- Datastore usage exceeds threshold → **WARNING** / **CRITICAL**
- Failed backup tasks found → configurable (**WARNING** or **CRITICAL**)
- Response time exceeds threshold → **WARNING** / **CRITICAL**

| Option | Default | Description |
|---|---|---|
| `-H, --host` | *(required)* | PBS hostname |
| `--port` | `8007` | PBS API port |
| `--token-id` | — | API token ID |
| `--token-secret` | — | API token secret |
| `--username` | — | Username |
| `--password` | — | Password |
| `--no-verify-tls` | `false` | Skip TLS certificate verification |
| `--warn-pct` | `75` | Datastore usage warning threshold (%) |
| `--crit-pct` | `85` | Datastore usage critical threshold (%) |
| `--no-check-backups` | `false` | Disable failed backup task check |
| `--backup-hours` | `24` | Look-back window for failed tasks (hours) |
| `--failed-state` | `critical` | State for failed backups: `warning` or `critical` |
| `--warn-ms` | `2000` | Response time warning threshold (ms) |
| `--crit-ms` | `8000` | Response time critical threshold (ms) |

**Example**

```bash
check_proxmox_backup -H pbs.example.com --token-id monitor@pbs!nagios --token-secret abc123 --warn-pct 70 --crit-pct 80
```

---

## check_xenorchestra

Checks XenOrchestra / XCP-ng hosts or storage repositories (SRs). Supports Bearer token and username/password authentication.

| Option | Default | Description |
|---|---|---|
| `-H, --host` | *(required)* | XenOrchestra hostname |
| `--port` | `443` | Port |
| `--token` | — | Bearer token |
| `--username` | — | Username |
| `--password` | — | Password |
| `--no-verify-tls` | `false` | Skip TLS certificate verification |
| `--mode` | *(required)* | `hosts` or `sr` |
| `--warn-pct` | `80` | SR usage warning threshold (%) — `sr` mode only |
| `--crit-pct` | `90` | SR usage critical threshold (%) — `sr` mode only |
| `--warn-ms` | `2000` | Response time warning threshold (ms) |
| `--crit-ms` | `8000` | Response time critical threshold (ms) |

**Modes**

| Mode | Checks |
|---|---|
| `hosts` | Host power state and enabled status; CRITICAL for any offline host |
| `sr` | SR capacity usage; CRITICAL for broken SRs; WARNING/CRITICAL on usage thresholds |

**Example**

```bash
check_xenorchestra -H xo.example.com --token mytoken --mode hosts
check_xenorchestra -H xo.example.com --token mytoken --mode sr --warn-pct 75 --crit-pct 90
```

---

## check_truenas

Checks TrueNAS (SCALE/CORE) via the WebSocket API. Supports API key and username/password authentication.

| Option | Default | Description |
|---|---|---|
| `-H, --host` | *(required)* | TrueNAS hostname |
| `--scheme` | `wss` | `wss` or `ws` |
| `--port` | `0` | Port (0 = 443 for wss, 80 for ws) |
| `--api-key` | — | API key |
| `--username` | — | Username |
| `--password` | — | Password |
| `--no-verify-tls` | `false` | Skip TLS certificate verification |
| `--mode` | *(required)* | See modes below |
| `--warn-pct` | `80` | Capacity warning threshold (%) — `zpool-capacity` mode |
| `--crit-pct` | `90` | Capacity critical threshold (%) — `zpool-capacity` mode |
| `--warn-temp` | `45` | Disk temperature warning threshold (°C) — `disk-temps` mode |
| `--crit-temp` | `55` | Disk temperature critical threshold (°C) — `disk-temps` mode |
| `--warn-ms` | `2000` | Response time warning threshold (ms) |
| `--crit-ms` | `8000` | Response time critical threshold (ms) |

**Modes**

| Mode | Checks |
|---|---|
| `alerts` | Active (non-dismissed) alerts by severity |
| `zpool` | ZFS pool health (ONLINE vs. any other state) |
| `zpool-capacity` | Root dataset capacity usage |
| `disk-temps` | Disk temperatures against thresholds |
| `update` | Available system updates (`AVAILABLE`/`REBOOT_REQUIRED` → WARNING) |

**Example**

```bash
check_truenas -H nas.example.com --api-key mykey --mode alerts
check_truenas -H nas.example.com --api-key mykey --mode zpool
check_truenas -H nas.example.com --api-key mykey --mode zpool-capacity --warn-pct 70 --crit-pct 85
check_truenas -H nas.example.com --api-key mykey --mode disk-temps --warn-temp 40 --crit-temp 50
check_truenas -H nas.example.com --api-key mykey --mode update
```

---

## check_zsvirt

Checks ZStack / ZSVirt infrastructure components. Authentication uses username and password (password is SHA-512 hashed before sending).

| Option | Default | Description |
|---|---|---|
| `-H, --host` | *(required)* | ZSVirt management hostname |
| `--scheme` | `http` | `http` or `https` |
| `--port` | `8080` | Management API port |
| `--username` | `admin` | Username |
| `--password` | *(required)* | Password |
| `--no-verify-tls` | `false` | Skip TLS certificate verification |
| `--mode` | *(required)* | See modes below |
| `--warn-mem-pct` | `0` | Host memory usage warning (%) — `hosts` mode, 0 = disabled |
| `--crit-mem-pct` | `0` | Host memory usage critical (%) — `hosts` mode, 0 = disabled |
| `--stale-warn-secs` | `120` | Heartbeat staleness warning (s) — `management` mode |
| `--stale-crit-secs` | `300` | Heartbeat staleness critical (s) — `management` mode |
| `--warn-ms` | `2000` | Response time warning threshold (ms) |
| `--crit-ms` | `8000` | Response time critical threshold (ms) |

**Modes**

| Mode | Checks |
|---|---|
| `hosts` | Host connection and enabled state; optional memory usage |
| `vms` | VM state validity (Running/Stopped/Paused; anything else → WARNING) |
| `management` | Management node heartbeat age against staleness thresholds |
| `networks` | L3 network enabled state (disabled networks → WARNING) |
| `clusters` | Cluster enabled state (disabled clusters → WARNING) |

**Example**

```bash
check_zsvirt -H zsvirt.example.com --password secret --mode hosts --warn-mem-pct 80 --crit-mem-pct 90
check_zsvirt -H zsvirt.example.com --password secret --mode vms
check_zsvirt -H zsvirt.example.com --password secret --mode management
```

---

## License

AGPL-3.0-only — Copyright (C) Florian Paul Azim Hoberg @gyptazy \<gyptazy@gyptazy.com\>
