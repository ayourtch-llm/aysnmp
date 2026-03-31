# aysnmp

An SNMP querier library and CLI for polling network devices. Provides async
SNMP walks, unified device interface status (with CDP/LLDP neighbor
discovery), bulk fleet polling, and automatic network discovery by crawling
neighbor tables.

Built on top of [oside](../oside) for SNMP protocol handling and follows
the same async/logging/URL conventions as [aycallhome](../aycallhome).

## Features

- **SNMP walk** on any OID with SNMPv2c or SNMPv3
- **Device interface status** — per-interface oper status, speed, CRC errors,
  output drops, CDP/LLDP neighbors, and optionally IPv4/IPv6 addresses
- **Bulk polling** — parallel polling of device fleets loaded from URLs
- **Network discovery** — crawl CDP/LLDP neighbor tables to automatically
  discover and poll the entire network from a single seed device
- **Clean public API** — own types for OIDs and SNMP values (oside internals
  never exposed), `thiserror`-based errors, serde-ready output types

## Quick Start

```sh
# Walk sysName on a device
aysnmp walk --target 10.0.0.1 --community public --oid .1.3.6.1.2.1.1.5

# Get full device status as JSON
aysnmp status --target 10.0.0.1 --community public

# With IP address discovery
aysnmp status --target 10.0.0.1 --community public --include-addresses

# Bulk poll devices from a URL
aysnmp bulk \
  --source-url file:///path/to/devices.json \
  --output-url file:///path/to/results.json \
  --community public

# Discover the entire network from a seed device
aysnmp bulk \
  --source-url file:///path/to/seed.json \
  --output-url file:///path/to/results.json \
  --discover file:///path/to/discovered-devices.json \
  --community public
```

## CLI Commands

### `walk`

Perform an SNMP walk on a single device and print OID/value pairs.

```
aysnmp walk --target <IP> --oid <OID> --community <STR> [--timeout <MS>]
```

### `status`

Get full device interface status and print as JSON. Includes system info,
per-interface oper status/speed/CRC/drops, CDP/LLDP neighbors, and
optionally IP addresses.

```
aysnmp status --target <IP> --community <STR> [--timeout <MS>] [--include-addresses]
```

### `bulk`

Bulk-poll a fleet of devices loaded from one or more URLs. Saves results
as a JSON array of `DeviceStatus` objects, sorted by IP.

```
aysnmp bulk \
  --source-url <URL> [--source-url <URL> ...] \
  --output-url <URL> \
  --community <STR> \
  [--parallel <N>] \
  [--ip-policy <prefer-v6|prefer-v4|v6-only|v4-only>] \
  [--start-timeout <MS>] \
  [--main-timeout <MS>] \
  [--include-addresses] \
  [--discover <URL>]
```

**Options:**

| Flag | Default | Description |
|------|---------|-------------|
| `--source-url` | (required) | URL(s) serving `Vec<Device>` JSON (repeatable) |
| `--output-url` | (required) | URL to write `Vec<DeviceStatus>` JSON results |
| `--parallel` | 10 | Number of concurrent device polls |
| `--ip-policy` | prefer-v6 | IP version selection: prefer-v6, prefer-v4, v6-only, v4-only |
| `--start-timeout` | 200 | Timeout (ms) for the initial sysName probe |
| `--main-timeout` | 500 | Timeout (ms) for subsequent SNMP walks |
| `--include-addresses` | false | Also walk IP address tables per interface |
| `--discover` | (none) | Enable network discovery; write growing device list to this URL |

### SNMPv3

All commands support SNMPv3 by replacing `--community` with:

```
--v3-user <USER> \
--v3-auth-algo <MD5|SHA1> \
--v3-auth-pass <PASS> \
--v3-priv-algo <DES|AES-128> \
--v3-priv-pass <PASS>
```

## Device Input Format

The input format is the same as [aycallhome](../aycallhome) output — a JSON
array of `Device` objects:

```json
[
  {
    "serial": "FCW2345L0GH",
    "version": "15.2(7)E13",
    "hostname": "switch-1",
    "model": "C3560CX",
    "token": null,
    "last_ipv4": "10.0.0.1",
    "last_ipv6": null,
    "last_seen_ipv4": "2026-03-31T10:00:00Z",
    "last_seen_ipv6": null
  }
]
```

Devices are targeted by their `last_ipv4` / `last_ipv6` fields. When
multiple source URLs contain the same IP, the entry with the most recent
`last_seen` timestamp is kept.

## Network Discovery

The `--discover` flag enables automatic network crawling. Starting from a
seed device list, aysnmp:

1. Polls all devices in the current batch
2. Extracts CDP/LLDP neighbor IP addresses from the results
3. Probes new IPs to check if they respond to SNMP
4. Adds responsive devices to the next batch
5. Writes the growing device list to the `--discover` URL
6. Repeats until no new responsive devices are found

This allows discovering an entire network from a single seed device. If the
`--discover` URL points to the same file as the `--source-url`, subsequent
runs will start with the full discovered inventory.

## Library API

aysnmp can also be used as a library:

```rust
use aysnmp::walk::snmp_walk;
use aysnmp::status::get_device_interface_status;
use aysnmp::types::{SnmpCredential, SnmpVersion};

#[tokio::main]
async fn main() {
    let cred = SnmpCredential::new(SnmpVersion::V2c {
        community: "public".to_string(),
    });

    // Walk an OID
    let results = snmp_walk("192.168.0.1", &cred, ".1.3.6.1.2.1.1.5")
        .await
        .unwrap();

    // Get full device status
    let status = get_device_interface_status("192.168.0.1", &cred, None, false)
        .await
        .unwrap();
}
```

### Key Types

| Type | Description |
|------|-------------|
| `Oid` | String-wrapped OID with leading-dot normalization and `strip_prefix` |
| `SnmpValue` | Value enum: Integer, Int32, Bytes, Oid, IpAddress, Counter32/64, Gauge, TimeTicks, Opaque, Null |
| `SnmpCredential` | SNMP credentials (version, port, timeout, etc.) with `new()` defaults |
| `SnmpCredentialProvider` | Trait for per-device credential lookup (Send + Sync, returns `Option`) |
| `DeviceStatus` | Complete device status: IP, serial, system info, per-interface data |
| `Neighbor` | Unified CDP/LLDP neighbor record |
| `OperStatus` | Interface operational status enum (Up, Down, Testing, etc.) |

### OID Catalog

62 named OID constants available in `aysnmp::oids`, covering: System,
Entity, Interfaces, HC Counters, Cisco Local, CDP, LLDP, IP Address Tables,
ARP/MAC, VLANs/VTP, DHCP Snooping, Environment, and Wireless (WLC/AP).

## Testing

**Unit tests** (168 tests):

```sh
cargo test -p aysnmp --lib
```

**Integration tests** (requires a real SNMP device):

```sh
AYSNMP_TEST_TARGET=10.0.0.1 AYSNMP_TEST_COMMUNITY=public \
  cargo test -p aysnmp --test integration -- --test-threads=1
```

See [docs/testing.md](docs/testing.md) for Cisco IOS configuration and
SNMPv3 test setup.

## Architecture

- **types.rs** — Public types (Oid, SnmpValue, SnmpVersion, DeviceStatus, etc.)
- **error.rs** — `AysnmpError` enum with thiserror, `Result` alias
- **oids.rs** — 62 OID constants
- **convert.rs** — oside-to-aysnmp type conversion (never exposed publicly)
- **walk.rs** — `snmp_walk` async function with `spawn_blocking`
- **status.rs** — `get_device_interface_status` with CDP/LLDP/IP parsing
- **discover.rs** — Network discovery helpers (neighbor IP extraction, probing)
- **main.rs** — CLI with walk/status/bulk subcommands

## Dependencies

- **oside** — SNMP protocol types and session handling (local)
- **aycallhome** — Device struct for input format (local)
- **ayurl** — URL-based I/O for fetching device lists and saving results (local)
- **tokio** — Async runtime
- **clap** — CLI argument parsing
- **serde/serde_json** — JSON serialization
- **indexmap** — Order-preserving hash maps
- **tracing** — Structured logging
- **thiserror** — Error type derivation
