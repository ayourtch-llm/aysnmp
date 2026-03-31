# aysnmp — SNMP Querier Library and CLI

## Overview

aysnmp is a Rust SNMP querier library and CLI tool for polling network devices.
It provides an async API for performing SNMP walks, retrieving device interface
status (with CDP/LLDP neighbor discovery), and bulk-polling fleets of devices
in parallel.

It builds on top of the `oside` crate (SNMP protocol types and session handling)
and follows the same async/logging/URL conventions as `aycallhome`.

---

## Architecture

### Async Strategy

The `oside::OsideSnmpSession` is synchronous (uses `std::net::UdpSocket`).
aysnmp wraps these calls with `tokio::task::spawn_blocking` so that multiple
devices can be polled concurrently via tokio tasks. The outer orchestration
(device list fetching, result aggregation, CLI) is fully async on tokio.

### Dependencies

- **oside** (local path `../oside`): `OsideSnmpSession`, `SnmpWalkConfig`,
  `SnmpVersion`, `SnmpVarBind`, `SnmpValue`, protocol macros.
- **aycallhome** (local path `../aycallhome`): `Device` struct — used as the
  input format. Devices are identified by `last_ipv4` / `last_ipv6` fields.
- **ayurl** (local path or via aycallhome): URL-based I/O (`ayurl::get()`,
  `ayurl::put()`) and `ayurl::init_tracing()` for logging setup.
- **tokio**: async runtime (`features = ["full"]`).
- **indexmap**: order-preserving hash maps for results.
- **clap**: CLI argument parsing.
- **serde / serde_json**: serialization of input and output data.
- **tracing**: logging (same conventions as aycallhome — `info!` for normal
  operations, `warn!` for errors).

---

## Library API

### SNMP Session and Credentials

```rust
/// SNMP credentials for a device.
pub struct SnmpCredential {
    pub version: SnmpVersion,  // V2c(community) or V3 { user, auth, priv, ... }
    pub port: u16,             // default 161
    pub timeout: Duration,     // default 5s
    pub max_repetitions: i32,  // default 10
    pub use_getbulk: bool,     // default true
}

/// Trait for looking up SNMP credentials per device.
/// Implementations can cache credentials internally via &mut self.
pub trait SnmpCredentialProvider {
    fn get_snmp_credential(&mut self, target: &str) -> SnmpCredential;
}
```

The `SnmpCredentialProvider` is called per-device (or per-session). The `&mut self`
allows implementations to cache credentials so that repeated requests to the
same device reuse previously retrieved credentials. The `target` argument is the
device IP address.

### Core Functions

#### `snmp_walk`

```rust
pub async fn snmp_walk(
    target: &str,
    credential: &SnmpCredential,
    oid: &str,
) -> Result<IndexMap<String, SnmpValue>>
```

Performs an SNMP walk starting at `oid`. Returns an order-preserving map keyed
by the full OID of each result. Internally creates an `OsideSnmpSession` with
a `SnmpWalkConfig` derived from `target` + `credential`, runs `session.walk(oid)`
inside `spawn_blocking`, and converts the resulting `Vec<SnmpVarBind>` into an
`IndexMap<String, SnmpValue>`.

There is no separate `snmp_get` — walking a leaf OID returns a single entry,
which is equivalent to a GET.

#### `get_device_interface_status`

```rust
pub async fn get_device_interface_status(
    target: &str,
    credential: &SnmpCredential,
) -> Result<DeviceStatus>
```

Performs multiple SNMP walks and correlates the results by ifIndex to produce
a unified per-interface view. Steps:

1. Walk `ifDescription` to build `ifIndex -> ifName` mapping.
2. Walk `ifOperationalState`, `CRC_ERRORS`, `ifSpeedMbps` — map results back
   to interface name via ifIndex.
3. Walk CDP neighbor table — indexed as `cdpCacheIfIndex.cdpCacheDeviceIndex`,
   extract ifIndex from the OID suffix.
4. Walk LLDP neighbor table — indexed by `lldpRemLocalPortNum.lldpRemIndex`,
   correlate to ifIndex.
5. Walk system OIDs (sysName, sysUptime, sysContact, sysLocation,
   sysDescription, sysChassisID) — single-value leaf walks.

---

## Data Types

### DeviceStatus

```rust
/// Complete status for a single device.
pub struct DeviceStatus {
    pub ip: String,
    pub serial: String,
    pub system: SystemInfo,
    pub interfaces: IndexMap<String, InterfaceStatus>,  // keyed by ifName
}
```

### SystemInfo

```rust
pub struct SystemInfo {
    pub sys_name: Option<String>,
    pub sys_uptime: Option<u32>,         // TimeTicks
    pub sys_contact: Option<String>,
    pub sys_location: Option<String>,
    pub sys_description: Option<String>,
    pub chassis_id: Option<String>,
}
```

### InterfaceStatus

```rust
pub struct InterfaceStatus {
    pub oper_status: Option<String>,     // "up" / "down" / etc.
    pub speed_mbps: Option<u64>,
    pub crc_errors: Option<u64>,
    pub neighbors: Vec<Neighbor>,
}
```

### Neighbor (CDP + LLDP unified)

```rust
pub enum NeighborSource {
    Cdp,
    Lldp,
}

/// Unified neighbor record — superset of CDP and LLDP fields.
/// Fields not available from a given protocol are None.
pub struct Neighbor {
    pub source: NeighborSource,
    pub device_id: Option<String>,
    pub port_id: Option<String>,
    pub platform: Option<String>,
    pub ip_address: Option<String>,
    pub system_name: Option<String>,
    pub system_description: Option<String>,
}
```

---

## OID Catalog

All OIDs are defined as named constants for use with `snmp_walk`. Only the
subset needed by `get_device_interface_status` is wired into that function;
the rest are available for direct `snmp_walk` calls.

### System

| Constant              | OID                              |
|-----------------------|----------------------------------|
| SYS_DESCRIPTION       | .1.3.6.1.2.1.1.1                |
| SYS_UPTIME            | .1.3.6.1.2.1.1.3                |
| SYS_CONTACT           | .1.3.6.1.2.1.1.4                |
| SYS_NAME              | .1.3.6.1.2.1.1.5                |
| SYS_LOCATION          | .1.3.6.1.2.1.1.6                |
| SYS_CHASSIS_ID        | .1.3.6.1.4.1.9.3.6.3            |

### Interfaces

| Constant              | OID                              |
|-----------------------|----------------------------------|
| IF_ENTRY              | .1.3.6.1.2.1.2.2.1              |
| IF_INDEX              | .1.3.6.1.2.1.2.2.1.1            |
| IF_DESCRIPTION        | .1.3.6.1.2.1.2.2.1.2            |
| IF_OPER_STATUS        | .1.3.6.1.2.1.2.2.1.8            |
| IF_IN_OCTETS          | .1.3.6.1.2.1.2.2.1.10           |
| IF_OUT_OCTETS         | .1.3.6.1.2.1.2.2.1.16           |
| IF_IN_PACKETS         | .1.3.6.1.2.1.2.2.1.11           |
| IF_OUT_PACKETS        | .1.3.6.1.2.1.2.2.1.17           |
| IF_SPEED_MBPS         | .1.3.6.1.2.1.31.1.1.1.15        |
| IF_OUTPUT_DROPS       | .1.3.6.1.4.1.9.2.2.1.1.12       |

### HC Interface Counters

| Constant              | OID                              |
|-----------------------|----------------------------------|
| IF_HC_IN_OCTETS       | .1.3.6.1.2.1.31.1.1.1.6         |
| IF_HC_OUT_OCTETS      | .1.3.6.1.2.1.31.1.1.1.10        |
| IF_HC_IN_UCAST_PKTS   | .1.3.6.1.2.1.31.1.1.1.7        |
| IF_HC_OUT_UCAST_PKTS  | .1.3.6.1.2.1.31.1.1.1.11       |
| IF_HIGH_SPEED         | .1.3.6.1.2.1.31.1.1.1.15        |

### CRC Errors

| Constant              | OID                              |
|-----------------------|----------------------------------|
| CRC_ERRORS            | .1.3.6.1.4.1.9.2.2.1.1.12       |

### CDP

| Constant              | OID                              |
|-----------------------|----------------------------------|
| CDP_NEIGHBORS         | .1.3.6.1.4.1.9.9.23.1.2.1.1     |
| CDP_IF_INDEX          | .1.3.6.1.4.1.9.9.23.1.1.1.1.6   |

### LLDP

| Constant              | OID                              |
|-----------------------|----------------------------------|
| LLDP_REM_SYS_NAME     | .1.0.8802.1.1.2.1.4.1.1.9       |
| LLDP_REM_SYS_DESC     | .1.0.8802.1.1.2.1.4.1.1.10      |
| LLDP_REM_PORT_ID       | .1.0.8802.1.1.2.1.4.1.1.7      |
| LLDP_REM_PORT_DESC     | .1.0.8802.1.1.2.1.4.1.1.8      |
| LLDP_REM_CHASSIS_ID    | .1.0.8802.1.1.2.1.4.1.1.5      |
| LLDP_REM_MAN_ADDR      | .1.0.8802.1.1.2.1.4.2.1.4      |

### ARP and MAC

| Constant              | OID                              |
|-----------------------|----------------------------------|
| ARP_TABLE             | .1.3.6.1.2.1.3.1.1.2            |
| MAC_ADDRESS_TABLE     | .1.3.6.1.2.1.17.4.3.1.2         |

### VLANs and VTP

| Constant              | OID                              |
|-----------------------|----------------------------------|
| VLAN_TABLE            | .1.3.6.1.4.1.9.9.46.1.3.1.1.4.1 |
| ACCESS_VLAN           | .1.3.6.1.4.1.9.9.68.1.2.2.1.2   |
| TRUNK_VLAN            | .1.3.6.1.4.1.9.9.46.1.6.1.1     |
| ACTIVE_TRUNK_PORTS    | .1.3.6.1.4.1.9.9.46.1.6.1.1.14  |
| TRUNK_ALLOWED_VLANS   | .1.3.6.1.4.1.9.9.46.1.6.1.1.4   |
| VTP_DOMAIN_NAME       | .1.3.6.1.4.1.9.9.46.1.2.1.1.2.1 |
| VTP_MODE              | .1.3.6.1.4.1.9.9.46.1.2.1.1.3   |
| VTP_VLAN_DATABASE     | .1.3.6.1.4.1.9.9.46.1.3.1.1.2   |

### DHCP Snooping

| Constant                          | OID                              |
|-----------------------------------|----------------------------------|
| DHCP_SNOOPING_VLANS_ENABLED       | .1.3.6.1.4.1.9.9.380.1.2.1.1.2 |
| DHCP_SNOOPING_PORTS_TRUSTED       | .1.3.6.1.4.1.9.9.380.1.3.1.1.1 |

### Environment

| Constant              | OID                              |
|-----------------------|----------------------------------|
| ENV_TEMPERATURE       | .1.3.6.1.4.1.9.9.13.1.3.1.3     |

### Wireless (WLC / AP)

| Constant              | OID                              |
|-----------------------|----------------------------------|
| AP_REGISTRATIONS      | .1.3.6.1.4.1.9.9.513.1.1.1.1.5  |
| WLC_USERS_SSID        | .1.3.6.1.4.1.14179.2.1.4.1.7    |
| WLC_USERS_AP_MAC      | .1.3.6.1.4.1.14179.2.1.4.1.4    |
| WLC_USERS_IP_ADDRESS  | .1.3.6.1.4.1.14179.2.1.4.1.2    |
| WLC_USERS_SLOT_ID     | .1.3.6.1.4.1.14179.2.1.4.1.5    |
| WLC_USERS_PROTOCOL    | .1.3.6.1.4.1.14179.2.1.4.1.25   |
| WLC_USERS_STATUS      | .1.3.6.1.4.1.14179.2.1.4.1.9    |
| WLC_AP_NAME           | .1.3.6.1.4.1.14179.2.2.1.1.3    |
| WLC_AP_IP_ADDRESS     | .1.3.6.1.4.1.14179.2.2.1.1.19   |
| WLC_ACCESS_POINTS     | .1.3.6.1.4.1.14179.2.2.1.1      |

---

## CLI (Binary)

The aysnmp binary provides a command-line interface for testing library
functions and performing bulk device polling.

### Runtime

- Async on tokio (`#[tokio::main]`).
- Logging via `ayurl::init_tracing()`.

### Device Source

Device lists are fetched from one or more URLs (same format as aycallhome
output — JSON `Vec<Device>`). The `Device` struct is imported from
`aycallhome`. Devices are targeted by their `last_ipv4` / `last_ipv6` fields.

Multiple source URLs can be provided (same `--source-url` flag, repeated).

### SNMP Credentials

Credentials are supplied via CLI arguments (community string for v2c, or
user/auth/priv for v3). The CLI implements `SnmpCredentialProvider` with
a built-in cache keyed by device IP.

### Commands / Modes

- **walk**: `snmp_walk` on a single device + OID. Prints the resulting
  `IndexMap` as formatted output.
- **status**: `get_device_interface_status` on a single device. Prints
  the `DeviceStatus` as JSON.
- **bulk**: Fetch device list(s) from URL(s), run `get_device_interface_status`
  on all devices either sequentially or in parallel (configurable thread count).
  Save results (a `Vec<DeviceStatus>` ordered by IP) to an output URL via ayurl.

### CLI Arguments (indicative)

```
aysnmp walk --target <IP> --community <str> --oid <oid>
aysnmp status --target <IP> --community <str>
aysnmp bulk --source-url <URL> [--source-url <URL> ...] \
            --output-url <URL> \
            --community <str> \
            [--parallel <N>]
```

SNMPv3 arguments (`--v3-user`, `--v3-auth-algo`, `--v3-auth-pass`,
`--v3-priv-algo`, `--v3-priv-pass`) replace `--community` when using v3.
