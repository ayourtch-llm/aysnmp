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

**Session ownership:** For functions that perform multiple walks per device
(e.g., `get_device_interface_status`), a single `OsideSnmpSession` is created
and all walks are performed sequentially inside one `spawn_blocking` call.
This avoids creating multiple UDP sockets per device and prevents port
exhaustion under bulk polling. The `async` nature serves caller-side
concurrency (multiple devices in parallel), not within a single device.

**Important:** Both `OsideSnmpSession::new()` and `session.walk()` must
happen *inside* the `spawn_blocking` closure. Only `SnmpWalkConfig` (which
is `Send`) is moved into the closure — do not attempt to create the session
outside and move it in, as `OsideSnmpSession` may not be `Send`.

### Timeouts

Two configurable timeout values control SNMP behavior:

- **`SNMP_START_TIMEOUT`** (default 200ms): Used for the initial `SYS_NAME`
  probe during IP version selection. This probe serves double duty: it
  determines which address (IPv4/IPv6) to use AND retrieves the `sysName`
  value (which is mandatory — if the probe fails, the device is skipped).
- **`SNMP_MAIN_TIMEOUT`** (default 500ms): Used for all subsequent walks
  after the probe succeeds.

### Dependencies

- **oside** (local path `../oside`): `OsideSnmpSession`, `SnmpWalkConfig`,
  protocol types. oside types are used internally only and never exposed
  in the public API.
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
- **thiserror**: custom error types (same pattern as other ay* crates).

### Error Handling

Uses `thiserror` with a custom error enum and type alias, following the
pattern used across the ay* crate family. oside's `Box<dyn Error>` is
converted via `.to_string()` into the appropriate `AysnmpError` variant.

```rust
#[derive(Debug, thiserror::Error)]
pub enum AysnmpError {
    #[error("SNMP walk failed for {target}: {message}")]
    WalkFailed { target: String, message: String },

    #[error("No results from walk on {target} OID {oid}")]
    EmptyWalkResult { target: String, oid: String },

    #[error("Session creation failed: {0}")]
    SessionError(String),

    #[error("Device unreachable: {0}")]
    DeviceUnreachable(String),

    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),

    #[error("Task join error: {0}")]
    JoinError(#[from] tokio::task::JoinError),

    // ... additional variants as needed
}

pub type Result<T> = std::result::Result<T, AysnmpError>;
```

---

## Public Types

aysnmp defines its own types for OIDs, SNMP values, SNMP versions, and
authentication algorithms. oside-specific types (`Value<T>`, `BerOid`,
oside's `SnmpValue`, oside's `SnmpVersion`) are never exposed in the
public API — conversion happens at the internal boundary.

### Oid

```rust
/// An SNMP Object Identifier, stored as a dotted-decimal string.
/// Always stored with a leading dot (e.g., ".1.3.6.1.2.1").
/// If constructed without a leading dot, one is prepended automatically.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Oid(String);

impl Oid {
    /// Creates a new Oid. Prepends a leading dot if not present.
    /// e.g., Oid::new("1.3.6.1") becomes ".1.3.6.1"
    pub fn new(s: &str) -> Self;
    pub fn as_str(&self) -> &str;
    /// Returns the trailing suffix after stripping a prefix OID and the
    /// immediately following dot separator.
    /// e.g., Oid(".1.3.6.1.2.1.2.2.1.2.5").strip_prefix(".1.3.6.1.2.1.2.2.1.2")
    ///       => Some("5")    (not ".5")
    /// Multi-component: ".1.3.6.1.2.1.2.2.1.2.5.3" with same prefix => Some("5.3")
    pub fn strip_prefix(&self, prefix: &str) -> Option<String>;
}

impl Display for Oid { /* dotted decimal */ }
impl From<&str> for Oid { /* wraps string, normalizes leading dot */ }
```

Internally converts to/from oside's `BerOid` via `Value::Set(BerOid)`.

### SnmpValue

```rust
/// An SNMP value with oside internals hidden.
/// All public data types derive Serialize and Deserialize for JSON output.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum SnmpValue {
    Integer(i64),
    Int32(i32),              // from oside SimpleInt32
    Bytes(Vec<u8>),          // from OctetString — raw bytes preserved
    Oid(Oid),
    IpAddress(String),       // dotted decimal
    Counter32(u32),
    Counter64(u64),
    Gauge(u32),
    TimeTicks(u64),          // stored as milliseconds
    Opaque(Vec<u8>),
    Null,
}

impl SnmpValue {
    /// Returns the value as i64 for signed integer types only.
    /// Works for Integer, Int32.
    pub fn as_i64(&self) -> Option<i64>;

    /// Returns the value as u64 for unsigned/counter types.
    /// Works for Counter32, Counter64, Gauge, TimeTicks.
    pub fn as_u64(&self) -> Option<u64>;

    /// Returns lossy UTF-8 string for Bytes, or the string content for IpAddress.
    pub fn as_str(&self) -> Option<String>;

    /// Returns the raw bytes for Bytes or Opaque variants.
    pub fn as_bytes(&self) -> Option<&[u8]>;
}

impl Display for SnmpValue { /* human-readable; Bytes shown as lossy UTF-8 */ }
```

**Conversion from oside's SnmpValue (complete mapping):**
- `oside::SnmpValue::Integer(v)` → `SnmpValue::Integer(v)`
- `oside::SnmpValue::SimpleInt32(v)` → `SnmpValue::Int32(v)`
- `oside::SnmpValue::OctetString(bytes)` → `SnmpValue::Bytes(bytes)` (raw bytes preserved)
- `oside::SnmpValue::ObjectIdentifier(ber_oid)` → `SnmpValue::Oid(Oid::new(&ber_oid.to_string()))`
- `oside::SnmpValue::IpAddress(addr)` → `SnmpValue::IpAddress(addr.to_string())`
  (oside's `IpAddress` wraps `Ipv4Address`, a newtype around `std::net::Ipv4Addr`)
- `oside::SnmpValue::Counter32(v)` → `SnmpValue::Counter32(v)`
- `oside::SnmpValue::Counter64(v)` → `SnmpValue::Counter64(v)`
- `oside::SnmpValue::Gauge32(v)` → `SnmpValue::Gauge(v)` (note name difference)
- `oside::SnmpValue::TimeTicks(centisecs)` → `SnmpValue::TimeTicks(centisecs as u64 * 10)`
  (centiseconds to milliseconds conversion happens here, once)
- `oside::SnmpValue::Opaque(bytes)` → `SnmpValue::Opaque(bytes)`
- `oside::SnmpValue::Null` → `SnmpValue::Null`
- `oside::SnmpValue::NoSuchObject`, `NoSuchInstance` → logged as `warn!`, entry skipped
- `oside::SnmpValue::EndOfMibView` → walk terminates normally (not an error)
- `oside::SnmpValue::Unknown(_)` → logged as `warn!`, entry skipped

Extraction from oside's `Value<T>` wrapper: both `SnmpVarBind.name`
(the OID, `Value<BerOid>`) and `SnmpVarBind.value` (the SNMP value,
`Value<SnmpValue>`) are wrapped in `Value<T>`. Both must be unwrapped
via `Value::Set(inner)`. Other `Value` variants (`Auto`, `Random`, `Func`)
are treated as errors.

### SnmpVersion

aysnmp defines its own `SnmpVersion` enum containing only user-supplied
fields. oside's `SnmpVersion` (which includes engine discovery fields
like `engine_id`, `engine_boots`, `engine_time`) is never exposed.
Conversion to oside's type happens internally during session creation,
with engine discovery fields populated with defaults for the discovery
process.

```rust
#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum SnmpVersion {
    V2c { community: String },
    V3 {
        user: String,
        auth_algorithm: Option<AuthAlgorithm>,
        auth_password: Option<String>,
        priv_algorithm: Option<PrivAlgorithm>,
        priv_password: Option<String>,
    },
}
```

**Conversion to oside's SnmpVersion:**
- `V2c { community }` → `oside::SnmpVersion::V2c(community)`
- `V3 { auth_algorithm: None, .. }` → oside's `auth_algorithm: None`
  (Rust `Option::None` — oside's V3 struct wraps auth/priv in `Option`)
- `V3 { auth_algorithm: Some(HmacMd5), .. }` → `Some(oside::AuthAlgorithm::HmacMd5)`
- `V3 { auth_algorithm: Some(HmacSha1), .. }` → `Some(oside::AuthAlgorithm::HmacSha1)`
- `V3 { priv_algorithm: None, .. }` → oside's `priv_algorithm: None`
  (Rust `Option::None`)
- `V3 { priv_algorithm: Some(Des), .. }` → `Some(oside::PrivAlgorithm::DesCbc)`
  (note: oside uses `DesCbc`, not `Des`)
- `V3 { priv_algorithm: Some(Aes128), .. }` → `Some(oside::PrivAlgorithm::Aes128)`

### AuthAlgorithm and PrivAlgorithm

```rust
#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum AuthAlgorithm {
    HmacMd5,
    HmacSha1,
}

impl Display for AuthAlgorithm { /* "HMAC-MD5", "HMAC-SHA1" */ }
impl FromStr for AuthAlgorithm { /* case-insensitive parsing */ }

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum PrivAlgorithm {
    Des,
    Aes128,
}

impl Display for PrivAlgorithm { /* "DES", "AES-128" */ }
impl FromStr for PrivAlgorithm { /* case-insensitive parsing */ }
```

---

## Library API

### SNMP Session and Credentials

```rust
/// SNMP credentials for a device.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SnmpCredential {
    pub version: SnmpVersion,
    pub port: u16,             // default 161
    pub timeout: Duration,     // default 500ms (SNMP_MAIN_TIMEOUT)
    pub max_repetitions: i32,  // default 10
    pub use_getbulk: bool,     // default true
}

impl SnmpCredential {
    /// Creates a new SnmpCredential with the given version and sensible defaults
    /// for all other fields (port=161, timeout=500ms, max_repetitions=10,
    /// use_getbulk=true).
    pub fn new(version: SnmpVersion) -> Self;
}

/// Trait for looking up SNMP credentials per device.
/// Uses &self — implementations that need caching should use interior
/// mutability (e.g., RwLock<HashMap<String, SnmpCredential>>).
/// Must be Send + Sync for use across tokio tasks in bulk mode.
/// Returns None to indicate "skip this device" (no credentials available).
pub trait SnmpCredentialProvider: Send + Sync {
    fn get_snmp_credential(&self, target: &str) -> Option<SnmpCredential>;
}
```

The `SnmpCredentialProvider` is called per-device (or per-session). The
`target` argument is the device IP address. Implementations can cache
credentials internally using interior mutability so that repeated requests
to the same device reuse previously retrieved credentials. Returning `None`
signals that the device should be skipped (no credentials available).

### Core Functions

#### `snmp_walk`

```rust
pub async fn snmp_walk(
    target: &str,
    credential: &SnmpCredential,
    oid: &str,
) -> Result<IndexMap<Oid, SnmpValue>>
```

Performs an SNMP walk starting at `oid`. Returns an order-preserving map keyed
by the full OID of each result, containing only real values.

Internally creates an `OsideSnmpSession` with a `SnmpWalkConfig` derived from
`target` + `credential`. Both session creation and `session.walk(oid)` happen
inside `spawn_blocking` — only `SnmpWalkConfig` is moved into the closure.
Converts the resulting `Vec<SnmpVarBind>` into `IndexMap<Oid, SnmpValue>`.

**Sentinel handling:**
- `EndOfMibView` → walk terminates normally.
- `NoSuchObject` / `NoSuchInstance` → logged as `warn!`, entry skipped.
- `Unknown` → logged as `warn!`, entry skipped.
- If the walk produces zero real values, returns `AysnmpError::EmptyWalkResult`.

There is no separate `snmp_get` — walking a leaf OID returns a single entry,
which is equivalent to a GET.

#### `get_device_interface_status`

```rust
pub async fn get_device_interface_status(
    target: &str,
    credential: &SnmpCredential,
    sys_name: Option<String>,      // pre-fetched from probe, if available
    include_addresses: bool,       // if true, walk IP address tables
) -> Result<DeviceStatus>
```

Performs multiple SNMP walks and correlates the results by ifIndex to produce
a unified per-interface view. All walks are performed on a single
`OsideSnmpSession` inside one `spawn_blocking` call (both session creation
and all walks happen inside the closure).

If `include_addresses` is `true`, additional walks are performed after step 8
to populate `ipv4_addresses` and `ipv6_addresses` on each `InterfaceStatus`
(see step 9 below). When `false`, those fields are left as empty `Vec`s.

**Best-effort walks:** All walks performed by this function are best-effort.
If any walk returns `EmptyWalkResult`, the corresponding fields are set to
`None` or empty `Vec`. This is expected for non-Cisco devices (no CDP,
no `LOC_IF_*`, no `SYS_CHASSIS_ID`), or devices that simply don't support
certain MIBs. The device's reachability is already confirmed by the IP
version selection probe before this function is called.

Steps:

1. Walk `IF_DESCRIPTION` to build `ifIndex → ifName` mapping.
2. Walk `IF_OPER_STATUS`, `LOC_IF_INPUT_CRC`, `LOC_IF_OUTPUT_QUEUE_DROPS`,
   `IF_HIGH_SPEED` — map results back to interface name via ifIndex.
3. Walk CDP neighbor table (`CDP_CACHE_ENTRY`) — indexed as
   `<column>.<ifIndex>.<deviceIndex>`. Parse column number from OID to
   determine field. Also walk `cdpCacheAddressType` (column .3) to determine
   address encoding; fall back to length-based heuristic (4 bytes = IPv4,
   16 bytes = IPv6) if the type column returns no data. An internal flag
   controls whether to attempt the type walk or go straight to heuristic.
   See CDP Field Mapping below.
4. Walk LLDP local port table (`LLDP_LOC_PORT_IF_INDEX`) to build
   `localPortNum → ifIndex` mapping. Then walk LLDP remote table
   (`LLDP_REM_ENTRY`) — indexed as `<column>.<timeMark>.<localPortNum>.<remIndex>`.
   Parse column number from OID. See LLDP Field Mapping below.
5. Walk LLDP management address table (`LLDP_REM_MAN_ADDR`) — the IP
   address is encoded in the OID suffix, not the value. Parse address
   subtype (1=IPv4, 2=IPv6) and address bytes from the OID index.
6. Walk system OIDs (`SYS_UPTIME`, `SYS_CONTACT`, `SYS_LOCATION`,
   `SYS_DESCRIPTION`) — single-value leaf walks. For `SYS_NAME`: if
   `sys_name` is `Some(name)`, use it directly and skip the walk;
   otherwise walk `SYS_NAME` as usual.
7. Walk chassis ID from both `SYS_CHASSIS_ID` (Cisco-proprietary) and
   `LLDP_LOC_CHASSIS_ID` (vendor-neutral). Use whichever returns a
   non-empty value; if both return data, keep both (Cisco-specific in
   `chassis_id`, LLDP in `lldp_chassis_id`).
8. Walk `ENT_PHYSICAL_SERIAL_NUM` to retrieve the device serial number.
   Use the value at OID suffix `.1` (the chassis entity). If that entry
   is empty or missing, use the first non-empty value from the walk.
   If the walk fails entirely, set `serial` to `None`.
9. **IP address discovery** (only when `include_addresses=true`):
   - Walk `IP_AD_ENT_IF_INDEX` (`.1.3.6.1.2.1.4.20.1.2`): the OID suffix
     is the IPv4 address; the value is the ifIndex. Build an
     `addr → ifIndex` mapping. Store bare IPv4 addresses (no mask/CIDR)
     in `ipv4_addresses`.
   - Walk `IP_ADDRESS_IF_INDEX` (`.1.3.6.1.2.1.4.34.1.3`, a column of
     `IP_ADDRESS_TABLE`). Index structure:
     `<addrType>.<addrLen>.<addr bytes...>`. Process only addrType=2 (IPv6).
     Decode the 16 address bytes from the OID suffix into a colon-hex
     string and append to `ipv6_addresses`. If this walk yields any IPv6
     entries, the legacy walk below is skipped.
   - If `IP_ADDRESS_IF_INDEX` yielded no IPv6 addresses, walk
     `IPV6_ADDR_ENTRY` (`.1.3.6.1.2.1.55.1.8`). Index structure:
     `<ifIndex>.<16 addr bytes>`. Decode the address bytes from the OID
     suffix and append to `ipv6_addresses`.

---

## CDP Field Mapping

A single walk on `CDP_CACHE_ENTRY` (`.1.3.6.1.4.1.9.9.23.1.2.1.1`) returns
all columns. The column number is extracted from the OID to determine the
field. Index structure: `<column>.<ifIndex>.<deviceIndex>`.

| Column | CDP MIB Name           | Neighbor field     | Notes |
|--------|------------------------|--------------------|-------|
| .3     | cdpCacheAddressType    | (internal)         | Used to decode .4; walk attempted first, fall back to length heuristic |
| .4     | cdpCacheAddress        | `ip_address`       | Raw bytes, NOT a string. Decode based on type: IPv4 = 4 bytes → dotted decimal, IPv6 = 16 bytes → colon-hex |
| .6     | cdpCacheDeviceId       | `device_id`        | |
| .7     | cdpCacheDevicePort     | `port_id`          | |
| .8     | cdpCachePlatform       | `platform`         | |

Fields not available from CDP: `system_name` → None, `system_description` → None.

**cdpCacheAddress decoding:** Column .4 contains raw address bytes
(returned as `SnmpValue::Bytes`), not a human-readable string. Do NOT use
`as_str()` for decoding. Instead use `as_bytes()` and:
- If `cdpCacheAddressType` (column .3) is available, use it to determine
  the protocol (1 = IP).
- If column .3 is unavailable, use length-based heuristic: 4 bytes → IPv4
  (format as dotted decimal), 16 bytes → IPv6 (format as colon-hex).

## LLDP Field Mapping

A single walk on `LLDP_REM_ENTRY` (`.1.0.8802.1.1.2.1.4.1.1`) returns all
columns. Index structure: `<column>.<timeMark>.<localPortNum>.<remIndex>`.

The `localPortNum` is NOT necessarily equal to `ifIndex`. Walk
`LLDP_LOC_PORT_IF_INDEX` (`.1.0.8802.1.1.2.1.3.7.1.3`) first to build
the `localPortNum → ifIndex` mapping.

| Column | LLDP MIB Name          | Neighbor field         |
|--------|------------------------|------------------------|
| .5     | lldpRemChassisId       | `device_id`            |
| .7     | lldpRemPortId          | `port_id`              |
| .9     | lldpRemSysName         | `system_name`          |
| .10    | lldpRemSysDesc         | `system_description`   |

Fields not available from LLDP: `platform` → None.

**LLDP Management Address (`ip_address`):** Walked separately from
`LLDP_REM_MAN_ADDR` (`.1.0.8802.1.1.2.1.4.2.1.4`). The IP address is
encoded in the OID suffix, not the value. Index structure:
`<timeMark>.<localPortNum>.<remIndex>.<addrSubtype>.<addrLen>.<addr bytes...>`.
Address subtype: 1 = IPv4 (4 bytes follow), 2 = IPv6 (16 bytes follow).

---

## Data Types

All public data types derive `Serialize` and `Deserialize` for JSON I/O.

### DeviceStatus

```rust
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceStatus {
    pub ip: String,
    pub serial: Option<String>,           // from entPhysicalSerialNum walk
    pub system: SystemInfo,
    pub interfaces: IndexMap<String, InterfaceStatus>,  // keyed by ifName
}
```

### SystemInfo

```rust
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SystemInfo {
    pub sys_name: Option<String>,
    pub sys_uptime: Option<u64>,          // milliseconds (converted from TimeTicks)
    pub sys_contact: Option<String>,
    pub sys_location: Option<String>,
    pub sys_description: Option<String>,
    pub chassis_id: Option<String>,       // from SYS_CHASSIS_ID (Cisco) or LLDP_LOC_CHASSIS_ID
    pub lldp_chassis_id: Option<String>,  // from LLDP_LOC_CHASSIS_ID (vendor-neutral)
}
```

### OperStatus

```rust
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum OperStatus {
    Up,              // 1
    Down,            // 2
    Testing,         // 3
    Unknown,         // 4
    Dormant,         // 5
    NotPresent,      // 6
    LowerLayerDown,  // 7
}

impl Display for OperStatus { /* "up", "down", etc. */ }
impl From<i64> for OperStatus { /* integer mapping */ }
```

### InterfaceStatus

```rust
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InterfaceStatus {
    pub oper_status: Option<OperStatus>,
    pub speed_mbps: Option<u64>,
    pub crc_errors: Option<u64>,
    pub output_drops: Option<u64>,
    pub neighbors: Vec<Neighbor>,
    pub ipv4_addresses: Vec<String>,  // bare addresses, e.g. "192.168.1.1"; populated only when include_addresses=true
    pub ipv6_addresses: Vec<String>,  // colon-hex strings; populated only when include_addresses=true
}
```

`ipv4_addresses` and `ipv6_addresses` are always present in the struct but
contain empty `Vec`s unless `get_device_interface_status` was called with
`include_addresses=true`.

### Neighbor (CDP + LLDP unified)

```rust
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum NeighborSource {
    Cdp,
    Lldp,
}

/// Unified neighbor record — superset of CDP and LLDP fields.
/// Fields not available from a given protocol are None.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Neighbor {
    pub source: NeighborSource,
    pub device_id: Option<String>,            // CDP: cdpCacheDeviceId, LLDP: lldpRemChassisId
    pub port_id: Option<String>,              // CDP: cdpCacheDevicePort, LLDP: lldpRemPortId
    pub platform: Option<String>,             // CDP: cdpCachePlatform, LLDP: None
    pub ip_address: Option<String>,           // CDP: cdpCacheAddress (raw bytes decoded), LLDP: lldpRemManAddr (from OID suffix)
    pub system_name: Option<String>,          // CDP: None, LLDP: lldpRemSysName
    pub system_description: Option<String>,   // CDP: None, LLDP: lldpRemSysDesc
}
```

---

## OID Catalog

All OIDs are defined as named constants for use with `snmp_walk`. Only the
subset needed by `get_device_interface_status` is wired into that function;
the rest are available for direct `snmp_walk` calls.

Constants are named according to their MIB names.

### System

| Constant              | OID                              | Notes |
|-----------------------|----------------------------------|-------|
| SYS_DESCRIPTION       | .1.3.6.1.2.1.1.1                | sysDescr |
| SYS_UPTIME            | .1.3.6.1.2.1.1.3                | sysUpTime |
| SYS_CONTACT           | .1.3.6.1.2.1.1.4                | sysContact |
| SYS_NAME              | .1.3.6.1.2.1.1.5                | sysName |
| SYS_LOCATION          | .1.3.6.1.2.1.1.6                | sysLocation |
| SYS_CHASSIS_ID        | .1.3.6.1.4.1.9.3.6.3            | Cisco-proprietary; None on non-Cisco devices |

### Entity

| Constant                  | OID                              | Notes |
|---------------------------|----------------------------------|-------|
| ENT_PHYSICAL_SERIAL_NUM   | .1.3.6.1.2.1.47.1.1.1.1.11     | entPhysicalSerialNum; chassis at index .1 |

### Interfaces

| Constant              | OID                              | Notes |
|-----------------------|----------------------------------|-------|
| IF_ENTRY              | .1.3.6.1.2.1.2.2.1              | ifEntry |
| IF_INDEX              | .1.3.6.1.2.1.2.2.1.1            | ifIndex |
| IF_DESCRIPTION        | .1.3.6.1.2.1.2.2.1.2            | ifDescr |
| IF_OPER_STATUS        | .1.3.6.1.2.1.2.2.1.8            | ifOperStatus |
| IF_IN_OCTETS          | .1.3.6.1.2.1.2.2.1.10           | ifInOctets |
| IF_OUT_OCTETS         | .1.3.6.1.2.1.2.2.1.16           | ifOutOctets |
| IF_IN_PACKETS         | .1.3.6.1.2.1.2.2.1.11           | ifInUcastPkts |
| IF_OUT_PACKETS        | .1.3.6.1.2.1.2.2.1.17           | ifOutUcastPkts |
| IF_HIGH_SPEED         | .1.3.6.1.2.1.31.1.1.1.15        | ifHighSpeed (Mbps) |

### HC Interface Counters

| Constant              | OID                              | Notes |
|-----------------------|----------------------------------|-------|
| IF_HC_IN_OCTETS       | .1.3.6.1.2.1.31.1.1.1.6         | ifHCInOctets |
| IF_HC_OUT_OCTETS      | .1.3.6.1.2.1.31.1.1.1.10        | ifHCOutOctets |
| IF_HC_IN_UCAST_PKTS   | .1.3.6.1.2.1.31.1.1.1.7        | ifHCInUcastPkts |
| IF_HC_OUT_UCAST_PKTS  | .1.3.6.1.2.1.31.1.1.1.11       | ifHCOutUcastPkts |

### Cisco Local Interface (proprietary)

| Constant                    | OID                              | Notes |
|-----------------------------|----------------------------------|-------|
| LOC_IF_INPUT_CRC            | .1.3.6.1.4.1.9.2.2.1.1.6       | locIfInputCRC |
| LOC_IF_OUTPUT_QUEUE_DROPS   | .1.3.6.1.4.1.9.2.2.1.1.12      | locIfOutputQueueDrops |

### CDP

| Constant              | OID                              | Notes |
|-----------------------|----------------------------------|-------|
| CDP_CACHE_ENTRY       | .1.3.6.1.4.1.9.9.23.1.2.1.1     | Walk parent; parse column from OID |
| CDP_IF_INDEX          | .1.3.6.1.4.1.9.9.23.1.1.1.1.6   | cdpInterfaceIfIndex |

### LLDP

| Constant                  | OID                              | Notes |
|---------------------------|----------------------------------|-------|
| LLDP_LOC_PORT_IF_INDEX    | .1.0.8802.1.1.2.1.3.7.1.3       | localPortNum → ifIndex mapping |
| LLDP_LOC_CHASSIS_ID       | .1.0.8802.1.1.2.1.3.2.0         | Vendor-neutral chassis ID |
| LLDP_REM_ENTRY            | .1.0.8802.1.1.2.1.4.1.1         | Walk parent; parse column from OID |
| LLDP_REM_CHASSIS_ID       | .1.0.8802.1.1.2.1.4.1.1.5       | Column .5 |
| LLDP_REM_PORT_ID          | .1.0.8802.1.1.2.1.4.1.1.7       | Column .7 |
| LLDP_REM_PORT_DESC        | .1.0.8802.1.1.2.1.4.1.1.8       | Column .8 |
| LLDP_REM_SYS_NAME         | .1.0.8802.1.1.2.1.4.1.1.9       | Column .9 |
| LLDP_REM_SYS_DESC         | .1.0.8802.1.1.2.1.4.1.1.10      | Column .10 |
| LLDP_REM_MAN_ADDR         | .1.0.8802.1.1.2.1.4.2.1.4       | IP in OID suffix; see LLDP Field Mapping |

### IP Address Tables

| Constant              | OID                              | Notes |
|-----------------------|----------------------------------|-------|
| IP_AD_ENT_ADDR        | .1.3.6.1.2.1.4.20.1.1           | ipAdEntAddr; OID suffix is the IPv4 address |
| IP_AD_ENT_IF_INDEX    | .1.3.6.1.2.1.4.20.1.2           | ipAdEntIfIndex; value is ifIndex |
| IP_AD_ENT_NET_MASK    | .1.3.6.1.2.1.4.20.1.3           | ipAdEntNetMask; value is subnet mask |
| IP_ADDRESS_TABLE      | .1.3.6.1.2.1.4.34               | ipAddressTable walk root |
| IP_ADDRESS_IF_INDEX   | .1.3.6.1.2.1.4.34.1.3           | ipAddressIfIndex column; index: addrType.addrLen.addr bytes |
| IPV6_ADDR_ENTRY       | .1.3.6.1.2.1.55.1.8             | ipv6AddrEntry (legacy); index: ifIndex.16 addr bytes |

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

**Deduplication:** When the same device IP appears from multiple source URLs,
deduplicate by target IP address (after IP version selection). Keep the
`Device` entry with the most recent `last_seen_ipv4` or `last_seen_ipv6`
timestamp (matching the selected address family).

### IP Version Selection Policy

When a device has both `last_ipv4` and `last_ipv6`, the selection policy
determines which to try first. The selection uses a sequential probe
approach with the `SYS_NAME` OID:

1. Try the preferred address with `SNMP_START_TIMEOUT` (default 200ms).
2. If it responds → use that address (and keep the `sysName` result).
3. If no response → try the other address with `SNMP_START_TIMEOUT`.
4. If that responds → use that address.
5. If neither responds → skip the device (log as `warn!`).

This approach avoids leaking blocking threads (no concurrent racing).

Policies:
- **prefer-v6** (default): Try IPv6 first, fall back to IPv4.
- **prefer-v4**: Try IPv4 first, fall back to IPv6.
- **v6-only**: Only try IPv6. Skip devices with no `last_ipv6`.
- **v4-only**: Only try IPv4. Skip devices with no `last_ipv4`.

Configurable via `--ip-policy <prefer-v6|prefer-v4|v6-only|v4-only>`.

**Note:** IPv6 support depends on an oside patch (see
`docs/required-oside-changes.md`). Until the patch is applied, use
`--ip-policy v4-only` or `--ip-policy prefer-v4`.

### SNMP Credentials

Credentials are supplied via CLI arguments (community string for v2c, or
user/auth/priv for v3). The CLI implements `SnmpCredentialProvider` with
a built-in cache (using `RwLock<HashMap>`) keyed by device IP.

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
aysnmp walk   --target <IP> --oid <oid>
              [--timeout <ms>]          # default 5000ms (CLI default; library default is 500ms)
              (--community <str> | --v3-user <user> [...])

aysnmp status --target <IP>
              [--timeout <ms>]          # default 5000ms
              [--include-addresses]
              (--community <str> | --v3-user <user> [...])

aysnmp bulk   --source-url <URL> [--source-url <URL> ...]
              --output-url <URL>
              [--parallel <N>]
              [--ip-policy <prefer-v6|prefer-v4|v6-only|v4-only>]
              [--start-timeout <ms>]    # default 200ms; used for SYS_NAME probe
              [--main-timeout <ms>]     # default 500ms; used for all subsequent walks
              [--include-addresses]
              (--community <str> | --v3-user <user> [...])
```

**SNMP version selection:** If `--v3-user` is provided, SNMPv3 is used
(and `--community` is ignored). Otherwise, `--community` is required and
SNMPv2c is used. Providing neither is an error.

SNMPv3 arguments: `--v3-user`, `--v3-auth-algo`, `--v3-auth-pass`,
`--v3-priv-algo`, `--v3-priv-pass`.

**Timeout defaults:** The library's `SnmpCredential::new()` defaults to
500ms (SNMP_MAIN_TIMEOUT). The CLI's `walk` and `status` subcommands
independently default to 5000ms via `--timeout` to be more forgiving for
interactive use. The `bulk` subcommand uses separate `--start-timeout`
(200ms, SNMP_START_TIMEOUT) and `--main-timeout` (500ms, SNMP_MAIN_TIMEOUT)
arguments.
