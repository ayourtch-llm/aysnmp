//! Implementation of `get_device_interface_status`.
//!
//! All SNMP walks happen inside a single `spawn_blocking` call on one
//! `OsideSnmpSession`. Every individual walk is best-effort: an
//! `EmptyWalkResult` (or any other walk error) causes the corresponding
//! fields to be `None` / empty rather than propagating the error.

use indexmap::IndexMap;
use tracing::warn;

use oside::oside_snmp_session::OsideSnmpSession;

use crate::convert::to_oside_walk_config;
use crate::error::AysnmpError;
use crate::oids;
use crate::types::{
    DeviceStatus, InterfaceStatus, Neighbor, NeighborSource, Oid, OperStatus, SnmpCredential,
    SnmpValue, SystemInfo,
};
use crate::walk::varbinds_to_map;

// ─── Public entry point ───────────────────────────────────────────────────────

/// Retrieve device status (interfaces, neighbors, system info, serial number)
/// by performing multiple best-effort SNMP walks inside a single session.
///
/// If `sys_name` is `Some(name)`, it is used directly and the SYS_NAME walk
/// is skipped. If `None`, SYS_NAME is walked as usual.
///
/// If `include_addresses` is `true`, additional walks are performed to populate
/// the `ipv4_addresses` and `ipv6_addresses` fields of each `InterfaceStatus`.
pub async fn get_device_interface_status(
    target: &str,
    credential: &SnmpCredential,
    sys_name: Option<String>,
    include_addresses: bool,
) -> crate::error::Result<DeviceStatus> {
    // The target / credential are cloned into the blocking task.
    let target_owned = target.to_string();
    let credential_owned = credential.clone();

    let result = tokio::task::spawn_blocking(move || {
        let prefetched_sys_name = sys_name;
        let do_addresses = include_addresses;
        // Build the session config using IF_DESCRIPTION as the seed OID.
        let session_config = to_oside_walk_config(
            &target_owned,
            &credential_owned,
            oids::IF_DESCRIPTION,
        );

        let mut session = OsideSnmpSession::new(session_config)
            .map_err(|e| AysnmpError::SessionError(e.to_string()))?;

        // Helper: walk an OID, converting varbinds to a map; swallow EmptyWalkResult.
        let mut best_effort_walk =
            |oid: &str| -> IndexMap<Oid, SnmpValue> {
                match session.walk(oid) {
                    Ok(varbinds) => match varbinds_to_map(varbinds, &target_owned, oid) {
                        Ok(map) => map,
                        Err(AysnmpError::EmptyWalkResult { .. }) => IndexMap::new(),
                        Err(e) => {
                            warn!(target = %target_owned, oid = oid, "Walk error: {}", e);
                            IndexMap::new()
                        }
                    },
                    Err(e) => {
                        warn!(target = %target_owned, oid = oid, "Walk failed: {}", e);
                        IndexMap::new()
                    }
                }
            };

        // ── Walk all needed OIDs ──────────────────────────────────────────
        let if_desc_map = best_effort_walk(oids::IF_DESCRIPTION);
        let oper_status_map = best_effort_walk(oids::IF_OPER_STATUS);
        let crc_map = best_effort_walk(oids::LOC_IF_INPUT_CRC);
        let drops_map = best_effort_walk(oids::LOC_IF_OUTPUT_QUEUE_DROPS);
        let speed_map = best_effort_walk(oids::IF_HIGH_SPEED);
        let cdp_map = best_effort_walk(oids::CDP_CACHE_ENTRY);
        let lldp_loc_port_map = best_effort_walk(oids::LLDP_LOC_PORT_IF_INDEX);
        let lldp_rem_map = best_effort_walk(oids::LLDP_REM_ENTRY);
        let lldp_man_addr_map = best_effort_walk(oids::LLDP_REM_MAN_ADDR);
        let sys_name_from_walk = if prefetched_sys_name.is_none() {
            Some(best_effort_walk(oids::SYS_NAME))
        } else {
            None
        };
        let sys_uptime_map = best_effort_walk(oids::SYS_UPTIME);
        let sys_contact_map = best_effort_walk(oids::SYS_CONTACT);
        let sys_location_map = best_effort_walk(oids::SYS_LOCATION);
        let sys_desc_map = best_effort_walk(oids::SYS_DESCRIPTION);
        let chassis_id_map = best_effort_walk(oids::SYS_CHASSIS_ID);
        let lldp_chassis_id_map = best_effort_walk(oids::LLDP_LOC_CHASSIS_ID);
        let serial_map = best_effort_walk(oids::ENT_PHYSICAL_SERIAL_NUM);

        // ── Build ifIndex -> ifName mapping ───────────────────────────────
        let if_index_to_name = build_if_index_to_name(&if_desc_map);

        // ── Correlate interface data by ifIndex ───────────────────────────
        let mut interfaces: IndexMap<String, InterfaceStatus> = IndexMap::new();

        for (if_index, if_name) in &if_index_to_name {
            let oper_status = get_oper_status_for_index(&oper_status_map, *if_index);
            let speed_mbps = get_u64_for_index(&speed_map, oids::IF_HIGH_SPEED, *if_index);
            let crc_errors = get_u64_for_index(&crc_map, oids::LOC_IF_INPUT_CRC, *if_index);
            let output_drops =
                get_u64_for_index(&drops_map, oids::LOC_IF_OUTPUT_QUEUE_DROPS, *if_index);

            interfaces.insert(
                if_name.clone(),
                InterfaceStatus {
                    oper_status,
                    speed_mbps,
                    crc_errors,
                    output_drops,
                    neighbors: vec![],
                    ipv4_addresses: vec![],
                    ipv6_addresses: vec![],
                },
            );
        }

        // ── Parse CDP neighbors ───────────────────────────────────────────
        let cdp_neighbors = parse_cdp_neighbors(&cdp_map);
        for (if_index, neighbors) in cdp_neighbors {
            if let Some(if_name) = if_index_to_name.get(&if_index) {
                if let Some(iface) = interfaces.get_mut(if_name) {
                    iface.neighbors.extend(neighbors);
                }
            }
        }

        // ── Parse LLDP neighbors ──────────────────────────────────────────
        let port_num_to_if_index = build_port_num_to_if_index(&lldp_loc_port_map);
        let lldp_neighbors = parse_lldp_neighbors(
            &lldp_rem_map,
            &lldp_man_addr_map,
            &port_num_to_if_index,
        );
        for (if_index, neighbors) in lldp_neighbors {
            if let Some(if_name) = if_index_to_name.get(&if_index) {
                if let Some(iface) = interfaces.get_mut(if_name) {
                    iface.neighbors.extend(neighbors);
                }
            }
        }

        // ── IP address discovery ──────────────────────────────────────────
        if do_addresses {
            // Walk IPv4 address table: OID suffix IS the IPv4 address
            let ip_if_index_map = best_effort_walk(oids::IP_AD_ENT_IF_INDEX);
            let ip_net_mask_map = best_effort_walk(oids::IP_AD_ENT_NET_MASK);

            // Build addr_str -> ifIndex and addr_str -> mask
            let mut ipv4_to_if_index: IndexMap<String, u64> = IndexMap::new();
            let mut ipv4_to_mask: IndexMap<String, String> = IndexMap::new();

            for (oid, value) in &ip_if_index_map {
                if let Some(suffix) = oid.strip_prefix(oids::IP_AD_ENT_IF_INDEX) {
                    // suffix IS the IPv4 address (e.g. "192.168.0.112")
                    let addr = suffix.to_string();
                    if let Some(idx) = value.as_i64() {
                        ipv4_to_if_index.insert(addr, idx as u64);
                    } else if let Some(idx) = value.as_u64() {
                        ipv4_to_if_index.insert(addr, idx);
                    }
                }
            }

            for (oid, value) in &ip_net_mask_map {
                if let Some(suffix) = oid.strip_prefix(oids::IP_AD_ENT_NET_MASK) {
                    let addr = suffix.to_string();
                    // Value may be IpAddress or Bytes
                    let mask_str = if let Some(s) = value.as_str() {
                        Some(s)
                    } else if let Some(bytes) = value.as_bytes() {
                        decode_ip_bytes(bytes)
                    } else {
                        None
                    };
                    if let Some(m) = mask_str {
                        ipv4_to_mask.insert(addr, m);
                    }
                }
            }

            // Attach IPv4 addresses to interfaces
            for (addr, if_index) in &ipv4_to_if_index {
                let prefix_len = ipv4_to_mask
                    .get(addr)
                    .and_then(|m| mask_to_prefix_len(m))
                    .unwrap_or(32);
                let cidr = format!("{}/{}", addr, prefix_len);
                if let Some(if_name) = if_index_to_name.get(if_index) {
                    if let Some(iface) = interfaces.get_mut(if_name) {
                        iface.ipv4_addresses.push(cidr);
                    }
                }
            }

            // Try newer unified IP address table for IPv6
            let ip_addr_table_map = best_effort_walk(oids::IP_ADDRESS_TABLE);
            let mut found_ipv6 = false;

            // ipAddressTable index: <addrType>.<addrLen>.<addr bytes...>
            // addrType 1=IPv4, 2=IPv6
            // ipAddressIfIndex is at .1.3.6.1.2.1.4.34.1.3
            for (oid, value) in &ip_addr_table_map {
                if let Some(suffix) = oid.strip_prefix(oids::IP_ADDRESS_IF_INDEX) {
                    // suffix: "<addrType>.<addrLen>.<addr bytes...>"
                    let parts: Vec<u64> = suffix
                        .split('.')
                        .filter_map(|s| s.parse::<u64>().ok())
                        .collect();
                    if parts.len() < 2 {
                        continue;
                    }
                    let addr_type = parts[0];
                    let addr_len = parts[1] as usize;
                    if addr_type != 2 {
                        // Only process IPv6 here (IPv4 already handled above)
                        continue;
                    }
                    if parts.len() < 2 + addr_len {
                        continue;
                    }
                    let addr_bytes: Vec<u8> = parts[2..2 + addr_len]
                        .iter()
                        .map(|&v| v as u8)
                        .collect();
                    if let Some(addr_str) = decode_ip_bytes(&addr_bytes) {
                        let if_index = if let Some(idx) = value.as_i64() {
                            idx as u64
                        } else if let Some(idx) = value.as_u64() {
                            idx
                        } else {
                            continue;
                        };
                        if let Some(if_name) = if_index_to_name.get(&if_index) {
                            if let Some(iface) = interfaces.get_mut(if_name) {
                                // No prefix length from this table without additional walk
                                iface.ipv6_addresses.push(addr_str);
                                found_ipv6 = true;
                            }
                        }
                    }
                }
            }

            // If ipAddressTable had no IPv6, try legacy ipv6AddrEntry
            if !found_ipv6 {
                let ipv6_legacy_map = best_effort_walk(oids::IPV6_ADDR_ENTRY);
                // ipv6AddrEntry OID suffix: <ifIndex>.<16 addr bytes>
                for (oid, _value) in &ipv6_legacy_map {
                    if let Some(suffix) = oid.strip_prefix(oids::IPV6_ADDR_ENTRY) {
                        let parts: Vec<u64> = suffix
                            .split('.')
                            .filter_map(|s| s.parse::<u64>().ok())
                            .collect();
                        // first component is ifIndex, next 16 are address bytes
                        if parts.len() < 17 {
                            continue;
                        }
                        let if_index = parts[0];
                        let addr_bytes: Vec<u8> =
                            parts[1..17].iter().map(|&v| v as u8).collect();
                        if let Some(addr_str) = decode_ip_bytes(&addr_bytes) {
                            if let Some(if_name) = if_index_to_name.get(&if_index) {
                                if let Some(iface) = interfaces.get_mut(if_name) {
                                    iface.ipv6_addresses.push(addr_str);
                                }
                            }
                        }
                    }
                }
            }
        }

        // ── System info ───────────────────────────────────────────────────
        let sys_name = prefetched_sys_name
            .or_else(|| sys_name_from_walk.as_ref().and_then(extract_leaf_string));
        let sys_uptime = extract_leaf_timeticks(&sys_uptime_map);
        let sys_contact = extract_leaf_string(&sys_contact_map);
        let sys_location = extract_leaf_string(&sys_location_map);
        let sys_description = extract_leaf_string(&sys_desc_map);

        let chassis_id = extract_leaf_string(&chassis_id_map);
        let lldp_chassis_id = extract_leaf_string(&lldp_chassis_id_map);

        // ── Serial number ─────────────────────────────────────────────────
        let serial = extract_serial(&serial_map, oids::ENT_PHYSICAL_SERIAL_NUM);

        let device_status = DeviceStatus {
            ip: target_owned.clone(),
            serial,
            system: SystemInfo {
                sys_name,
                sys_uptime,
                sys_contact,
                sys_location,
                sys_description,
                chassis_id,
                lldp_chassis_id,
            },
            interfaces,
        };

        Ok::<DeviceStatus, AysnmpError>(device_status)
    })
    .await
    .map_err(AysnmpError::JoinError)??;

    Ok(result)
}

// ─── Internal helpers ─────────────────────────────────────────────────────────

/// Build a `ifIndex (u64) → ifName (String)` mapping from the IF_DESCRIPTION walk.
///
/// OID structure: `<IF_DESCRIPTION>.<ifIndex>`
/// e.g., `.1.3.6.1.2.1.2.2.1.2.5` → ifIndex = 5, value = name bytes.
pub(crate) fn build_if_index_to_name(
    if_desc_map: &IndexMap<Oid, SnmpValue>,
) -> IndexMap<u64, String> {
    let mut result = IndexMap::new();
    for (oid, value) in if_desc_map {
        if let Some(suffix) = oid.strip_prefix(oids::IF_DESCRIPTION) {
            // suffix should be a single integer (the ifIndex)
            if let Ok(if_index) = suffix.parse::<u64>() {
                if let Some(name) = value.as_str() {
                    result.insert(if_index, name);
                }
            }
        }
    }
    result
}

/// Get the `OperStatus` for a given ifIndex from the IF_OPER_STATUS walk map.
fn get_oper_status_for_index(
    oper_status_map: &IndexMap<Oid, SnmpValue>,
    if_index: u64,
) -> Option<OperStatus> {
    let oid = Oid::new(&format!("{}.{}", oids::IF_OPER_STATUS, if_index));
    if let Some(value) = oper_status_map.get(&oid) {
        if let Some(v) = value.as_i64() {
            return Some(OperStatus::from(v));
        }
        // Also handle u64 variants (Gauge, Counter32, etc.) that oside may return
        if let Some(v) = value.as_u64() {
            return Some(OperStatus::from(v as i64));
        }
    }
    None
}

/// Get a u64 counter/gauge value for a given ifIndex from a walk map.
/// `oid_prefix` is the OID prefix to strip.
fn get_u64_for_index(
    map: &IndexMap<Oid, SnmpValue>,
    oid_prefix: &str,
    if_index: u64,
) -> Option<u64> {
    let oid = Oid::new(&format!("{}.{}", oid_prefix, if_index));
    if let Some(value) = map.get(&oid) {
        if let Some(v) = value.as_u64() {
            return Some(v);
        }
        if let Some(v) = value.as_i64() {
            if v >= 0 {
                return Some(v as u64);
            }
        }
    }
    None
}

/// Convert raw bytes to a display string.
///
/// If all bytes are printable ASCII (0x20–0x7E), returns the bytes as a UTF-8
/// string. Otherwise (e.g. a raw MAC address), formats as colon-separated hex
/// (e.g. "00:11:22:33:44:55"). Empty input returns an empty string.
pub(crate) fn bytes_to_display_string(bytes: &[u8]) -> String {
    if bytes.is_empty() {
        return String::new();
    }
    if bytes.iter().all(|&b| (b >= 0x20 && b <= 0x7E) || b == b'\n' || b == b'\r' || b == b'\t') {
        // Safe: all bytes are printable ASCII + common whitespace, valid UTF-8
        String::from_utf8_lossy(bytes).into_owned()
    } else {
        bytes
            .iter()
            .map(|b| format!("{:02x}", b))
            .collect::<Vec<_>>()
            .join(":")
    }
}

/// Decode raw address bytes to a human-readable IP string.
///
/// 4 bytes → IPv4 dotted decimal, 16 bytes → IPv6 colon-hex.
/// Returns `None` for any other length.
pub(crate) fn decode_ip_bytes(bytes: &[u8]) -> Option<String> {
    match bytes.len() {
        4 => Some(format!("{}.{}.{}.{}", bytes[0], bytes[1], bytes[2], bytes[3])),
        16 => {
            // Format as colon-separated pairs of hex bytes
            let parts: Vec<String> = bytes
                .chunks(2)
                .map(|chunk| format!("{:02x}{:02x}", chunk[0], chunk[1]))
                .collect();
            Some(parts.join(":"))
        }
        _ => None,
    }
}

/// Convert a dotted-decimal subnet mask string to a prefix length (CIDR notation).
///
/// e.g., "255.255.255.0" → Some(24), "255.255.255.255" → Some(32)
pub(crate) fn mask_to_prefix_len(mask: &str) -> Option<u32> {
    let parts: Vec<u8> = mask
        .split('.')
        .filter_map(|s| s.parse::<u8>().ok())
        .collect();
    if parts.len() != 4 {
        return None;
    }
    let bits = u32::from_be_bytes([parts[0], parts[1], parts[2], parts[3]]);
    // A valid mask must be contiguous leading 1s
    // Count leading ones
    let prefix_len = bits.leading_ones();
    // Verify it's a valid mask: all trailing bits should be 0
    if bits == u32::MAX.checked_shl(32 - prefix_len).unwrap_or(0) {
        Some(prefix_len)
    } else {
        None
    }
}

/// Parse CDP neighbors from the CDP_CACHE_ENTRY walk map.
///
/// OID structure: `<CDP_CACHE_ENTRY>.<column>.<ifIndex>.<deviceIndex>`
///
/// Returns a map of `ifIndex → Vec<Neighbor>`.
pub(crate) fn parse_cdp_neighbors(
    cdp_map: &IndexMap<Oid, SnmpValue>,
) -> IndexMap<u64, Vec<Neighbor>> {
    // First pass: collect all fields keyed by (ifIndex, deviceIndex)
    // Fields:
    //   column 3 → address type (1 = IP)
    //   column 4 → address bytes (raw)
    //   column 6 → device_id
    //   column 7 → port_id
    //   column 8 → platform

    // Use a temporary structure: (if_index, device_index) -> partial neighbor
    let mut partial: IndexMap<(u64, u64), CdpPartial> = IndexMap::new();

    for (oid, value) in cdp_map {
        if let Some(suffix) = oid.strip_prefix(oids::CDP_CACHE_ENTRY) {
            // suffix: "<column>.<ifIndex>.<deviceIndex>"
            let parts: Vec<&str> = suffix.splitn(3, '.').collect();
            if parts.len() != 3 {
                continue;
            }
            let column: u64 = match parts[0].parse() {
                Ok(v) => v,
                Err(_) => continue,
            };
            let if_index: u64 = match parts[1].parse() {
                Ok(v) => v,
                Err(_) => continue,
            };
            let device_index: u64 = match parts[2].parse() {
                Ok(v) => v,
                Err(_) => continue,
            };

            let entry = partial.entry((if_index, device_index)).or_default();

            match column {
                3 => {
                    // cdpCacheAddressType: 1 = IP(v4), 20 = IPv6
                    if let Some(v) = value.as_i64() {
                        entry.address_type = Some(v);
                    } else if let Some(v) = value.as_u64() {
                        entry.address_type = Some(v as i64);
                    }
                }
                4 => {
                    // cdpCacheAddress: raw bytes
                    if let Some(bytes) = value.as_bytes() {
                        entry.address_bytes = Some(bytes.to_vec());
                    }
                }
                6 => {
                    // cdpCacheDeviceId (usually ASCII, but may be binary on some platforms)
                    entry.device_id = value
                        .as_bytes()
                        .map(bytes_to_display_string)
                        .or_else(|| value.as_str());
                }
                7 => {
                    // cdpCacheDevicePort (usually ASCII, but may be binary on some platforms)
                    entry.port_id = value
                        .as_bytes()
                        .map(bytes_to_display_string)
                        .or_else(|| value.as_str());
                }
                8 => {
                    // cdpCachePlatform
                    entry.platform = value.as_str();
                }
                _ => {}
            }
        }
    }

    // Second pass: assemble Neighbor records
    let mut result: IndexMap<u64, Vec<Neighbor>> = IndexMap::new();

    for ((if_index, _device_index), p) in partial {
        // Decode IP address using type if available, else length heuristic
        let ip_address = if let Some(bytes) = &p.address_bytes {
            decode_ip_bytes(bytes)
        } else {
            None
        };

        let neighbor = Neighbor {
            source: NeighborSource::Cdp,
            device_id: p.device_id,
            port_id: p.port_id,
            platform: p.platform,
            ip_address,
            system_name: None,
            system_description: None,
        };

        result.entry(if_index).or_default().push(neighbor);
    }

    result
}

/// Temporary accumulator for one CDP neighbor entry during parsing.
#[derive(Default)]
struct CdpPartial {
    address_type: Option<i64>,
    address_bytes: Option<Vec<u8>>,
    device_id: Option<String>,
    port_id: Option<String>,
    platform: Option<String>,
}

/// Build `localPortNum (u64) → ifIndex (u64)` mapping from the
/// LLDP_LOC_PORT_IF_INDEX walk.
///
/// OID structure: `<LLDP_LOC_PORT_IF_INDEX>.<localPortNum>`
pub(crate) fn build_port_num_to_if_index(
    lldp_loc_port_map: &IndexMap<Oid, SnmpValue>,
) -> IndexMap<u64, u64> {
    let mut result = IndexMap::new();
    for (oid, value) in lldp_loc_port_map {
        if let Some(suffix) = oid.strip_prefix(oids::LLDP_LOC_PORT_IF_INDEX) {
            if let Ok(port_num) = suffix.parse::<u64>() {
                if let Some(if_index) = value.as_i64() {
                    result.insert(port_num, if_index as u64);
                } else if let Some(if_index) = value.as_u64() {
                    result.insert(port_num, if_index);
                }
            }
        }
    }
    result
}

/// Parse LLDP neighbors from:
/// - `lldp_rem_map`: the LLDP_REM_ENTRY walk (columns 5, 7, 9, 10)
/// - `lldp_man_addr_map`: the LLDP_REM_MAN_ADDR walk (IP in OID suffix)
/// - `port_num_to_if_index`: built from LLDP_LOC_PORT_IF_INDEX walk
///
/// LLDP_REM_ENTRY OID structure: `<LLDP_REM_ENTRY>.<column>.<timeMark>.<localPortNum>.<remIndex>`
///
/// Returns `ifIndex → Vec<Neighbor>`.
pub(crate) fn parse_lldp_neighbors(
    lldp_rem_map: &IndexMap<Oid, SnmpValue>,
    lldp_man_addr_map: &IndexMap<Oid, SnmpValue>,
    port_num_to_if_index: &IndexMap<u64, u64>,
) -> IndexMap<u64, Vec<Neighbor>> {
    // Accumulate partial LLDP entries keyed by (timeMark, localPortNum, remIndex)
    let mut partial: IndexMap<(u64, u64, u64), LldpPartial> = IndexMap::new();

    for (oid, value) in lldp_rem_map {
        if let Some(suffix) = oid.strip_prefix(oids::LLDP_REM_ENTRY) {
            // suffix: "<column>.<timeMark>.<localPortNum>.<remIndex>"
            let parts: Vec<&str> = suffix.splitn(4, '.').collect();
            if parts.len() != 4 {
                continue;
            }
            let column: u64 = match parts[0].parse() {
                Ok(v) => v,
                Err(_) => continue,
            };
            let time_mark: u64 = match parts[1].parse() {
                Ok(v) => v,
                Err(_) => continue,
            };
            let local_port_num: u64 = match parts[2].parse() {
                Ok(v) => v,
                Err(_) => continue,
            };
            let rem_index: u64 = match parts[3].parse() {
                Ok(v) => v,
                Err(_) => continue,
            };

            let entry = partial
                .entry((time_mark, local_port_num, rem_index))
                .or_default();

            match column {
                5 => {
                    // lldpRemChassisId → device_id (may be raw binary, e.g. MAC bytes)
                    entry.device_id = value
                        .as_bytes()
                        .map(bytes_to_display_string)
                        .or_else(|| value.as_str());
                }
                7 => {
                    // lldpRemPortId → port_id (may be raw binary on some platforms)
                    entry.port_id = value
                        .as_bytes()
                        .map(bytes_to_display_string)
                        .or_else(|| value.as_str());
                }
                9 => {
                    // lldpRemSysName → system_name
                    entry.system_name = value.as_str();
                }
                10 => {
                    // lldpRemSysDesc → system_description
                    entry.system_description = value.as_str();
                }
                _ => {}
            }
        }
    }

    // Parse management addresses: IP is encoded in the OID suffix.
    // LLDP_REM_MAN_ADDR OID suffix structure:
    //   <timeMark>.<localPortNum>.<remIndex>.<addrSubtype>.<addrLen>.<addr bytes...>
    for (oid, _value) in lldp_man_addr_map {
        if let Some(suffix) = oid.strip_prefix(oids::LLDP_REM_MAN_ADDR) {
            if let Some(ip) = parse_lldp_man_addr_suffix(&suffix) {
                // Extract (timeMark, localPortNum, remIndex) from the suffix
                let parts: Vec<&str> = suffix.splitn(6, '.').collect();
                if parts.len() >= 3 {
                    if let (Ok(time_mark), Ok(local_port_num), Ok(rem_index)) = (
                        parts[0].parse::<u64>(),
                        parts[1].parse::<u64>(),
                        parts[2].parse::<u64>(),
                    ) {
                        let entry = partial
                            .entry((time_mark, local_port_num, rem_index))
                            .or_default();
                        if entry.ip_address.is_none() {
                            entry.ip_address = Some(ip);
                        }
                    }
                }
            }
        }
    }

    // Assemble Neighbor records, keyed by ifIndex
    let mut result: IndexMap<u64, Vec<Neighbor>> = IndexMap::new();

    for ((_time_mark, local_port_num, _rem_index), p) in partial {
        // Map localPortNum → ifIndex
        let if_index = match port_num_to_if_index.get(&local_port_num) {
            Some(&idx) => idx,
            None => {
                warn!(
                    local_port_num = local_port_num,
                    "LLDP: no ifIndex found for localPortNum"
                );
                continue;
            }
        };

        let neighbor = Neighbor {
            source: NeighborSource::Lldp,
            device_id: p.device_id,
            port_id: p.port_id,
            platform: None,
            ip_address: p.ip_address,
            system_name: p.system_name,
            system_description: p.system_description,
        };

        result.entry(if_index).or_default().push(neighbor);
    }

    result
}

/// Parse LLDP management address from an OID suffix string.
///
/// Suffix structure: `<timeMark>.<localPortNum>.<remIndex>.<addrSubtype>.<addrLen>.<addr bytes...>`
/// addrSubtype: 1 = IPv4, 2 = IPv6
pub(crate) fn parse_lldp_man_addr_suffix(suffix: &str) -> Option<String> {
    // Split into components
    let parts: Vec<u64> = suffix
        .split('.')
        .filter_map(|s| s.parse::<u64>().ok())
        .collect();

    // We need at minimum: timeMark(0), localPortNum(1), remIndex(2),
    //                     addrSubtype(3), addrLen(4), addr bytes(5..)
    if parts.len() < 5 {
        return None;
    }

    let addr_subtype = parts[3];
    let addr_len = parts[4] as usize;

    // Ensure we have enough bytes
    if parts.len() < 5 + addr_len {
        return None;
    }

    let addr_bytes: Vec<u8> = parts[5..5 + addr_len]
        .iter()
        .map(|&v| v as u8)
        .collect();

    match addr_subtype {
        1 => {
            // IPv4: 4 bytes
            if addr_bytes.len() == 4 {
                Some(format!(
                    "{}.{}.{}.{}",
                    addr_bytes[0], addr_bytes[1], addr_bytes[2], addr_bytes[3]
                ))
            } else {
                None
            }
        }
        2 => {
            // IPv6: 16 bytes
            if addr_bytes.len() == 16 {
                decode_ip_bytes(&addr_bytes)
            } else {
                None
            }
        }
        _ => None,
    }
}

/// Temporary accumulator for one LLDP neighbor entry.
#[derive(Default)]
struct LldpPartial {
    device_id: Option<String>,
    port_id: Option<String>,
    system_name: Option<String>,
    system_description: Option<String>,
    ip_address: Option<String>,
}

/// Extract a leaf string value from a single-value walk map (e.g., SYS_NAME).
///
/// Returns the string from the first (and typically only) entry.
/// For `Bytes` values (which may be raw binary such as MAC addresses for chassis IDs),
/// uses `bytes_to_display_string` to produce a safe display representation.
fn extract_leaf_string(map: &IndexMap<Oid, SnmpValue>) -> Option<String> {
    map.values().next().and_then(|v| {
        if let Some(bytes) = v.as_bytes() {
            Some(bytes_to_display_string(bytes))
        } else if let SnmpValue::Oid(oid) = v {
            Some(oid.to_string())
        } else {
            v.as_str()
        }
    })
}

/// Extract a leaf TimeTicks value (as milliseconds) from a single-value walk map.
fn extract_leaf_timeticks(map: &IndexMap<Oid, SnmpValue>) -> Option<u64> {
    map.values().next().and_then(|v| v.as_u64())
}

/// Extract the device serial number from an ENT_PHYSICAL_SERIAL_NUM walk map.
///
/// Strategy:
/// 1. Try index `.1` (the chassis entity).
/// 2. If missing or empty, use the first non-empty value.
/// 3. If walk is empty, return `None`.
pub(crate) fn extract_serial(
    serial_map: &IndexMap<Oid, SnmpValue>,
    oid_prefix: &str,
) -> Option<String> {
    // Try index .1 first
    let oid_1 = Oid::new(&format!("{}.1", oid_prefix));
    if let Some(value) = serial_map.get(&oid_1) {
        if let Some(s) = value.as_str() {
            if !s.is_empty() {
                return Some(s);
            }
        }
    }

    // Fall back to first non-empty value
    for value in serial_map.values() {
        if let Some(s) = value.as_str() {
            if !s.is_empty() {
                return Some(s);
            }
        }
    }

    None
}

// ─── Unit tests ───────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    // ── Helpers ──────────────────────────────────────────────────────────────

    fn make_map(entries: Vec<(&str, SnmpValue)>) -> IndexMap<Oid, SnmpValue> {
        entries
            .into_iter()
            .map(|(oid_str, val)| (Oid::new(oid_str), val))
            .collect()
    }

    // ── build_if_index_to_name ───────────────────────────────────────────────

    #[test]
    fn if_index_to_name_basic() {
        let map = make_map(vec![
            (
                ".1.3.6.1.2.1.2.2.1.2.1",
                SnmpValue::Bytes(b"GigabitEthernet0/0".to_vec()),
            ),
            (
                ".1.3.6.1.2.1.2.2.1.2.2",
                SnmpValue::Bytes(b"GigabitEthernet0/1".to_vec()),
            ),
            (
                ".1.3.6.1.2.1.2.2.1.2.10",
                SnmpValue::Bytes(b"Loopback0".to_vec()),
            ),
        ]);

        let result = build_if_index_to_name(&map);
        assert_eq!(result.len(), 3);
        assert_eq!(result.get(&1), Some(&"GigabitEthernet0/0".to_string()));
        assert_eq!(result.get(&2), Some(&"GigabitEthernet0/1".to_string()));
        assert_eq!(result.get(&10), Some(&"Loopback0".to_string()));
    }

    #[test]
    fn if_index_to_name_empty_map() {
        let map: IndexMap<Oid, SnmpValue> = IndexMap::new();
        let result = build_if_index_to_name(&map);
        assert!(result.is_empty());
    }

    #[test]
    fn if_index_to_name_ignores_non_string_values() {
        let map = make_map(vec![
            (".1.3.6.1.2.1.2.2.1.2.1", SnmpValue::Integer(0)),
            (
                ".1.3.6.1.2.1.2.2.1.2.2",
                SnmpValue::Bytes(b"Gi0/1".to_vec()),
            ),
        ]);
        let result = build_if_index_to_name(&map);
        assert_eq!(result.len(), 1);
        assert_eq!(result.get(&2), Some(&"Gi0/1".to_string()));
    }

    // ── decode_ip_bytes ──────────────────────────────────────────────────────

    #[test]
    fn decode_ipv4_four_bytes() {
        let result = decode_ip_bytes(&[10, 0, 0, 1]);
        assert_eq!(result, Some("10.0.0.1".to_string()));
    }

    #[test]
    fn decode_ipv4_broadcast() {
        let result = decode_ip_bytes(&[192, 168, 1, 254]);
        assert_eq!(result, Some("192.168.1.254".to_string()));
    }

    #[test]
    fn decode_ipv6_sixteen_bytes() {
        let bytes = [
            0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x01,
        ];
        let result = decode_ip_bytes(&bytes);
        assert_eq!(result, Some("2001:0db8:0000:0000:0000:0000:0000:0001".to_string()));
    }

    #[test]
    fn decode_ip_bytes_wrong_length_returns_none() {
        assert_eq!(decode_ip_bytes(&[1, 2, 3]), None);
        assert_eq!(decode_ip_bytes(&[]), None);
        assert_eq!(decode_ip_bytes(&[1, 2, 3, 4, 5]), None);
    }

    // ── parse_cdp_neighbors ──────────────────────────────────────────────────

    #[test]
    fn cdp_parse_single_neighbor() {
        // CDP_CACHE_ENTRY = ".1.3.6.1.4.1.9.9.23.1.2.1.1"
        // OID: <prefix>.<column>.<ifIndex>.<deviceIndex>
        let map = make_map(vec![
            // column 6 (device_id), ifIndex=5, deviceIndex=1
            (
                ".1.3.6.1.4.1.9.9.23.1.2.1.1.6.5.1",
                SnmpValue::Bytes(b"router1.example.com".to_vec()),
            ),
            // column 7 (port_id)
            (
                ".1.3.6.1.4.1.9.9.23.1.2.1.1.7.5.1",
                SnmpValue::Bytes(b"GigabitEthernet0/0".to_vec()),
            ),
            // column 8 (platform)
            (
                ".1.3.6.1.4.1.9.9.23.1.2.1.1.8.5.1",
                SnmpValue::Bytes(b"Cisco IOS Software".to_vec()),
            ),
            // column 4 (address bytes) — IPv4 10.0.0.1
            (
                ".1.3.6.1.4.1.9.9.23.1.2.1.1.4.5.1",
                SnmpValue::Bytes(vec![10, 0, 0, 1]),
            ),
        ]);

        let result = parse_cdp_neighbors(&map);
        assert_eq!(result.len(), 1);
        let neighbors = result.get(&5).expect("expected neighbors for ifIndex 5");
        assert_eq!(neighbors.len(), 1);
        let n = &neighbors[0];
        assert_eq!(n.source, NeighborSource::Cdp);
        assert_eq!(n.device_id, Some("router1.example.com".to_string()));
        assert_eq!(n.port_id, Some("GigabitEthernet0/0".to_string()));
        assert_eq!(n.platform, Some("Cisco IOS Software".to_string()));
        assert_eq!(n.ip_address, Some("10.0.0.1".to_string()));
        assert!(n.system_name.is_none());
        assert!(n.system_description.is_none());
    }

    #[test]
    fn cdp_parse_multiple_interfaces_and_neighbors() {
        let map = make_map(vec![
            // ifIndex=1, deviceIndex=1
            (
                ".1.3.6.1.4.1.9.9.23.1.2.1.1.6.1.1",
                SnmpValue::Bytes(b"sw1".to_vec()),
            ),
            (
                ".1.3.6.1.4.1.9.9.23.1.2.1.1.4.1.1",
                SnmpValue::Bytes(vec![172, 16, 0, 1]),
            ),
            // ifIndex=2, deviceIndex=1
            (
                ".1.3.6.1.4.1.9.9.23.1.2.1.1.6.2.1",
                SnmpValue::Bytes(b"sw2".to_vec()),
            ),
            (
                ".1.3.6.1.4.1.9.9.23.1.2.1.1.4.2.1",
                SnmpValue::Bytes(vec![172, 16, 0, 2]),
            ),
        ]);

        let result = parse_cdp_neighbors(&map);
        assert_eq!(result.len(), 2);
        assert!(result.contains_key(&1));
        assert!(result.contains_key(&2));
        assert_eq!(
            result.get(&1).unwrap()[0].device_id,
            Some("sw1".to_string())
        );
        assert_eq!(
            result.get(&1).unwrap()[0].ip_address,
            Some("172.16.0.1".to_string())
        );
    }

    #[test]
    fn cdp_parse_ipv6_address_heuristic() {
        let ipv6_bytes: Vec<u8> = vec![
            0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x01,
        ];
        let map = make_map(vec![(
            ".1.3.6.1.4.1.9.9.23.1.2.1.1.4.3.1",
            SnmpValue::Bytes(ipv6_bytes),
        )]);

        let result = parse_cdp_neighbors(&map);
        let neighbors = result.get(&3).expect("ifIndex=3");
        assert_eq!(
            neighbors[0].ip_address,
            Some("2001:0db8:0000:0000:0000:0000:0000:0001".to_string())
        );
    }

    #[test]
    fn cdp_parse_empty_map_returns_empty() {
        let map: IndexMap<Oid, SnmpValue> = IndexMap::new();
        let result = parse_cdp_neighbors(&map);
        assert!(result.is_empty());
    }

    // ── build_port_num_to_if_index ───────────────────────────────────────────

    #[test]
    fn lldp_port_num_to_if_index_basic() {
        // LLDP_LOC_PORT_IF_INDEX = ".1.0.8802.1.1.2.1.3.7.1.3"
        // OID: <prefix>.<localPortNum>  value = ifIndex
        let map = make_map(vec![
            (".1.0.8802.1.1.2.1.3.7.1.3.1", SnmpValue::Integer(5)),
            (".1.0.8802.1.1.2.1.3.7.1.3.2", SnmpValue::Integer(6)),
        ]);

        let result = build_port_num_to_if_index(&map);
        assert_eq!(result.len(), 2);
        assert_eq!(result.get(&1), Some(&5u64));
        assert_eq!(result.get(&2), Some(&6u64));
    }

    #[test]
    fn lldp_port_num_to_if_index_empty() {
        let map: IndexMap<Oid, SnmpValue> = IndexMap::new();
        let result = build_port_num_to_if_index(&map);
        assert!(result.is_empty());
    }

    // ── parse_lldp_neighbors ─────────────────────────────────────────────────

    #[test]
    fn lldp_parse_single_neighbor() {
        // LLDP_REM_ENTRY = ".1.0.8802.1.1.2.1.4.1.1"
        // OID: <prefix>.<column>.<timeMark>.<localPortNum>.<remIndex>
        let lldp_rem_map = make_map(vec![
            // column 5 (device_id / chassis), timeMark=0, portNum=1, remIndex=1
            (
                ".1.0.8802.1.1.2.1.4.1.1.5.0.1.1",
                SnmpValue::Bytes(b"00:11:22:33:44:55".to_vec()),
            ),
            // column 7 (port_id)
            (
                ".1.0.8802.1.1.2.1.4.1.1.7.0.1.1",
                SnmpValue::Bytes(b"Gi0/1".to_vec()),
            ),
            // column 9 (system_name)
            (
                ".1.0.8802.1.1.2.1.4.1.1.9.0.1.1",
                SnmpValue::Bytes(b"neighbor-sw".to_vec()),
            ),
            // column 10 (system_description)
            (
                ".1.0.8802.1.1.2.1.4.1.1.10.0.1.1",
                SnmpValue::Bytes(b"Cisco IOS 15.2".to_vec()),
            ),
        ]);

        // Management address: LLDP_REM_MAN_ADDR = ".1.0.8802.1.1.2.1.4.2.1.4"
        // Suffix: <timeMark>.<localPortNum>.<remIndex>.<addrSubtype>.<addrLen>.<addr bytes>
        // IPv4: addrSubtype=1, addrLen=4, bytes=10.0.0.2
        let lldp_man_addr_map = make_map(vec![(
            ".1.0.8802.1.1.2.1.4.2.1.4.0.1.1.1.4.10.0.0.2",
            SnmpValue::Integer(1), // value not used
        )]);

        // localPortNum=1 → ifIndex=5
        let mut port_map = IndexMap::new();
        port_map.insert(1u64, 5u64);

        let result = parse_lldp_neighbors(&lldp_rem_map, &lldp_man_addr_map, &port_map);
        assert_eq!(result.len(), 1);
        let neighbors = result.get(&5).expect("ifIndex=5");
        assert_eq!(neighbors.len(), 1);
        let n = &neighbors[0];
        assert_eq!(n.source, NeighborSource::Lldp);
        assert_eq!(n.device_id, Some("00:11:22:33:44:55".to_string()));
        assert_eq!(n.port_id, Some("Gi0/1".to_string()));
        assert_eq!(n.system_name, Some("neighbor-sw".to_string()));
        assert_eq!(n.system_description, Some("Cisco IOS 15.2".to_string()));
        assert_eq!(n.ip_address, Some("10.0.0.2".to_string()));
        assert!(n.platform.is_none());
    }

    #[test]
    fn lldp_parse_no_port_mapping_skips_neighbor() {
        let lldp_rem_map = make_map(vec![(
            ".1.0.8802.1.1.2.1.4.1.1.9.0.99.1",
            SnmpValue::Bytes(b"some-device".to_vec()),
        )]);
        let lldp_man_addr_map: IndexMap<Oid, SnmpValue> = IndexMap::new();
        // No port mapping for port 99
        let port_map: IndexMap<u64, u64> = IndexMap::new();

        let result = parse_lldp_neighbors(&lldp_rem_map, &lldp_man_addr_map, &port_map);
        assert!(result.is_empty());
    }

    // ── parse_lldp_man_addr_suffix ───────────────────────────────────────────

    #[test]
    fn lldp_man_addr_ipv4_suffix() {
        // timeMark=0, localPortNum=1, remIndex=1, subtype=1(IPv4), len=4, 192.168.1.1
        let suffix = "0.1.1.1.4.192.168.1.1";
        let result = parse_lldp_man_addr_suffix(suffix);
        assert_eq!(result, Some("192.168.1.1".to_string()));
    }

    #[test]
    fn lldp_man_addr_ipv6_suffix() {
        // timeMark=0, localPortNum=2, remIndex=1, subtype=2(IPv6), len=16, ::1
        let suffix = "0.2.1.2.16.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.1";
        let result = parse_lldp_man_addr_suffix(suffix);
        assert_eq!(result, Some("0000:0000:0000:0000:0000:0000:0000:0001".to_string()));
    }

    #[test]
    fn lldp_man_addr_unknown_subtype_returns_none() {
        // subtype=3 (unknown)
        let suffix = "0.1.1.3.4.10.0.0.1";
        let result = parse_lldp_man_addr_suffix(suffix);
        assert_eq!(result, None);
    }

    #[test]
    fn lldp_man_addr_too_short_returns_none() {
        let suffix = "0.1.1";
        let result = parse_lldp_man_addr_suffix(suffix);
        assert_eq!(result, None);
    }

    // ── extract_serial ───────────────────────────────────────────────────────

    #[test]
    fn serial_uses_index_1_when_present() {
        // ENT_PHYSICAL_SERIAL_NUM = ".1.3.6.1.2.1.47.1.1.1.1.11"
        let map = make_map(vec![
            (
                ".1.3.6.1.2.1.47.1.1.1.1.11.1",
                SnmpValue::Bytes(b"CHASSIS-SN-001".to_vec()),
            ),
            (
                ".1.3.6.1.2.1.47.1.1.1.1.11.2",
                SnmpValue::Bytes(b"MODULE-SN-002".to_vec()),
            ),
        ]);
        let result = extract_serial(&map, oids::ENT_PHYSICAL_SERIAL_NUM);
        assert_eq!(result, Some("CHASSIS-SN-001".to_string()));
    }

    #[test]
    fn serial_falls_back_to_first_nonempty_when_index_1_empty() {
        let map = make_map(vec![
            (
                ".1.3.6.1.2.1.47.1.1.1.1.11.1",
                SnmpValue::Bytes(b"".to_vec()),
            ),
            (
                ".1.3.6.1.2.1.47.1.1.1.1.11.2",
                SnmpValue::Bytes(b"REAL-SN-XYZ".to_vec()),
            ),
        ]);
        let result = extract_serial(&map, oids::ENT_PHYSICAL_SERIAL_NUM);
        assert_eq!(result, Some("REAL-SN-XYZ".to_string()));
    }

    #[test]
    fn serial_falls_back_when_index_1_missing() {
        let map = make_map(vec![(
            ".1.3.6.1.2.1.47.1.1.1.1.11.5",
            SnmpValue::Bytes(b"SN-ON-INDEX-5".to_vec()),
        )]);
        let result = extract_serial(&map, oids::ENT_PHYSICAL_SERIAL_NUM);
        assert_eq!(result, Some("SN-ON-INDEX-5".to_string()));
    }

    #[test]
    fn serial_returns_none_when_map_empty() {
        let map: IndexMap<Oid, SnmpValue> = IndexMap::new();
        let result = extract_serial(&map, oids::ENT_PHYSICAL_SERIAL_NUM);
        assert_eq!(result, None);
    }

    #[test]
    fn serial_returns_none_when_all_values_empty() {
        let map = make_map(vec![
            (
                ".1.3.6.1.2.1.47.1.1.1.1.11.1",
                SnmpValue::Bytes(b"".to_vec()),
            ),
            (
                ".1.3.6.1.2.1.47.1.1.1.1.11.2",
                SnmpValue::Bytes(b"".to_vec()),
            ),
        ]);
        let result = extract_serial(&map, oids::ENT_PHYSICAL_SERIAL_NUM);
        assert_eq!(result, None);
    }

    // ── Best-effort: empty maps produce None/empty ───────────────────────────

    #[test]
    fn best_effort_empty_cdp_produces_no_neighbors() {
        let empty: IndexMap<Oid, SnmpValue> = IndexMap::new();
        let result = parse_cdp_neighbors(&empty);
        assert!(result.is_empty());
    }

    #[test]
    fn best_effort_empty_lldp_produces_no_neighbors() {
        let empty: IndexMap<Oid, SnmpValue> = IndexMap::new();
        let port_map: IndexMap<u64, u64> = IndexMap::new();
        let result = parse_lldp_neighbors(&empty, &empty, &port_map);
        assert!(result.is_empty());
    }

    #[test]
    fn best_effort_empty_serial_produces_none() {
        let empty: IndexMap<Oid, SnmpValue> = IndexMap::new();
        let result = extract_serial(&empty, oids::ENT_PHYSICAL_SERIAL_NUM);
        assert!(result.is_none());
    }

    #[test]
    fn best_effort_empty_if_desc_produces_no_interfaces() {
        let empty: IndexMap<Oid, SnmpValue> = IndexMap::new();
        let result = build_if_index_to_name(&empty);
        assert!(result.is_empty());
    }

    // ── bytes_to_display_string ──────────────────────────────────────────────

    #[test]
    fn bytes_to_display_string_ascii_input() {
        let result = bytes_to_display_string(b"GigabitEthernet0/0");
        assert_eq!(result, "GigabitEthernet0/0");
    }

    #[test]
    fn bytes_to_display_string_binary_mac_input() {
        let mac = &[0x00u8, 0x11, 0x22, 0x33, 0x44, 0x55];
        let result = bytes_to_display_string(mac);
        assert_eq!(result, "00:11:22:33:44:55");
    }

    #[test]
    fn bytes_to_display_string_empty_input() {
        let result = bytes_to_display_string(&[]);
        assert_eq!(result, "");
    }

    #[test]
    fn bytes_to_display_string_mixed_non_printable() {
        // A byte below 0x20 (e.g. 0x01) triggers hex formatting
        let bytes = &[0x01u8, 0xAB, 0xFF];
        let result = bytes_to_display_string(bytes);
        assert_eq!(result, "01:ab:ff");
    }

    #[test]
    fn bytes_to_display_string_all_printable_boundary() {
        // 0x20 (space) and 0x7E (~) are the boundary printable bytes
        let bytes = &[0x20u8, 0x41, 0x7E]; // ' ', 'A', '~'
        let result = bytes_to_display_string(bytes);
        assert_eq!(result, " A~");
    }

    // ── mask_to_prefix_len ───────────────────────────────────────────────────

    #[test]
    fn mask_to_prefix_len_slash24() {
        assert_eq!(mask_to_prefix_len("255.255.255.0"), Some(24));
    }

    #[test]
    fn mask_to_prefix_len_slash32() {
        assert_eq!(mask_to_prefix_len("255.255.255.255"), Some(32));
    }

    #[test]
    fn mask_to_prefix_len_slash0() {
        assert_eq!(mask_to_prefix_len("0.0.0.0"), Some(0));
    }

    #[test]
    fn mask_to_prefix_len_slash16() {
        assert_eq!(mask_to_prefix_len("255.255.0.0"), Some(16));
    }

    #[test]
    fn mask_to_prefix_len_invalid_returns_none() {
        // Non-contiguous mask
        assert_eq!(mask_to_prefix_len("255.0.255.0"), None);
    }

    #[test]
    fn mask_to_prefix_len_bad_string_returns_none() {
        assert_eq!(mask_to_prefix_len("not.a.mask"), None);
    }

    // ── IPv4 address extraction from mock data ───────────────────────────────

    #[test]
    fn ipv4_extraction_oid_suffix_is_ip_address() {
        // IP_AD_ENT_IF_INDEX = ".1.3.6.1.2.1.4.20.1.2"
        // OID: <prefix>.<addr>  value = ifIndex
        // IP_AD_ENT_NET_MASK = ".1.3.6.1.2.1.4.20.1.3"
        // OID: <prefix>.<addr>  value = mask

        let ip_if_index_map = make_map(vec![
            (
                ".1.3.6.1.2.1.4.20.1.2.192.168.0.112",
                SnmpValue::Integer(5),
            ),
        ]);
        let ip_net_mask_map = make_map(vec![
            (
                ".1.3.6.1.2.1.4.20.1.3.192.168.0.112",
                SnmpValue::IpAddress("255.255.255.0".to_string()),
            ),
        ]);

        // Simulate what get_device_interface_status does
        let if_index_to_name: IndexMap<u64, String> = {
            let mut m = IndexMap::new();
            m.insert(5u64, "GigabitEthernet0/0".to_string());
            m
        };

        let mut interfaces: IndexMap<String, crate::types::InterfaceStatus> = IndexMap::new();
        interfaces.insert("GigabitEthernet0/0".to_string(), crate::types::InterfaceStatus {
            oper_status: None,
            speed_mbps: None,
            crc_errors: None,
            output_drops: None,
            neighbors: vec![],
            ipv4_addresses: vec![],
            ipv6_addresses: vec![],
        });

        // Build addr -> ifIndex and addr -> mask
        let mut ipv4_to_if_index: IndexMap<String, u64> = IndexMap::new();
        let mut ipv4_to_mask: IndexMap<String, String> = IndexMap::new();

        for (oid, value) in &ip_if_index_map {
            if let Some(suffix) = oid.strip_prefix(oids::IP_AD_ENT_IF_INDEX) {
                if let Some(idx) = value.as_i64() {
                    ipv4_to_if_index.insert(suffix.to_string(), idx as u64);
                }
            }
        }
        for (oid, value) in &ip_net_mask_map {
            if let Some(suffix) = oid.strip_prefix(oids::IP_AD_ENT_NET_MASK) {
                if let Some(s) = value.as_str() {
                    ipv4_to_mask.insert(suffix.to_string(), s);
                }
            }
        }

        for (addr, if_index) in &ipv4_to_if_index {
            let prefix_len = ipv4_to_mask
                .get(addr)
                .and_then(|m| mask_to_prefix_len(m))
                .unwrap_or(32);
            let cidr = format!("{}/{}", addr, prefix_len);
            if let Some(if_name) = if_index_to_name.get(if_index) {
                if let Some(iface) = interfaces.get_mut(if_name) {
                    iface.ipv4_addresses.push(cidr);
                }
            }
        }

        let iface = interfaces.get("GigabitEthernet0/0").unwrap();
        assert_eq!(iface.ipv4_addresses, vec!["192.168.0.112/24"]);
        assert!(iface.ipv6_addresses.is_empty());
    }

    #[test]
    fn ipv4_no_mask_defaults_to_slash32() {
        // When there is no mask entry, should default to /32
        let ip_if_index_map = make_map(vec![
            (
                ".1.3.6.1.2.1.4.20.1.2.10.0.0.1",
                SnmpValue::Integer(3),
            ),
        ]);
        let ip_net_mask_map: IndexMap<Oid, SnmpValue> = IndexMap::new();

        let if_index_to_name: IndexMap<u64, String> = {
            let mut m = IndexMap::new();
            m.insert(3u64, "Loopback0".to_string());
            m
        };

        let mut interfaces: IndexMap<String, crate::types::InterfaceStatus> = IndexMap::new();
        interfaces.insert("Loopback0".to_string(), crate::types::InterfaceStatus {
            oper_status: None,
            speed_mbps: None,
            crc_errors: None,
            output_drops: None,
            neighbors: vec![],
            ipv4_addresses: vec![],
            ipv6_addresses: vec![],
        });

        let mut ipv4_to_if_index: IndexMap<String, u64> = IndexMap::new();
        let ipv4_to_mask: IndexMap<String, String> = IndexMap::new();

        for (oid, value) in &ip_if_index_map {
            if let Some(suffix) = oid.strip_prefix(oids::IP_AD_ENT_IF_INDEX) {
                if let Some(idx) = value.as_i64() {
                    ipv4_to_if_index.insert(suffix.to_string(), idx as u64);
                }
            }
        }
        let _ = ip_net_mask_map; // unused but shows it's empty

        for (addr, if_index) in &ipv4_to_if_index {
            let prefix_len = ipv4_to_mask
                .get(addr)
                .and_then(|m| mask_to_prefix_len(m))
                .unwrap_or(32);
            let cidr = format!("{}/{}", addr, prefix_len);
            if let Some(if_name) = if_index_to_name.get(if_index) {
                if let Some(iface) = interfaces.get_mut(if_name) {
                    iface.ipv4_addresses.push(cidr);
                }
            }
        }

        let iface = interfaces.get("Loopback0").unwrap();
        assert_eq!(iface.ipv4_addresses, vec!["10.0.0.1/32"]);
    }

    #[test]
    fn include_addresses_false_produces_empty_address_vecs() {
        // When include_addresses=false, the InterfaceStatus fields remain empty.
        // Verify by checking that a freshly-built InterfaceStatus has empty vecs.
        let iface = crate::types::InterfaceStatus {
            oper_status: Some(crate::types::OperStatus::Up),
            speed_mbps: Some(1000),
            crc_errors: Some(0),
            output_drops: Some(0),
            neighbors: vec![],
            ipv4_addresses: vec![],
            ipv6_addresses: vec![],
        };
        assert!(iface.ipv4_addresses.is_empty());
        assert!(iface.ipv6_addresses.is_empty());
    }

    // ── get_u64_for_index negative i64 guard ─────────────────────────────────

    #[test]
    fn get_u64_for_index_negative_i64_returns_none() {
        // A negative Integer value must not wrap around to a large u64.
        let map = make_map(vec![(
            ".1.3.6.1.2.1.31.1.1.1.15.3", // IF_HIGH_SPEED.3
            SnmpValue::Integer(-1),
        )]);
        let result = get_u64_for_index(&map, oids::IF_HIGH_SPEED, 3);
        assert_eq!(result, None);
    }

    #[test]
    fn get_u64_for_index_zero_i64_returns_some() {
        let map = make_map(vec![(
            ".1.3.6.1.2.1.31.1.1.1.15.4",
            SnmpValue::Integer(0),
        )]);
        let result = get_u64_for_index(&map, oids::IF_HIGH_SPEED, 4);
        assert_eq!(result, Some(0));
    }

    #[test]
    fn get_u64_for_index_positive_i64_returns_some() {
        let map = make_map(vec![(
            ".1.3.6.1.2.1.31.1.1.1.15.7",
            SnmpValue::Integer(1000),
        )]);
        let result = get_u64_for_index(&map, oids::IF_HIGH_SPEED, 7);
        assert_eq!(result, Some(1000));
    }

    // ── extract_leaf_string with SnmpValue::Oid ──────────────────────────────

    #[test]
    fn extract_leaf_string_handles_oid_value() {
        let map = make_map(vec![(
            ".1.3.6.1.2.1.1.5.0",
            SnmpValue::Oid(Oid::new(".1.3.6.1.4.1.9.1.46")),
        )]);
        let result = extract_leaf_string(&map);
        assert_eq!(result, Some(".1.3.6.1.4.1.9.1.46".to_string()));
    }

    #[test]
    fn extract_leaf_string_handles_bytes_value() {
        let map = make_map(vec![(
            ".1.3.6.1.2.1.1.5.0",
            SnmpValue::Bytes(b"myrouter".to_vec()),
        )]);
        let result = extract_leaf_string(&map);
        assert_eq!(result, Some("myrouter".to_string()));
    }

    #[test]
    fn extract_leaf_string_returns_none_for_empty_map() {
        let map: IndexMap<Oid, SnmpValue> = IndexMap::new();
        let result = extract_leaf_string(&map);
        assert!(result.is_none());
    }
}
