use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::Semaphore;
use tracing::warn;

use crate::oids;
use crate::types::{DeviceStatus, SnmpCredential, SnmpVersion};
use crate::walk::snmp_walk;

/// Extract all unique neighbor IP addresses from a list of DeviceStatus results.
/// Returns IPs not already in `known_ips`.
pub fn extract_new_neighbor_ips(
    results: &[DeviceStatus],
    known_ips: &HashSet<String>,
) -> Vec<String> {
    let mut seen: HashSet<String> = HashSet::new();
    let mut new_ips: Vec<String> = Vec::new();

    for device_status in results {
        for iface in device_status.interfaces.values() {
            for neighbor in &iface.neighbors {
                if let Some(ref ip) = neighbor.ip_address {
                    if !known_ips.contains(ip) && seen.insert(ip.clone()) {
                        new_ips.push(ip.clone());
                    }
                }
            }
        }
    }

    new_ips
}

/// Create a Device entry for a discovered IP.
/// Sets serial="discovered-{ip}", last_ipv4 or last_ipv6 based on whether
/// the IP contains ':' (IPv6 indicator).
pub fn device_from_discovered_ip(ip: &str) -> aycallhome::Device {
    let is_ipv6 = ip.contains(':');
    aycallhome::Device {
        serial: format!("discovered-{}", ip),
        version: None,
        hostname: None,
        model: None,
        token: None,
        last_ipv4: if is_ipv6 { None } else { Some(ip.to_string()) },
        last_ipv6: if is_ipv6 { Some(ip.to_string()) } else { None },
        last_seen_ipv4: None,
        last_seen_ipv6: None,
        first_seen: None,
    }
}

/// Probe a list of IPs to see which ones respond to SNMP.
/// Returns (ip, sysName) pairs for responsive devices.
pub async fn probe_ips(
    ips: &[String],
    version: &SnmpVersion,
    timeout_ms: u64,
    parallel: usize,
) -> Vec<(String, String)> {
    let semaphore = Arc::new(Semaphore::new(parallel));
    let timeout = Duration::from_millis(timeout_ms);
    let mut tasks = Vec::new();

    for ip in ips.iter().cloned() {
        let sem = semaphore.clone();
        let ver = version.clone();

        let task = tokio::spawn(async move {
            let _permit = sem.acquire().await.expect("semaphore closed");
            let mut cred = SnmpCredential::new(ver);
            cred.timeout = timeout;

            match snmp_walk(&ip, &cred, oids::SYS_NAME).await {
                Ok(map) => {
                    let name = map
                        .values()
                        .next()
                        .and_then(|v| {
                            use crate::types::SnmpValue;
                            match v {
                                SnmpValue::Bytes(b) => {
                                    Some(String::from_utf8_lossy(b).into_owned())
                                }
                                SnmpValue::Oid(o) => Some(o.to_string()),
                                SnmpValue::IpAddress(s) => Some(s.clone()),
                                _ => None,
                            }
                        })
                        .unwrap_or_default();
                    Some((ip, name))
                }
                Err(e) => {
                    warn!(ip = %ip, "SNMP probe failed during discovery: {}", e);
                    None
                }
            }
        });

        tasks.push(task);
    }

    let mut results = Vec::new();
    for task in tasks {
        match task.await {
            Ok(Some(pair)) => results.push(pair),
            Ok(None) => {}
            Err(e) => {
                warn!("probe task join error: {}", e);
            }
        }
    }
    results
}

// ─── Tests ──────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{
        DeviceStatus, InterfaceStatus, Neighbor, NeighborSource, OperStatus, SystemInfo,
    };
    use indexmap::IndexMap;

    fn make_system_info() -> SystemInfo {
        SystemInfo {
            sys_name: None,
            sys_uptime: None,
            sys_contact: None,
            sys_location: None,
            sys_description: None,
            chassis_id: None,
            lldp_chassis_id: None,
        }
    }

    fn make_empty_iface() -> InterfaceStatus {
        InterfaceStatus {
            oper_status: Some(OperStatus::Up),
            speed_mbps: None,
            crc_errors: None,
            output_drops: None,
            neighbors: Vec::new(),
            ipv4_addresses: Vec::new(),
            ipv6_addresses: Vec::new(),
        }
    }

    fn make_device_status_with_neighbors(ip: &str, neighbors: Vec<Neighbor>) -> DeviceStatus {
        let mut iface = make_empty_iface();
        iface.neighbors = neighbors;
        let mut interfaces = IndexMap::new();
        interfaces.insert("Gi0/0".to_string(), iface);
        DeviceStatus {
            ip: ip.to_string(),
            serial: None,
            system: make_system_info(),
            interfaces,
        }
    }

    fn cdp_neighbor(ip: Option<&str>) -> Neighbor {
        Neighbor {
            source: NeighborSource::Cdp,
            device_id: Some("router1".to_string()),
            port_id: Some("Gi0/1".to_string()),
            platform: None,
            ip_address: ip.map(|s| s.to_string()),
            system_name: None,
            system_description: None,
        }
    }

    fn lldp_neighbor(ip: Option<&str>) -> Neighbor {
        Neighbor {
            source: NeighborSource::Lldp,
            device_id: None,
            port_id: Some("eth0".to_string()),
            platform: None,
            ip_address: ip.map(|s| s.to_string()),
            system_name: Some("switch2".to_string()),
            system_description: None,
        }
    }

    #[test]
    fn test_extract_new_neighbor_ips_from_cdp() {
        let neighbors = vec![cdp_neighbor(Some("192.168.1.1"))];
        let results = vec![make_device_status_with_neighbors("10.0.0.1", neighbors)];
        let known: HashSet<String> = HashSet::new();

        let new_ips = extract_new_neighbor_ips(&results, &known);

        assert_eq!(new_ips, vec!["192.168.1.1".to_string()]);
    }

    #[test]
    fn test_extract_new_neighbor_ips_from_lldp() {
        let neighbors = vec![lldp_neighbor(Some("172.16.0.5"))];
        let results = vec![make_device_status_with_neighbors("10.0.0.2", neighbors)];
        let known: HashSet<String> = HashSet::new();

        let new_ips = extract_new_neighbor_ips(&results, &known);

        assert_eq!(new_ips, vec!["172.16.0.5".to_string()]);
    }

    #[test]
    fn test_extract_new_neighbor_ips_filters_known() {
        let neighbors = vec![
            cdp_neighbor(Some("192.168.1.1")),
            cdp_neighbor(Some("192.168.1.2")),
        ];
        let results = vec![make_device_status_with_neighbors("10.0.0.1", neighbors)];
        let mut known: HashSet<String> = HashSet::new();
        known.insert("192.168.1.1".to_string());

        let new_ips = extract_new_neighbor_ips(&results, &known);

        assert_eq!(new_ips, vec!["192.168.1.2".to_string()]);
    }

    #[test]
    fn test_extract_new_neighbor_ips_deduplicates() {
        // Same IP appears as CDP neighbor on two different devices
        let neighbors1 = vec![cdp_neighbor(Some("10.1.1.1"))];
        let neighbors2 = vec![lldp_neighbor(Some("10.1.1.1"))];
        let results = vec![
            make_device_status_with_neighbors("192.168.0.1", neighbors1),
            make_device_status_with_neighbors("192.168.0.2", neighbors2),
        ];
        let known: HashSet<String> = HashSet::new();

        let new_ips = extract_new_neighbor_ips(&results, &known);

        assert_eq!(new_ips.len(), 1);
        assert!(new_ips.contains(&"10.1.1.1".to_string()));
    }

    #[test]
    fn test_extract_new_neighbor_ips_skips_none() {
        let neighbors = vec![
            cdp_neighbor(None),
            lldp_neighbor(None),
            cdp_neighbor(Some("10.2.2.2")),
        ];
        let results = vec![make_device_status_with_neighbors("10.0.0.1", neighbors)];
        let known: HashSet<String> = HashSet::new();

        let new_ips = extract_new_neighbor_ips(&results, &known);

        assert_eq!(new_ips, vec!["10.2.2.2".to_string()]);
    }

    #[test]
    fn test_device_from_discovered_ipv4() {
        let ip = "192.168.1.50";
        let device = device_from_discovered_ip(ip);

        assert_eq!(device.serial, "discovered-192.168.1.50");
        assert_eq!(device.last_ipv4, Some("192.168.1.50".to_string()));
        assert_eq!(device.last_ipv6, None);
        assert!(device.version.is_none());
        assert!(device.hostname.is_none());
        assert!(device.model.is_none());
        assert!(device.token.is_none());
        assert!(device.last_seen_ipv4.is_none());
        assert!(device.last_seen_ipv6.is_none());
    }

    #[test]
    fn test_device_from_discovered_ipv6() {
        let ip = "2001:db8::1";
        let device = device_from_discovered_ip(ip);

        assert_eq!(device.serial, "discovered-2001:db8::1");
        assert_eq!(device.last_ipv4, None);
        assert_eq!(device.last_ipv6, Some("2001:db8::1".to_string()));
        assert!(device.version.is_none());
        assert!(device.hostname.is_none());
        assert!(device.model.is_none());
        assert!(device.token.is_none());
        assert!(device.last_seen_ipv4.is_none());
        assert!(device.last_seen_ipv6.is_none());
    }
}
