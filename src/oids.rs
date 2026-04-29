// System
pub const SYS_DESCRIPTION: &str = ".1.3.6.1.2.1.1.1";
pub const SYS_UPTIME: &str = ".1.3.6.1.2.1.1.3";
pub const SYS_CONTACT: &str = ".1.3.6.1.2.1.1.4";
pub const SYS_NAME: &str = ".1.3.6.1.2.1.1.5";
pub const SYS_LOCATION: &str = ".1.3.6.1.2.1.1.6";
pub const SYS_CHASSIS_ID: &str = ".1.3.6.1.4.1.9.3.6.3";

// Entity
pub const ENT_PHYSICAL_SERIAL_NUM: &str = ".1.3.6.1.2.1.47.1.1.1.1.11";

// Interfaces
pub const IF_ENTRY: &str = ".1.3.6.1.2.1.2.2.1";
pub const IF_INDEX: &str = ".1.3.6.1.2.1.2.2.1.1";
pub const IF_DESCRIPTION: &str = ".1.3.6.1.2.1.2.2.1.2";
pub const IF_OPER_STATUS: &str = ".1.3.6.1.2.1.2.2.1.8";
pub const IF_IN_OCTETS: &str = ".1.3.6.1.2.1.2.2.1.10";
pub const IF_OUT_OCTETS: &str = ".1.3.6.1.2.1.2.2.1.16";
pub const IF_IN_PACKETS: &str = ".1.3.6.1.2.1.2.2.1.11";
pub const IF_OUT_PACKETS: &str = ".1.3.6.1.2.1.2.2.1.17";
pub const IF_HIGH_SPEED: &str = ".1.3.6.1.2.1.31.1.1.1.15";

// HC Interface Counters
pub const IF_HC_IN_OCTETS: &str = ".1.3.6.1.2.1.31.1.1.1.6";
pub const IF_HC_OUT_OCTETS: &str = ".1.3.6.1.2.1.31.1.1.1.10";
pub const IF_HC_IN_UCAST_PKTS: &str = ".1.3.6.1.2.1.31.1.1.1.7";
pub const IF_HC_OUT_UCAST_PKTS: &str = ".1.3.6.1.2.1.31.1.1.1.11";

// Cisco Local Interface (proprietary)
pub const LOC_IF_INPUT_CRC: &str = ".1.3.6.1.4.1.9.2.2.1.1.12";
pub const LOC_IF_OUTPUT_QUEUE_DROPS: &str = ".1.3.6.1.4.1.9.2.2.1.1.27";

// CDP
pub const CDP_CACHE_ENTRY: &str = ".1.3.6.1.4.1.9.9.23.1.2.1.1";
pub const CDP_IF_INDEX: &str = ".1.3.6.1.4.1.9.9.23.1.1.1.1.6";

// LLDP
pub const LLDP_LOC_PORT_IF_INDEX: &str = ".1.0.8802.1.1.2.1.3.7.1.3";
pub const LLDP_LOC_CHASSIS_ID: &str = ".1.0.8802.1.1.2.1.3.2.0";
pub const LLDP_REM_ENTRY: &str = ".1.0.8802.1.1.2.1.4.1.1";
pub const LLDP_REM_CHASSIS_ID: &str = ".1.0.8802.1.1.2.1.4.1.1.5";
pub const LLDP_REM_PORT_ID: &str = ".1.0.8802.1.1.2.1.4.1.1.7";
pub const LLDP_REM_PORT_DESC: &str = ".1.0.8802.1.1.2.1.4.1.1.8";
pub const LLDP_REM_SYS_NAME: &str = ".1.0.8802.1.1.2.1.4.1.1.9";
pub const LLDP_REM_SYS_DESC: &str = ".1.0.8802.1.1.2.1.4.1.1.10";
pub const LLDP_REM_MAN_ADDR: &str = ".1.0.8802.1.1.2.1.4.2.1.4";

// IP Address Tables
pub const IP_AD_ENT_ADDR: &str = ".1.3.6.1.2.1.4.20.1.1";
pub const IP_AD_ENT_IF_INDEX: &str = ".1.3.6.1.2.1.4.20.1.2";
pub const IP_AD_ENT_NET_MASK: &str = ".1.3.6.1.2.1.4.20.1.3";
pub const IP_ADDRESS_TABLE: &str = ".1.3.6.1.2.1.4.34";
pub const IP_ADDRESS_IF_INDEX: &str = ".1.3.6.1.2.1.4.34.1.3";
pub const IPV6_ADDR_ENTRY: &str = ".1.3.6.1.2.1.55.1.8";

// ARP and MAC
pub const ARP_TABLE: &str = ".1.3.6.1.2.1.3.1.1.2";
pub const MAC_ADDRESS_TABLE: &str = ".1.3.6.1.2.1.17.4.3.1.2";

// VLANs and VTP
pub const VLAN_TABLE: &str = ".1.3.6.1.4.1.9.9.46.1.3.1.1.4.1";
pub const ACCESS_VLAN: &str = ".1.3.6.1.4.1.9.9.68.1.2.2.1.2";
pub const TRUNK_VLAN: &str = ".1.3.6.1.4.1.9.9.46.1.6.1.1";
pub const ACTIVE_TRUNK_PORTS: &str = ".1.3.6.1.4.1.9.9.46.1.6.1.1.14";
pub const TRUNK_ALLOWED_VLANS: &str = ".1.3.6.1.4.1.9.9.46.1.6.1.1.4";
pub const VTP_DOMAIN_NAME: &str = ".1.3.6.1.4.1.9.9.46.1.2.1.1.2.1";
pub const VTP_MODE: &str = ".1.3.6.1.4.1.9.9.46.1.2.1.1.3";
pub const VTP_VLAN_DATABASE: &str = ".1.3.6.1.4.1.9.9.46.1.3.1.1.2";

// DHCP Snooping
pub const DHCP_SNOOPING_VLANS_ENABLED: &str = ".1.3.6.1.4.1.9.9.380.1.2.1.1.2";
pub const DHCP_SNOOPING_PORTS_TRUSTED: &str = ".1.3.6.1.4.1.9.9.380.1.3.1.1.1";

// Environment
pub const ENV_TEMPERATURE: &str = ".1.3.6.1.4.1.9.9.13.1.3.1.3";

// Wireless (WLC / AP)
pub const AP_REGISTRATIONS: &str = ".1.3.6.1.4.1.9.9.513.1.1.1.1.5";
pub const WLC_USERS_SSID: &str = ".1.3.6.1.4.1.14179.2.1.4.1.7";
pub const WLC_USERS_AP_MAC: &str = ".1.3.6.1.4.1.14179.2.1.4.1.4";
pub const WLC_USERS_IP_ADDRESS: &str = ".1.3.6.1.4.1.14179.2.1.4.1.2";
pub const WLC_USERS_SLOT_ID: &str = ".1.3.6.1.4.1.14179.2.1.4.1.5";
pub const WLC_USERS_PROTOCOL: &str = ".1.3.6.1.4.1.14179.2.1.4.1.25";
pub const WLC_USERS_STATUS: &str = ".1.3.6.1.4.1.14179.2.1.4.1.9";
pub const WLC_AP_NAME: &str = ".1.3.6.1.4.1.14179.2.2.1.1.3";
pub const WLC_AP_IP_ADDRESS: &str = ".1.3.6.1.4.1.14179.2.2.1.1.19";
pub const WLC_ACCESS_POINTS: &str = ".1.3.6.1.4.1.14179.2.2.1.1";

#[cfg(test)]
mod tests {
    use super::*;

    // Collect all OID constants into a list for bulk testing
    const ALL_OIDS: &[(&str, &str)] = &[
        ("SYS_DESCRIPTION", SYS_DESCRIPTION),
        ("SYS_UPTIME", SYS_UPTIME),
        ("SYS_CONTACT", SYS_CONTACT),
        ("SYS_NAME", SYS_NAME),
        ("SYS_LOCATION", SYS_LOCATION),
        ("SYS_CHASSIS_ID", SYS_CHASSIS_ID),
        ("ENT_PHYSICAL_SERIAL_NUM", ENT_PHYSICAL_SERIAL_NUM),
        ("IF_ENTRY", IF_ENTRY),
        ("IF_INDEX", IF_INDEX),
        ("IF_DESCRIPTION", IF_DESCRIPTION),
        ("IF_OPER_STATUS", IF_OPER_STATUS),
        ("IF_IN_OCTETS", IF_IN_OCTETS),
        ("IF_OUT_OCTETS", IF_OUT_OCTETS),
        ("IF_IN_PACKETS", IF_IN_PACKETS),
        ("IF_OUT_PACKETS", IF_OUT_PACKETS),
        ("IF_HIGH_SPEED", IF_HIGH_SPEED),
        ("IF_HC_IN_OCTETS", IF_HC_IN_OCTETS),
        ("IF_HC_OUT_OCTETS", IF_HC_OUT_OCTETS),
        ("IF_HC_IN_UCAST_PKTS", IF_HC_IN_UCAST_PKTS),
        ("IF_HC_OUT_UCAST_PKTS", IF_HC_OUT_UCAST_PKTS),
        ("LOC_IF_INPUT_CRC", LOC_IF_INPUT_CRC),
        ("LOC_IF_OUTPUT_QUEUE_DROPS", LOC_IF_OUTPUT_QUEUE_DROPS),
        ("CDP_CACHE_ENTRY", CDP_CACHE_ENTRY),
        ("CDP_IF_INDEX", CDP_IF_INDEX),
        ("LLDP_LOC_PORT_IF_INDEX", LLDP_LOC_PORT_IF_INDEX),
        ("LLDP_LOC_CHASSIS_ID", LLDP_LOC_CHASSIS_ID),
        ("LLDP_REM_ENTRY", LLDP_REM_ENTRY),
        ("LLDP_REM_CHASSIS_ID", LLDP_REM_CHASSIS_ID),
        ("LLDP_REM_PORT_ID", LLDP_REM_PORT_ID),
        ("LLDP_REM_PORT_DESC", LLDP_REM_PORT_DESC),
        ("LLDP_REM_SYS_NAME", LLDP_REM_SYS_NAME),
        ("LLDP_REM_SYS_DESC", LLDP_REM_SYS_DESC),
        ("LLDP_REM_MAN_ADDR", LLDP_REM_MAN_ADDR),
        ("IP_AD_ENT_ADDR", IP_AD_ENT_ADDR),
        ("IP_AD_ENT_IF_INDEX", IP_AD_ENT_IF_INDEX),
        ("IP_AD_ENT_NET_MASK", IP_AD_ENT_NET_MASK),
        ("IP_ADDRESS_TABLE", IP_ADDRESS_TABLE),
        ("IP_ADDRESS_IF_INDEX", IP_ADDRESS_IF_INDEX),
        ("IPV6_ADDR_ENTRY", IPV6_ADDR_ENTRY),
        ("ARP_TABLE", ARP_TABLE),
        ("MAC_ADDRESS_TABLE", MAC_ADDRESS_TABLE),
        ("VLAN_TABLE", VLAN_TABLE),
        ("ACCESS_VLAN", ACCESS_VLAN),
        ("TRUNK_VLAN", TRUNK_VLAN),
        ("ACTIVE_TRUNK_PORTS", ACTIVE_TRUNK_PORTS),
        ("TRUNK_ALLOWED_VLANS", TRUNK_ALLOWED_VLANS),
        ("VTP_DOMAIN_NAME", VTP_DOMAIN_NAME),
        ("VTP_MODE", VTP_MODE),
        ("VTP_VLAN_DATABASE", VTP_VLAN_DATABASE),
        ("DHCP_SNOOPING_VLANS_ENABLED", DHCP_SNOOPING_VLANS_ENABLED),
        ("DHCP_SNOOPING_PORTS_TRUSTED", DHCP_SNOOPING_PORTS_TRUSTED),
        ("ENV_TEMPERATURE", ENV_TEMPERATURE),
        ("AP_REGISTRATIONS", AP_REGISTRATIONS),
        ("WLC_USERS_SSID", WLC_USERS_SSID),
        ("WLC_USERS_AP_MAC", WLC_USERS_AP_MAC),
        ("WLC_USERS_IP_ADDRESS", WLC_USERS_IP_ADDRESS),
        ("WLC_USERS_SLOT_ID", WLC_USERS_SLOT_ID),
        ("WLC_USERS_PROTOCOL", WLC_USERS_PROTOCOL),
        ("WLC_USERS_STATUS", WLC_USERS_STATUS),
        ("WLC_AP_NAME", WLC_AP_NAME),
        ("WLC_AP_IP_ADDRESS", WLC_AP_IP_ADDRESS),
        ("WLC_ACCESS_POINTS", WLC_ACCESS_POINTS),
    ];

    #[test]
    fn test_all_oids_start_with_dot() {
        for (name, oid) in ALL_OIDS {
            assert!(
                oid.starts_with('.'),
                "OID {} = {:?} does not start with '.'",
                name,
                oid
            );
        }
    }

    #[test]
    fn test_oid_count() {
        // Ensure we have all 62 OIDs defined
        assert_eq!(ALL_OIDS.len(), 62);
    }

    #[test]
    fn test_known_system_oids() {
        assert_eq!(SYS_NAME, ".1.3.6.1.2.1.1.5");
        assert_eq!(SYS_DESCRIPTION, ".1.3.6.1.2.1.1.1");
        assert_eq!(SYS_UPTIME, ".1.3.6.1.2.1.1.3");
        assert_eq!(SYS_CONTACT, ".1.3.6.1.2.1.1.4");
        assert_eq!(SYS_LOCATION, ".1.3.6.1.2.1.1.6");
        assert_eq!(SYS_CHASSIS_ID, ".1.3.6.1.4.1.9.3.6.3");
    }

    #[test]
    fn test_known_interface_oids() {
        assert_eq!(IF_DESCRIPTION, ".1.3.6.1.2.1.2.2.1.2");
        assert_eq!(IF_OPER_STATUS, ".1.3.6.1.2.1.2.2.1.8");
        assert_eq!(IF_HIGH_SPEED, ".1.3.6.1.2.1.31.1.1.1.15");
    }

    #[test]
    fn test_known_cdp_oids() {
        assert_eq!(CDP_CACHE_ENTRY, ".1.3.6.1.4.1.9.9.23.1.2.1.1");
        assert_eq!(CDP_IF_INDEX, ".1.3.6.1.4.1.9.9.23.1.1.1.1.6");
    }

    #[test]
    fn test_known_lldp_oids() {
        assert_eq!(LLDP_LOC_PORT_IF_INDEX, ".1.0.8802.1.1.2.1.3.7.1.3");
        assert_eq!(LLDP_REM_ENTRY, ".1.0.8802.1.1.2.1.4.1.1");
        assert_eq!(LLDP_REM_MAN_ADDR, ".1.0.8802.1.1.2.1.4.2.1.4");
    }

    #[test]
    fn test_known_cisco_local_oids() {
        assert_eq!(LOC_IF_INPUT_CRC, ".1.3.6.1.4.1.9.2.2.1.1.12");
        assert_eq!(LOC_IF_OUTPUT_QUEUE_DROPS, ".1.3.6.1.4.1.9.2.2.1.1.27");
    }

    #[test]
    fn test_known_entity_oid() {
        assert_eq!(ENT_PHYSICAL_SERIAL_NUM, ".1.3.6.1.2.1.47.1.1.1.1.11");
    }

    #[test]
    fn test_known_wireless_oids() {
        assert_eq!(WLC_USERS_SSID, ".1.3.6.1.4.1.14179.2.1.4.1.7");
        assert_eq!(WLC_AP_NAME, ".1.3.6.1.4.1.14179.2.2.1.1.3");
        assert_eq!(AP_REGISTRATIONS, ".1.3.6.1.4.1.9.9.513.1.1.1.1.5");
    }

    #[test]
    fn test_oids_are_nonempty() {
        for (name, oid) in ALL_OIDS {
            assert!(!oid.is_empty(), "OID {} is empty", name);
            assert!(oid.len() > 1, "OID {} is only a dot", name);
        }
    }

    #[test]
    fn test_oids_contain_only_valid_chars() {
        for (name, oid) in ALL_OIDS {
            for ch in oid.chars() {
                assert!(
                    ch == '.' || ch.is_ascii_digit(),
                    "OID {} = {:?} contains invalid character {:?}",
                    name,
                    oid,
                    ch
                );
            }
        }
    }
}
