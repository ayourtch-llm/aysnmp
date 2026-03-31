use indexmap::IndexMap;
use serde::{Deserialize, Serialize};
use std::fmt;
use std::str::FromStr;
use std::time::Duration;

// ─── Oid ───────────────────────────────────────────────────────────────────

/// An SNMP Object Identifier, stored as a dotted-decimal string.
/// Always stored with a leading dot (e.g., ".1.3.6.1.2.1").
/// If constructed without a leading dot, one is prepended automatically.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Oid(String);

impl Oid {
    /// Creates a new Oid. Prepends a leading dot if not present.
    pub fn new(s: &str) -> Self {
        if s.starts_with('.') {
            Oid(s.to_string())
        } else {
            Oid(format!(".{}", s))
        }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Returns the trailing suffix after stripping a prefix OID and the
    /// immediately following dot separator.
    ///
    /// e.g., `Oid(".1.3.6.1.2.1.2.2.1.2.5").strip_prefix(".1.3.6.1.2.1.2.2.1.2")`
    ///       => `Some("5")`
    /// Multi-component: `".1.3.6.1.2.1.2.2.1.2.5.3"` with same prefix => `Some("5.3")`
    pub fn strip_prefix(&self, prefix: &str) -> Option<String> {
        // Normalize the prefix to have a leading dot
        let norm_prefix = if prefix.starts_with('.') {
            prefix.to_string()
        } else {
            format!(".{}", prefix)
        };

        let s = &self.0;
        if s.starts_with(&norm_prefix) {
            let rest = &s[norm_prefix.len()..];
            // The separator dot must follow the prefix
            if let Some(suffix) = rest.strip_prefix('.') {
                Some(suffix.to_string())
            } else if rest.is_empty() {
                // OID equals the prefix exactly — no suffix
                None
            } else {
                // The char after the prefix is not '.', so prefix is not a
                // proper component boundary (e.g. prefix ".1.3" on ".1.30")
                None
            }
        } else {
            None
        }
    }
}

impl fmt::Display for Oid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl From<&str> for Oid {
    fn from(s: &str) -> Self {
        Oid::new(s)
    }
}

// ─── SnmpValue ─────────────────────────────────────────────────────────────

/// An SNMP value with oside internals hidden.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum SnmpValue {
    Integer(i64),
    Int32(i32),
    Bytes(Vec<u8>),
    Oid(Oid),
    IpAddress(String),
    Counter32(u32),
    Counter64(u64),
    Gauge(u32),
    /// Stored as milliseconds.
    TimeTicks(u64),
    Opaque(Vec<u8>),
    Null,
}

impl SnmpValue {
    /// Returns the value as i64 for signed integer types (Integer, Int32).
    pub fn as_i64(&self) -> Option<i64> {
        match self {
            SnmpValue::Integer(v) => Some(*v),
            SnmpValue::Int32(v) => Some(*v as i64),
            _ => None,
        }
    }

    /// Returns the value as u64 for unsigned/counter types
    /// (Counter32, Counter64, Gauge, TimeTicks).
    pub fn as_u64(&self) -> Option<u64> {
        match self {
            SnmpValue::Counter32(v) => Some(*v as u64),
            SnmpValue::Counter64(v) => Some(*v),
            SnmpValue::Gauge(v) => Some(*v as u64),
            SnmpValue::TimeTicks(v) => Some(*v),
            _ => None,
        }
    }

    /// Returns lossy UTF-8 string for Bytes, or the string content for IpAddress.
    pub fn as_str(&self) -> Option<String> {
        match self {
            SnmpValue::Bytes(b) => Some(String::from_utf8_lossy(b).into_owned()),
            SnmpValue::IpAddress(s) => Some(s.clone()),
            _ => None,
        }
    }

    /// Returns the raw bytes for Bytes or Opaque variants.
    pub fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            SnmpValue::Bytes(b) => Some(b.as_slice()),
            SnmpValue::Opaque(b) => Some(b.as_slice()),
            _ => None,
        }
    }
}

impl fmt::Display for SnmpValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SnmpValue::Integer(v) => write!(f, "{}", v),
            SnmpValue::Int32(v) => write!(f, "{}", v),
            SnmpValue::Bytes(b) => write!(f, "{}", String::from_utf8_lossy(b)),
            SnmpValue::Oid(o) => write!(f, "{}", o),
            SnmpValue::IpAddress(s) => write!(f, "{}", s),
            SnmpValue::Counter32(v) => write!(f, "{}", v),
            SnmpValue::Counter64(v) => write!(f, "{}", v),
            SnmpValue::Gauge(v) => write!(f, "{}", v),
            SnmpValue::TimeTicks(v) => write!(f, "{}", v),
            SnmpValue::Opaque(b) => {
                for byte in b {
                    write!(f, "{:02x}", byte)?;
                }
                Ok(())
            }
            SnmpValue::Null => write!(f, "null"),
        }
    }
}

// ─── SnmpVersion ───────────────────────────────────────────────────────────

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

// ─── AuthAlgorithm ─────────────────────────────────────────────────────────

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum AuthAlgorithm {
    HmacMd5,
    HmacSha1,
}

impl fmt::Display for AuthAlgorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AuthAlgorithm::HmacMd5 => write!(f, "HMAC-MD5"),
            AuthAlgorithm::HmacSha1 => write!(f, "HMAC-SHA1"),
        }
    }
}

#[derive(Debug)]
pub struct ParseAuthAlgorithmError(String);

impl fmt::Display for ParseAuthAlgorithmError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "unknown auth algorithm: {}", self.0)
    }
}

impl std::error::Error for ParseAuthAlgorithmError {}

impl FromStr for AuthAlgorithm {
    type Err = ParseAuthAlgorithmError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_uppercase().as_str() {
            "HMAC-MD5" | "HMACMD5" | "MD5" => Ok(AuthAlgorithm::HmacMd5),
            "HMAC-SHA1" | "HMACSHA1" | "SHA1" | "SHA" => Ok(AuthAlgorithm::HmacSha1),
            _ => Err(ParseAuthAlgorithmError(s.to_string())),
        }
    }
}

// ─── PrivAlgorithm ─────────────────────────────────────────────────────────

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum PrivAlgorithm {
    Des,
    Aes128,
}

impl fmt::Display for PrivAlgorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PrivAlgorithm::Des => write!(f, "DES"),
            PrivAlgorithm::Aes128 => write!(f, "AES-128"),
        }
    }
}

#[derive(Debug)]
pub struct ParsePrivAlgorithmError(String);

impl fmt::Display for ParsePrivAlgorithmError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "unknown priv algorithm: {}", self.0)
    }
}

impl std::error::Error for ParsePrivAlgorithmError {}

impl FromStr for PrivAlgorithm {
    type Err = ParsePrivAlgorithmError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_uppercase().as_str() {
            "DES" | "DES-CBC" | "DESCBC" => Ok(PrivAlgorithm::Des),
            "AES128" | "AES-128" | "AES" => Ok(PrivAlgorithm::Aes128),
            _ => Err(ParsePrivAlgorithmError(s.to_string())),
        }
    }
}

// ─── SnmpCredential ────────────────────────────────────────────────────────

/// SNMP credentials for a device.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SnmpCredential {
    pub version: SnmpVersion,
    pub port: u16,
    pub timeout: Duration,
    pub max_repetitions: i32,
    pub use_getbulk: bool,
}

impl SnmpCredential {
    /// Creates a new SnmpCredential with the given version and sensible defaults
    /// (port=161, timeout=500ms, max_repetitions=10, use_getbulk=true).
    pub fn new(version: SnmpVersion) -> Self {
        SnmpCredential {
            version,
            port: 161,
            timeout: Duration::from_millis(500),
            max_repetitions: 10,
            use_getbulk: true,
        }
    }
}

// ─── SnmpCredentialProvider ────────────────────────────────────────────────

/// Trait for looking up SNMP credentials per device.
/// Uses &self — implementations that need caching should use interior
/// mutability (e.g., RwLock<HashMap<String, SnmpCredential>>).
/// Must be Send + Sync for use across tokio tasks in bulk mode.
/// Returns None to indicate "skip this device" (no credentials available).
pub trait SnmpCredentialProvider: Send + Sync {
    fn get_snmp_credential(&self, target: &str) -> Option<SnmpCredential>;
}

// ─── OperStatus ────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum OperStatus {
    Up,             // 1
    Down,           // 2
    Testing,        // 3
    Unknown,        // 4
    Dormant,        // 5
    NotPresent,     // 6
    LowerLayerDown, // 7
}

impl fmt::Display for OperStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            OperStatus::Up => "up",
            OperStatus::Down => "down",
            OperStatus::Testing => "testing",
            OperStatus::Unknown => "unknown",
            OperStatus::Dormant => "dormant",
            OperStatus::NotPresent => "notPresent",
            OperStatus::LowerLayerDown => "lowerLayerDown",
        };
        write!(f, "{}", s)
    }
}

impl From<i64> for OperStatus {
    fn from(v: i64) -> Self {
        match v {
            1 => OperStatus::Up,
            2 => OperStatus::Down,
            3 => OperStatus::Testing,
            4 => OperStatus::Unknown,
            5 => OperStatus::Dormant,
            6 => OperStatus::NotPresent,
            7 => OperStatus::LowerLayerDown,
            _ => OperStatus::Unknown,
        }
    }
}

// ─── DeviceStatus ──────────────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceStatus {
    pub ip: String,
    pub serial: Option<String>,
    pub system: SystemInfo,
    pub interfaces: IndexMap<String, InterfaceStatus>,
}

// ─── SystemInfo ────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SystemInfo {
    pub sys_name: Option<String>,
    pub sys_uptime: Option<u64>,
    pub sys_contact: Option<String>,
    pub sys_location: Option<String>,
    pub sys_description: Option<String>,
    pub chassis_id: Option<String>,
    pub lldp_chassis_id: Option<String>,
}

// ─── InterfaceStatus ───────────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InterfaceStatus {
    pub oper_status: Option<OperStatus>,
    pub speed_mbps: Option<u64>,
    pub crc_errors: Option<u64>,
    pub output_drops: Option<u64>,
    pub neighbors: Vec<Neighbor>,
    pub ipv4_addresses: Vec<String>,
    pub ipv6_addresses: Vec<String>,
}

// ─── NeighborSource ────────────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum NeighborSource {
    Cdp,
    Lldp,
}

// ─── Neighbor ──────────────────────────────────────────────────────────────

/// Unified neighbor record — superset of CDP and LLDP fields.
/// Fields not available from a given protocol are None.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Neighbor {
    pub source: NeighborSource,
    pub device_id: Option<String>,
    pub port_id: Option<String>,
    pub platform: Option<String>,
    pub ip_address: Option<String>,
    pub system_name: Option<String>,
    pub system_description: Option<String>,
}

// ─── Tests ─────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    // ── Oid tests ──────────────────────────────────────────────────────────

    #[test]
    fn oid_new_without_leading_dot_gets_one_prepended() {
        let oid = Oid::new("1.3.6.1");
        assert_eq!(oid.as_str(), ".1.3.6.1");
    }

    #[test]
    fn oid_new_with_leading_dot_unchanged() {
        let oid = Oid::new(".1.3.6.1");
        assert_eq!(oid.as_str(), ".1.3.6.1");
    }

    #[test]
    fn oid_from_str_normalizes_leading_dot() {
        let oid: Oid = "1.3.6.1.2.1".into();
        assert_eq!(oid.as_str(), ".1.3.6.1.2.1");
    }

    #[test]
    fn oid_display_shows_dotted_decimal() {
        let oid = Oid::new(".1.3.6.1");
        assert_eq!(oid.to_string(), ".1.3.6.1");
    }

    #[test]
    fn oid_strip_prefix_single_component_suffix() {
        let oid = Oid::new(".1.3.6.1.2.1.2.2.1.2.5");
        let result = oid.strip_prefix(".1.3.6.1.2.1.2.2.1.2");
        assert_eq!(result, Some("5".to_string()));
    }

    #[test]
    fn oid_strip_prefix_multi_component_suffix() {
        let oid = Oid::new(".1.3.6.1.2.1.2.2.1.2.5.3");
        let result = oid.strip_prefix(".1.3.6.1.2.1.2.2.1.2");
        assert_eq!(result, Some("5.3".to_string()));
    }

    #[test]
    fn oid_strip_prefix_returns_none_when_not_matching() {
        let oid = Oid::new(".1.3.6.1.2.1.2.2.1.2.5");
        let result = oid.strip_prefix(".1.3.6.1.99");
        assert_eq!(result, None);
    }

    #[test]
    fn oid_strip_prefix_returns_none_when_equal() {
        let oid = Oid::new(".1.3.6.1.2.1");
        let result = oid.strip_prefix(".1.3.6.1.2.1");
        assert_eq!(result, None);
    }

    #[test]
    fn oid_strip_prefix_no_false_partial_match() {
        // ".1.30" should NOT match prefix ".1.3"
        let oid = Oid::new(".1.30.5");
        let result = oid.strip_prefix(".1.3");
        assert_eq!(result, None);
    }

    #[test]
    fn oid_strip_prefix_prefix_without_leading_dot_normalised() {
        // Prefix supplied without leading dot should still work
        let oid = Oid::new(".1.3.6.1.2.1.2.2.1.2.5");
        let result = oid.strip_prefix("1.3.6.1.2.1.2.2.1.2");
        assert_eq!(result, Some("5".to_string()));
    }

    #[test]
    fn oid_equality() {
        let a = Oid::new("1.3.6.1");
        let b = Oid::new(".1.3.6.1");
        assert_eq!(a, b);
    }

    // ── SnmpValue::as_i64 ─────────────────────────────────────────────────

    #[test]
    fn snmp_value_as_i64_integer() {
        assert_eq!(SnmpValue::Integer(-42).as_i64(), Some(-42));
    }

    #[test]
    fn snmp_value_as_i64_int32() {
        assert_eq!(SnmpValue::Int32(100).as_i64(), Some(100));
    }

    #[test]
    fn snmp_value_as_i64_returns_none_for_unsigned() {
        assert_eq!(SnmpValue::Counter32(10).as_i64(), None);
        assert_eq!(SnmpValue::Counter64(10).as_i64(), None);
        assert_eq!(SnmpValue::Gauge(10).as_i64(), None);
        assert_eq!(SnmpValue::TimeTicks(10).as_i64(), None);
    }

    #[test]
    fn snmp_value_as_i64_returns_none_for_other_variants() {
        assert_eq!(SnmpValue::Bytes(vec![]).as_i64(), None);
        assert_eq!(SnmpValue::Null.as_i64(), None);
        assert_eq!(SnmpValue::IpAddress("1.2.3.4".into()).as_i64(), None);
    }

    // ── SnmpValue::as_u64 ─────────────────────────────────────────────────

    #[test]
    fn snmp_value_as_u64_counter32() {
        assert_eq!(SnmpValue::Counter32(0xFFFFFFFF).as_u64(), Some(0xFFFFFFFF));
    }

    #[test]
    fn snmp_value_as_u64_counter64() {
        assert_eq!(SnmpValue::Counter64(u64::MAX).as_u64(), Some(u64::MAX));
    }

    #[test]
    fn snmp_value_as_u64_gauge() {
        assert_eq!(SnmpValue::Gauge(999).as_u64(), Some(999));
    }

    #[test]
    fn snmp_value_as_u64_timeticks() {
        assert_eq!(SnmpValue::TimeTicks(12345).as_u64(), Some(12345));
    }

    #[test]
    fn snmp_value_as_u64_returns_none_for_signed() {
        assert_eq!(SnmpValue::Integer(1).as_u64(), None);
        assert_eq!(SnmpValue::Int32(1).as_u64(), None);
    }

    #[test]
    fn snmp_value_as_u64_returns_none_for_other_variants() {
        assert_eq!(SnmpValue::Null.as_u64(), None);
        assert_eq!(SnmpValue::Bytes(vec![]).as_u64(), None);
    }

    // ── SnmpValue::as_str ─────────────────────────────────────────────────

    #[test]
    fn snmp_value_as_str_bytes() {
        let bytes = b"hello".to_vec();
        assert_eq!(SnmpValue::Bytes(bytes).as_str(), Some("hello".to_string()));
    }

    #[test]
    fn snmp_value_as_str_bytes_lossy() {
        // Invalid UTF-8 byte sequence
        let bytes = vec![0xFF, 0xFE];
        let result = SnmpValue::Bytes(bytes).as_str();
        assert!(result.is_some()); // lossy — doesn't return None
    }

    #[test]
    fn snmp_value_as_str_ip_address() {
        assert_eq!(
            SnmpValue::IpAddress("192.168.1.1".into()).as_str(),
            Some("192.168.1.1".to_string())
        );
    }

    #[test]
    fn snmp_value_as_str_returns_none_for_integer() {
        assert_eq!(SnmpValue::Integer(42).as_str(), None);
    }

    #[test]
    fn snmp_value_as_str_returns_none_for_null() {
        assert_eq!(SnmpValue::Null.as_str(), None);
    }

    // ── SnmpValue::as_bytes ───────────────────────────────────────────────

    #[test]
    fn snmp_value_as_bytes_bytes_variant() {
        let data = vec![1u8, 2, 3];
        assert_eq!(SnmpValue::Bytes(data.clone()).as_bytes(), Some(data.as_slice()));
    }

    #[test]
    fn snmp_value_as_bytes_opaque_variant() {
        let data = vec![0xDEu8, 0xAD];
        assert_eq!(SnmpValue::Opaque(data.clone()).as_bytes(), Some(data.as_slice()));
    }

    #[test]
    fn snmp_value_as_bytes_returns_none_for_integer() {
        assert_eq!(SnmpValue::Integer(1).as_bytes(), None);
    }

    #[test]
    fn snmp_value_as_bytes_returns_none_for_null() {
        assert_eq!(SnmpValue::Null.as_bytes(), None);
    }

    // ── SnmpValue Display ─────────────────────────────────────────────────

    #[test]
    fn snmp_value_display_integer() {
        assert_eq!(SnmpValue::Integer(-7).to_string(), "-7");
    }

    #[test]
    fn snmp_value_display_int32() {
        assert_eq!(SnmpValue::Int32(42).to_string(), "42");
    }

    #[test]
    fn snmp_value_display_bytes_utf8() {
        assert_eq!(SnmpValue::Bytes(b"abc".to_vec()).to_string(), "abc");
    }

    #[test]
    fn snmp_value_display_oid() {
        let oid = Oid::new(".1.3.6.1");
        assert_eq!(SnmpValue::Oid(oid).to_string(), ".1.3.6.1");
    }

    #[test]
    fn snmp_value_display_ip_address() {
        assert_eq!(SnmpValue::IpAddress("10.0.0.1".into()).to_string(), "10.0.0.1");
    }

    #[test]
    fn snmp_value_display_counter32() {
        assert_eq!(SnmpValue::Counter32(100).to_string(), "100");
    }

    #[test]
    fn snmp_value_display_counter64() {
        assert_eq!(SnmpValue::Counter64(u64::MAX).to_string(), u64::MAX.to_string());
    }

    #[test]
    fn snmp_value_display_gauge() {
        assert_eq!(SnmpValue::Gauge(50).to_string(), "50");
    }

    #[test]
    fn snmp_value_display_timeticks() {
        assert_eq!(SnmpValue::TimeTicks(9000).to_string(), "9000");
    }

    #[test]
    fn snmp_value_display_opaque() {
        assert_eq!(SnmpValue::Opaque(vec![0xDE, 0xAD]).to_string(), "dead");
    }

    #[test]
    fn snmp_value_display_null() {
        assert_eq!(SnmpValue::Null.to_string(), "null");
    }

    // ── AuthAlgorithm Display + FromStr ───────────────────────────────────

    #[test]
    fn auth_algorithm_display() {
        assert_eq!(AuthAlgorithm::HmacMd5.to_string(), "HMAC-MD5");
        assert_eq!(AuthAlgorithm::HmacSha1.to_string(), "HMAC-SHA1");
    }

    #[test]
    fn auth_algorithm_from_str_md5_variants() {
        assert_eq!("HMAC-MD5".parse::<AuthAlgorithm>().unwrap(), AuthAlgorithm::HmacMd5);
        assert_eq!("hmac-md5".parse::<AuthAlgorithm>().unwrap(), AuthAlgorithm::HmacMd5);
        assert_eq!("md5".parse::<AuthAlgorithm>().unwrap(), AuthAlgorithm::HmacMd5);
    }

    #[test]
    fn auth_algorithm_from_str_sha1_variants() {
        assert_eq!("HMAC-SHA1".parse::<AuthAlgorithm>().unwrap(), AuthAlgorithm::HmacSha1);
        assert_eq!("hmac-sha1".parse::<AuthAlgorithm>().unwrap(), AuthAlgorithm::HmacSha1);
        assert_eq!("sha1".parse::<AuthAlgorithm>().unwrap(), AuthAlgorithm::HmacSha1);
        assert_eq!("sha".parse::<AuthAlgorithm>().unwrap(), AuthAlgorithm::HmacSha1);
    }

    #[test]
    fn auth_algorithm_from_str_unknown_errors() {
        assert!("bogus".parse::<AuthAlgorithm>().is_err());
    }

    // ── PrivAlgorithm Display + FromStr ───────────────────────────────────

    #[test]
    fn priv_algorithm_display() {
        assert_eq!(PrivAlgorithm::Des.to_string(), "DES");
        assert_eq!(PrivAlgorithm::Aes128.to_string(), "AES-128");
    }

    #[test]
    fn priv_algorithm_from_str_des_variants() {
        assert_eq!("DES".parse::<PrivAlgorithm>().unwrap(), PrivAlgorithm::Des);
        assert_eq!("des".parse::<PrivAlgorithm>().unwrap(), PrivAlgorithm::Des);
        assert_eq!("DES-CBC".parse::<PrivAlgorithm>().unwrap(), PrivAlgorithm::Des);
    }

    #[test]
    fn priv_algorithm_from_str_aes_variants() {
        assert_eq!("AES-128".parse::<PrivAlgorithm>().unwrap(), PrivAlgorithm::Aes128);
        assert_eq!("aes128".parse::<PrivAlgorithm>().unwrap(), PrivAlgorithm::Aes128);
        assert_eq!("aes".parse::<PrivAlgorithm>().unwrap(), PrivAlgorithm::Aes128);
    }

    #[test]
    fn priv_algorithm_from_str_unknown_errors() {
        assert!("3des".parse::<PrivAlgorithm>().is_err());
    }

    // ── SnmpCredential ────────────────────────────────────────────────────

    #[test]
    fn snmp_credential_new_defaults() {
        let cred = SnmpCredential::new(SnmpVersion::V2c {
            community: "public".to_string(),
        });
        assert_eq!(cred.port, 161);
        assert_eq!(cred.timeout, Duration::from_millis(500));
        assert_eq!(cred.max_repetitions, 10);
        assert!(cred.use_getbulk);
    }

    #[test]
    fn snmp_credential_new_v3() {
        let cred = SnmpCredential::new(SnmpVersion::V3 {
            user: "admin".to_string(),
            auth_algorithm: Some(AuthAlgorithm::HmacSha1),
            auth_password: Some("secret".to_string()),
            priv_algorithm: Some(PrivAlgorithm::Aes128),
            priv_password: Some("priv".to_string()),
        });
        assert_eq!(cred.port, 161);
        assert_eq!(cred.max_repetitions, 10);
    }

    // ── OperStatus Display + From<i64> ────────────────────────────────────

    #[test]
    fn oper_status_display() {
        assert_eq!(OperStatus::Up.to_string(), "up");
        assert_eq!(OperStatus::Down.to_string(), "down");
        assert_eq!(OperStatus::Testing.to_string(), "testing");
        assert_eq!(OperStatus::Unknown.to_string(), "unknown");
        assert_eq!(OperStatus::Dormant.to_string(), "dormant");
        assert_eq!(OperStatus::NotPresent.to_string(), "notPresent");
        assert_eq!(OperStatus::LowerLayerDown.to_string(), "lowerLayerDown");
    }

    #[test]
    fn oper_status_from_i64_all_values() {
        assert_eq!(OperStatus::from(1_i64), OperStatus::Up);
        assert_eq!(OperStatus::from(2_i64), OperStatus::Down);
        assert_eq!(OperStatus::from(3_i64), OperStatus::Testing);
        assert_eq!(OperStatus::from(4_i64), OperStatus::Unknown);
        assert_eq!(OperStatus::from(5_i64), OperStatus::Dormant);
        assert_eq!(OperStatus::from(6_i64), OperStatus::NotPresent);
        assert_eq!(OperStatus::from(7_i64), OperStatus::LowerLayerDown);
    }

    #[test]
    fn oper_status_from_i64_unknown_for_out_of_range() {
        assert_eq!(OperStatus::from(0_i64), OperStatus::Unknown);
        assert_eq!(OperStatus::from(99_i64), OperStatus::Unknown);
        assert_eq!(OperStatus::from(-1_i64), OperStatus::Unknown);
    }

    // ── SnmpCredentialProvider trait object safety ────────────────────────

    #[test]
    fn snmp_credential_provider_trait_object() {
        struct StaticProvider;
        impl SnmpCredentialProvider for StaticProvider {
            fn get_snmp_credential(&self, target: &str) -> Option<SnmpCredential> {
                if target == "10.0.0.1" {
                    Some(SnmpCredential::new(SnmpVersion::V2c {
                        community: "public".to_string(),
                    }))
                } else {
                    None
                }
            }
        }

        let provider: Box<dyn SnmpCredentialProvider> = Box::new(StaticProvider);
        assert!(provider.get_snmp_credential("10.0.0.1").is_some());
        assert!(provider.get_snmp_credential("10.0.0.2").is_none());
    }

    // ── Neighbor and related structs ──────────────────────────────────────

    #[test]
    fn neighbor_source_variants() {
        let cdp = NeighborSource::Cdp;
        let lldp = NeighborSource::Lldp;
        // Just check they're distinct
        assert_ne!(cdp, lldp);
    }

    #[test]
    fn neighbor_fields() {
        let n = Neighbor {
            source: NeighborSource::Cdp,
            device_id: Some("router1".to_string()),
            port_id: Some("Gi0/0".to_string()),
            platform: Some("Cisco 3750".to_string()),
            ip_address: Some("10.1.1.1".to_string()),
            system_name: None,
            system_description: None,
        };
        assert_eq!(n.source, NeighborSource::Cdp);
        assert_eq!(n.device_id, Some("router1".to_string()));
        assert_eq!(n.platform, Some("Cisco 3750".to_string()));
        assert!(n.system_name.is_none());
    }

    #[test]
    fn interface_status_empty_neighbors() {
        let iface = InterfaceStatus {
            oper_status: Some(OperStatus::Up),
            speed_mbps: Some(1000),
            crc_errors: Some(0),
            output_drops: Some(0),
            neighbors: vec![],
            ipv4_addresses: vec![],
            ipv6_addresses: vec![],
        };
        assert!(iface.neighbors.is_empty());
        assert_eq!(iface.oper_status, Some(OperStatus::Up));
    }

    #[test]
    fn device_status_fields() {
        let ds = DeviceStatus {
            ip: "192.168.1.1".to_string(),
            serial: Some("ABC123".to_string()),
            system: SystemInfo {
                sys_name: Some("router1".to_string()),
                sys_uptime: Some(123456),
                sys_contact: None,
                sys_location: None,
                sys_description: None,
                chassis_id: None,
                lldp_chassis_id: None,
            },
            interfaces: IndexMap::new(),
        };
        assert_eq!(ds.ip, "192.168.1.1");
        assert_eq!(ds.serial, Some("ABC123".to_string()));
        assert_eq!(ds.system.sys_name, Some("router1".to_string()));
    }

    // ── Serialization round-trip ──────────────────────────────────────────

    #[test]
    fn oid_serde_round_trip() {
        let oid = Oid::new(".1.3.6.1.2.1");
        let json = serde_json::to_string(&oid).unwrap();
        let back: Oid = serde_json::from_str(&json).unwrap();
        assert_eq!(oid, back);
    }

    #[test]
    fn snmp_value_serde_round_trip() {
        let val = SnmpValue::Counter64(98765432100);
        let json = serde_json::to_string(&val).unwrap();
        let back: SnmpValue = serde_json::from_str(&json).unwrap();
        assert_eq!(back.as_u64(), Some(98765432100));
    }

    #[test]
    fn oper_status_serde_round_trip() {
        let status = OperStatus::LowerLayerDown;
        let json = serde_json::to_string(&status).unwrap();
        let back: OperStatus = serde_json::from_str(&json).unwrap();
        assert_eq!(status, back);
    }
}
