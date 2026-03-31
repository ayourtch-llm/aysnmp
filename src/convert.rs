//! Conversion layer between oside's SNMP types and aysnmp's public types.

use oside::Value;
use oside::oside_snmp_session::{SnmpVersion as OsideSnmpVersion, SnmpWalkConfig};
use oside::protocols::snmp::{SnmpValue as OsideSnmpValue, SnmpVarBind};
use oside::protocols::snmp::usm_crypto::{
    AuthAlgorithm as OsideAuthAlgorithm, PrivAlgorithm as OsidePrivAlgorithm,
};

use crate::error::AysnmpError;
use crate::types::{AuthAlgorithm, Oid, PrivAlgorithm, SnmpCredential, SnmpValue, SnmpVersion};

/// Convert an oside `SnmpValue` into an aysnmp `SnmpValue`.
///
/// Returns `None` for sentinel/error variants (`NoSuchObject`, `NoSuchInstance`,
/// `EndOfMibView`, `Unknown`). The caller is responsible for logging these cases.
pub fn convert_snmp_value(oside_val: &OsideSnmpValue) -> Option<SnmpValue> {
    match oside_val {
        OsideSnmpValue::Integer(v) => Some(SnmpValue::Integer(*v)),
        OsideSnmpValue::SimpleInt32(v) => Some(SnmpValue::Int32(*v)),
        OsideSnmpValue::OctetString(bytes) => Some(SnmpValue::Bytes(bytes.clone())),
        OsideSnmpValue::ObjectIdentifier(ber_oid) => {
            Some(SnmpValue::Oid(Oid::new(&ber_oid.to_string())))
        }
        OsideSnmpValue::IpAddress(addr) => Some(SnmpValue::IpAddress(addr.to_string())),
        OsideSnmpValue::Counter32(v) => Some(SnmpValue::Counter32(*v)),
        OsideSnmpValue::Counter64(v) => Some(SnmpValue::Counter64(*v)),
        OsideSnmpValue::Gauge32(v) => Some(SnmpValue::Gauge(*v)),
        OsideSnmpValue::TimeTicks(centisecs) => {
            // centiseconds → milliseconds
            Some(SnmpValue::TimeTicks(*centisecs as u64 * 10))
        }
        OsideSnmpValue::Opaque(bytes) => Some(SnmpValue::Opaque(bytes.clone())),
        OsideSnmpValue::Null => Some(SnmpValue::Null),
        // Sentinel / error variants — caller should log and skip
        OsideSnmpValue::NoSuchObject => None,
        OsideSnmpValue::NoSuchInstance => None,
        OsideSnmpValue::EndOfMibView => None,
        OsideSnmpValue::Unknown(_) => None,
    }
}

/// Convert an oside `SnmpVarBind` into an `(Oid, SnmpValue)` pair.
///
/// Both `name` and `value` fields are wrapped in `Value<T>`. Only
/// `Value::Set(inner)` is accepted for the OID; any other variant returns an
/// `Err`. Sentinel SNMP values (`NoSuchObject`, `NoSuchInstance`,
/// `EndOfMibView`, `Unknown`) return `Ok(None)` — the caller should log and
/// skip these entries.
pub fn convert_varbind(
    vb: &SnmpVarBind,
) -> Result<Option<(Oid, SnmpValue)>, AysnmpError> {
    // Unwrap the OID
    let ber_oid = match &vb.name {
        Value::Set(oid) => oid,
        other => {
            return Err(AysnmpError::InvalidOid(format!(
                "varbind name is not Value::Set: {:?}",
                other
            )));
        }
    };
    let oid = Oid::new(&ber_oid.to_string());

    // Unwrap the value
    let oside_val = match &vb.value {
        Value::Set(v) => v,
        other => {
            return Err(AysnmpError::UnsupportedValue(format!(
                "varbind value is not Value::Set: {:?}",
                other
            )));
        }
    };

    // Sentinels return None (caller logs and skips)
    let snmp_val = match convert_snmp_value(oside_val) {
        Some(v) => v,
        None => return Ok(None),
    };

    Ok(Some((oid, snmp_val)))
}

/// Build an oside `SnmpWalkConfig` from aysnmp types.
pub fn to_oside_walk_config(
    target: &str,
    credential: &SnmpCredential,
    oid: &str,
) -> SnmpWalkConfig {
    SnmpWalkConfig {
        target_host: target.to_string(),
        port: credential.port,
        version: to_oside_version(&credential.version),
        starting_oid: oid.to_string(),
        max_repetitions: credential.max_repetitions,
        timeout: credential.timeout,
        use_getbulk: credential.use_getbulk,
    }
}

/// Convert an aysnmp `SnmpVersion` to oside's `SnmpVersion`.
pub fn to_oside_version(version: &SnmpVersion) -> OsideSnmpVersion {
    match version {
        SnmpVersion::V2c { community } => OsideSnmpVersion::V2c(community.clone()),
        SnmpVersion::V3 {
            user,
            auth_algorithm,
            auth_password,
            priv_algorithm,
            priv_password,
        } => OsideSnmpVersion::V3 {
            user: user.clone(),
            auth_algorithm: auth_algorithm.as_ref().map(to_oside_auth_algorithm),
            auth_password: auth_password.clone(),
            priv_algorithm: priv_algorithm.as_ref().map(to_oside_priv_algorithm),
            priv_password: priv_password.clone(),
            engine_id: vec![],
            engine_boots: 0,
            engine_time: 0,
        },
    }
}

fn to_oside_auth_algorithm(alg: &AuthAlgorithm) -> OsideAuthAlgorithm {
    match alg {
        AuthAlgorithm::HmacMd5 => OsideAuthAlgorithm::HmacMd5,
        AuthAlgorithm::HmacSha1 => OsideAuthAlgorithm::HmacSha1,
    }
}

fn to_oside_priv_algorithm(alg: &PrivAlgorithm) -> OsidePrivAlgorithm {
    match alg {
        PrivAlgorithm::Des => OsidePrivAlgorithm::DesCbc,
        PrivAlgorithm::Aes128 => OsidePrivAlgorithm::Aes128,
    }
}

// ─── Tests ───────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use oside::Ipv4Address;
    use oside::protocols::snmp::BerOid;
    use std::time::Duration;

    // ── convert_snmp_value ────────────────────────────────────────────────

    #[test]
    fn convert_integer() {
        let v = convert_snmp_value(&OsideSnmpValue::Integer(-42));
        assert!(matches!(v, Some(SnmpValue::Integer(-42))));
    }

    #[test]
    fn convert_simple_int32() {
        let v = convert_snmp_value(&OsideSnmpValue::SimpleInt32(100));
        assert!(matches!(v, Some(SnmpValue::Int32(100))));
    }

    #[test]
    fn convert_octet_string() {
        let bytes = b"hello".to_vec();
        let v = convert_snmp_value(&OsideSnmpValue::OctetString(bytes.clone()));
        assert!(matches!(v, Some(SnmpValue::Bytes(ref b)) if *b == bytes));
    }

    #[test]
    fn convert_gauge32() {
        let v = convert_snmp_value(&OsideSnmpValue::Gauge32(999));
        assert!(matches!(v, Some(SnmpValue::Gauge(999))));
    }

    #[test]
    fn convert_timeticks_centisecs_to_millis() {
        // 100 centiseconds = 1000 milliseconds
        let v = convert_snmp_value(&OsideSnmpValue::TimeTicks(100));
        assert!(matches!(v, Some(SnmpValue::TimeTicks(1000))));
    }

    #[test]
    fn convert_timeticks_zero() {
        let v = convert_snmp_value(&OsideSnmpValue::TimeTicks(0));
        assert!(matches!(v, Some(SnmpValue::TimeTicks(0))));
    }

    #[test]
    fn convert_ip_address() {
        let ip = Ipv4Address::new(192, 168, 1, 1);
        let v = convert_snmp_value(&OsideSnmpValue::IpAddress(ip));
        match v {
            Some(SnmpValue::IpAddress(s)) => assert_eq!(s, "192.168.1.1"),
            other => panic!("unexpected: {:?}", other),
        }
    }

    #[test]
    fn convert_object_identifier() {
        let ber_oid = BerOid::from(".1.3.6.1.2.1.1.5.0");
        let v = convert_snmp_value(&OsideSnmpValue::ObjectIdentifier(ber_oid));
        match v {
            Some(SnmpValue::Oid(oid)) => assert_eq!(oid.as_str(), ".1.3.6.1.2.1.1.5.0"),
            other => panic!("unexpected: {:?}", other),
        }
    }

    #[test]
    fn convert_counter32() {
        let v = convert_snmp_value(&OsideSnmpValue::Counter32(0xDEAD));
        assert!(matches!(v, Some(SnmpValue::Counter32(0xDEAD))));
    }

    #[test]
    fn convert_counter64() {
        let v = convert_snmp_value(&OsideSnmpValue::Counter64(u64::MAX));
        assert!(matches!(v, Some(SnmpValue::Counter64(u64::MAX))));
    }

    #[test]
    fn convert_opaque() {
        let bytes = vec![0xDE, 0xAD, 0xBE, 0xEF];
        let v = convert_snmp_value(&OsideSnmpValue::Opaque(bytes.clone()));
        assert!(matches!(v, Some(SnmpValue::Opaque(ref b)) if *b == bytes));
    }

    #[test]
    fn convert_null() {
        let v = convert_snmp_value(&OsideSnmpValue::Null);
        assert!(matches!(v, Some(SnmpValue::Null)));
    }

    // ── Sentinel values return None ───────────────────────────────────────

    #[test]
    fn no_such_object_returns_none() {
        assert!(convert_snmp_value(&OsideSnmpValue::NoSuchObject).is_none());
    }

    #[test]
    fn no_such_instance_returns_none() {
        assert!(convert_snmp_value(&OsideSnmpValue::NoSuchInstance).is_none());
    }

    #[test]
    fn end_of_mib_view_returns_none() {
        assert!(convert_snmp_value(&OsideSnmpValue::EndOfMibView).is_none());
    }

    #[test]
    fn unknown_returns_none() {
        use oside::asn1::{ASN1Object, Tag, Value as Asn1Value};
        let obj = ASN1Object {
            tag: Tag::OctetString,
            value: Asn1Value::OctetString(vec![0x01]),
        };
        assert!(convert_snmp_value(&OsideSnmpValue::Unknown(obj)).is_none());
    }

    // ── convert_varbind ───────────────────────────────────────────────────

    #[test]
    fn convert_varbind_value_set_succeeds() {
        let vb = SnmpVarBind {
            _bind_tag_len: Value::Auto,
            name: Value::Set(BerOid::from(".1.3.6.1.2.1.1.5.0")),
            value: Value::Set(OsideSnmpValue::Integer(42)),
        };
        let result = convert_varbind(&vb);
        assert!(result.is_ok());
        let inner = result.unwrap();
        assert!(inner.is_some());
        let (oid, val) = inner.unwrap();
        assert_eq!(oid.as_str(), ".1.3.6.1.2.1.1.5.0");
        assert!(matches!(val, SnmpValue::Integer(42)));
    }

    #[test]
    fn convert_varbind_name_not_set_returns_error() {
        let vb = SnmpVarBind {
            _bind_tag_len: Value::Auto,
            name: Value::Auto,
            value: Value::Set(OsideSnmpValue::Integer(1)),
        };
        let result = convert_varbind(&vb);
        assert!(result.is_err());
        assert!(matches!(result.unwrap_err(), AysnmpError::InvalidOid(_)));
    }

    #[test]
    fn convert_varbind_value_not_set_returns_error() {
        let vb = SnmpVarBind {
            _bind_tag_len: Value::Auto,
            name: Value::Set(BerOid::from(".1.3.6.1")),
            value: Value::Auto,
        };
        let result = convert_varbind(&vb);
        assert!(result.is_err());
        assert!(matches!(result.unwrap_err(), AysnmpError::UnsupportedValue(_)));
    }

    #[test]
    fn convert_varbind_sentinel_value_returns_none() {
        // NoSuchObject in the value field should yield Ok(None) — not an error
        let vb = SnmpVarBind {
            _bind_tag_len: Value::Auto,
            name: Value::Set(BerOid::from(".1.3.6.1")),
            value: Value::Set(OsideSnmpValue::NoSuchObject),
        };
        let result = convert_varbind(&vb);
        assert!(result.is_ok());
        assert!(result.unwrap().is_none());
    }

    // ── to_oside_version ──────────────────────────────────────────────────

    #[test]
    fn v2c_version_conversion() {
        let version = SnmpVersion::V2c {
            community: "public".to_string(),
        };
        let oside_ver = to_oside_version(&version);
        match oside_ver {
            OsideSnmpVersion::V2c(community) => assert_eq!(community, "public"),
            _ => panic!("expected V2c"),
        }
    }

    #[test]
    fn v3_version_conversion_no_auth_no_priv() {
        let version = SnmpVersion::V3 {
            user: "admin".to_string(),
            auth_algorithm: None,
            auth_password: None,
            priv_algorithm: None,
            priv_password: None,
        };
        let oside_ver = to_oside_version(&version);
        match oside_ver {
            OsideSnmpVersion::V3 {
                user,
                auth_algorithm,
                priv_algorithm,
                engine_id,
                engine_boots,
                engine_time,
                ..
            } => {
                assert_eq!(user, "admin");
                assert!(auth_algorithm.is_none());
                assert!(priv_algorithm.is_none());
                assert!(engine_id.is_empty());
                assert_eq!(engine_boots, 0);
                assert_eq!(engine_time, 0);
            }
            _ => panic!("expected V3"),
        }
    }

    #[test]
    fn v3_version_conversion_hmac_md5_des() {
        let version = SnmpVersion::V3 {
            user: "user1".to_string(),
            auth_algorithm: Some(AuthAlgorithm::HmacMd5),
            auth_password: Some("authpass".to_string()),
            priv_algorithm: Some(PrivAlgorithm::Des),
            priv_password: Some("privpass".to_string()),
        };
        let oside_ver = to_oside_version(&version);
        match oside_ver {
            OsideSnmpVersion::V3 {
                auth_algorithm,
                priv_algorithm,
                ..
            } => {
                assert_eq!(auth_algorithm, Some(OsideAuthAlgorithm::HmacMd5));
                assert_eq!(priv_algorithm, Some(OsidePrivAlgorithm::DesCbc));
            }
            _ => panic!("expected V3"),
        }
    }

    #[test]
    fn v3_version_conversion_hmac_sha1_aes128() {
        let version = SnmpVersion::V3 {
            user: "user2".to_string(),
            auth_algorithm: Some(AuthAlgorithm::HmacSha1),
            auth_password: Some("authpass".to_string()),
            priv_algorithm: Some(PrivAlgorithm::Aes128),
            priv_password: Some("privpass".to_string()),
        };
        let oside_ver = to_oside_version(&version);
        match oside_ver {
            OsideSnmpVersion::V3 {
                auth_algorithm,
                priv_algorithm,
                ..
            } => {
                assert_eq!(auth_algorithm, Some(OsideAuthAlgorithm::HmacSha1));
                assert_eq!(priv_algorithm, Some(OsidePrivAlgorithm::Aes128));
            }
            _ => panic!("expected V3"),
        }
    }

    // ── to_oside_walk_config ──────────────────────────────────────────────

    #[test]
    fn walk_config_v2c_default_credential() {
        let cred = SnmpCredential::new(SnmpVersion::V2c {
            community: "private".to_string(),
        });
        let config = to_oside_walk_config("10.0.0.1", &cred, ".1.3.6.1.2.1");
        assert_eq!(config.target_host, "10.0.0.1");
        assert_eq!(config.port, 161);
        assert_eq!(config.starting_oid, ".1.3.6.1.2.1");
        assert_eq!(config.max_repetitions, 10);
        assert_eq!(config.timeout, Duration::from_millis(500));
        assert!(config.use_getbulk);
        assert!(matches!(config.version, OsideSnmpVersion::V2c(ref c) if c == "private"));
    }

    #[test]
    fn walk_config_v3_custom_port() {
        let mut cred = SnmpCredential::new(SnmpVersion::V3 {
            user: "snmpv3user".to_string(),
            auth_algorithm: Some(AuthAlgorithm::HmacSha1),
            auth_password: Some("authsecret".to_string()),
            priv_algorithm: None,
            priv_password: None,
        });
        cred.port = 1161;
        cred.max_repetitions = 20;
        cred.use_getbulk = false;
        let config = to_oside_walk_config("192.168.0.1", &cred, "1.3.6.1.2.1.1");
        assert_eq!(config.port, 1161);
        assert_eq!(config.max_repetitions, 20);
        assert!(!config.use_getbulk);
        match config.version {
            OsideSnmpVersion::V3 { user, auth_algorithm, .. } => {
                assert_eq!(user, "snmpv3user");
                assert_eq!(auth_algorithm, Some(OsideAuthAlgorithm::HmacSha1));
            }
            _ => panic!("expected V3"),
        }
    }
}
