use indexmap::IndexMap;
use tracing::warn;

use oside::oside_snmp_session::OsideSnmpSession;
use oside::protocols::snmp::{SnmpVarBind, SnmpValue as OsideSnmpValue};
use oside::Value;

use crate::convert::{convert_snmp_value, to_oside_walk_config};
use crate::error::{AysnmpError, Result};
use crate::types::{Oid, SnmpCredential, SnmpValue};

/// Converts a `Vec<SnmpVarBind>` (from oside) into an `IndexMap<Oid, SnmpValue>`.
///
/// Sentinel handling per spec:
/// - `NoSuchObject` / `NoSuchInstance` → `warn!` and skip the entry
/// - `EndOfMibView` → terminate iteration normally
/// - `Unknown` → `warn!` and skip the entry
///
/// `Value<BerOid>` variants other than `Set` are treated as errors and skipped with a warning.
///
/// Returns `AysnmpError::EmptyWalkResult` if zero real values are produced.
pub fn varbinds_to_map(
    varbinds: Vec<SnmpVarBind>,
    target: &str,
    oid: &str,
) -> Result<IndexMap<Oid, SnmpValue>> {
    let mut map = IndexMap::new();

    for vb in &varbinds {
        // Unwrap the OID from Value<BerOid>
        let name_oid = match &vb.name {
            Value::Set(ber_oid) => Oid::new(&ber_oid.to_string()),
            _ => {
                warn!(
                    target = target,
                    oid = oid,
                    "Skipping varbind with non-Set OID value"
                );
                continue;
            }
        };

        // Unwrap the SNMP value from Value<SnmpValue>
        let oside_val = match &vb.value {
            Value::Set(v) => v,
            _ => {
                warn!(
                    target = target,
                    oid = oid,
                    "Skipping varbind {} with non-Set value", name_oid
                );
                continue;
            }
        };

        // Check for sentinels before conversion
        match oside_val {
            OsideSnmpValue::EndOfMibView => {
                // Terminate walk normally
                break;
            }
            OsideSnmpValue::NoSuchObject => {
                warn!(
                    target = target,
                    oid = oid,
                    "Skipping varbind {} with NoSuchObject", name_oid
                );
                continue;
            }
            OsideSnmpValue::NoSuchInstance => {
                warn!(
                    target = target,
                    oid = oid,
                    "Skipping varbind {} with NoSuchInstance", name_oid
                );
                continue;
            }
            OsideSnmpValue::Unknown(obj) => {
                warn!(
                    target = target,
                    oid = oid,
                    "Skipping varbind {} with Unknown value: {:?}", name_oid, obj
                );
                continue;
            }
            _ => {}
        }

        // Convert regular values via the convert module
        if let Some(val) = convert_snmp_value(oside_val) {
            map.insert(name_oid, val);
        }
        // If convert_snmp_value returns None here it's unexpected (we already handled all
        // None-producing cases above), but we silently skip to be safe.
    }

    if map.is_empty() {
        return Err(AysnmpError::EmptyWalkResult {
            target: target.to_string(),
            oid: oid.to_string(),
        });
    }

    Ok(map)
}

/// Performs an SNMP walk starting at `oid` on the given `target`.
///
/// Returns an order-preserving map keyed by the full OID of each result,
/// containing only real values (sentinels are handled per spec).
///
/// Both session creation and `session.walk()` happen inside
/// `tokio::task::spawn_blocking` — only `SnmpWalkConfig` (which is `Send`)
/// is moved into the closure.
pub async fn snmp_walk(
    target: &str,
    credential: &SnmpCredential,
    oid: &str,
) -> Result<IndexMap<Oid, SnmpValue>> {
    let config = to_oside_walk_config(target, credential, oid);

    let target_owned = target.to_string();
    let oid_owned = oid.to_string();

    let varbinds = tokio::task::spawn_blocking(
        move || -> std::result::Result<Vec<SnmpVarBind>, String> {
            let mut session =
                OsideSnmpSession::new(config).map_err(|e| e.to_string())?;
            session.walk(&oid_owned).map_err(|e| e.to_string())
        },
    )
    .await
    .map_err(AysnmpError::JoinError)?
    .map_err(|e| AysnmpError::WalkFailed {
        target: target_owned.clone(),
        message: e,
    })?;

    varbinds_to_map(varbinds, &target_owned, oid)
}

// ─── Tests ───────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use oside::protocols::snmp::{BerOid, SnmpValue as OsideSnmpValue};
    use oside::Value;
    use std::str::FromStr;

    // ── Helpers ───────────────────────────────────────────────────────────

    /// Build a minimal `SnmpVarBind` from a dotted-decimal OID string and an oside value.
    fn make_varbind(oid_str: &str, value: OsideSnmpValue) -> SnmpVarBind {
        SnmpVarBind {
            _bind_tag_len: Value::Auto,
            name: Value::Set(BerOid::from_str(oid_str).expect("valid OID")),
            value: Value::Set(value),
        }
    }

    // ── Normal conversion ─────────────────────────────────────────────────

    #[test]
    fn normal_conversion_of_multiple_varbinds() {
        let varbinds = vec![
            make_varbind(
                ".1.3.6.1.2.1.1.5.0",
                OsideSnmpValue::OctetString(b"router1".to_vec()),
            ),
            make_varbind(".1.3.6.1.2.1.1.3.0", OsideSnmpValue::TimeTicks(1234)),
            make_varbind(
                ".1.3.6.1.2.1.1.1.0",
                OsideSnmpValue::OctetString(b"Cisco IOS".to_vec()),
            ),
        ];

        let map = varbinds_to_map(varbinds, "10.0.0.1", ".1.3.6.1.2.1.1").unwrap();
        assert_eq!(map.len(), 3);

        assert!(map.contains_key(&Oid::new(".1.3.6.1.2.1.1.5.0")));
        assert!(map.contains_key(&Oid::new(".1.3.6.1.2.1.1.3.0")));
        assert!(map.contains_key(&Oid::new(".1.3.6.1.2.1.1.1.0")));

        // TimeTicks: centiseconds → milliseconds
        match map.get(&Oid::new(".1.3.6.1.2.1.1.3.0")) {
            Some(SnmpValue::TimeTicks(ms)) => assert_eq!(*ms, 12340),
            _ => panic!("expected TimeTicks"),
        }
    }

    #[test]
    fn order_is_preserved_in_result_map() {
        let oids = [
            ".1.3.6.1.2.1.2.2.1.2.1",
            ".1.3.6.1.2.1.2.2.1.2.2",
            ".1.3.6.1.2.1.2.2.1.2.3",
        ];
        let varbinds: Vec<SnmpVarBind> = oids
            .iter()
            .map(|o| make_varbind(o, OsideSnmpValue::SimpleInt32(1)))
            .collect();

        let map =
            varbinds_to_map(varbinds, "10.0.0.1", ".1.3.6.1.2.1.2.2.1.2").unwrap();
        let keys: Vec<&str> = map.keys().map(|k| k.as_str()).collect();
        assert_eq!(
            keys,
            vec![
                ".1.3.6.1.2.1.2.2.1.2.1",
                ".1.3.6.1.2.1.2.2.1.2.2",
                ".1.3.6.1.2.1.2.2.1.2.3",
            ]
        );
    }

    // ── Sentinel: skipping ────────────────────────────────────────────────

    #[test]
    fn no_such_object_is_skipped() {
        let varbinds = vec![
            make_varbind(
                ".1.3.6.1.2.1.1.5.0",
                OsideSnmpValue::OctetString(b"router1".to_vec()),
            ),
            make_varbind(".1.3.6.1.2.1.99.0", OsideSnmpValue::NoSuchObject),
            make_varbind(".1.3.6.1.2.1.1.3.0", OsideSnmpValue::TimeTicks(100)),
        ];

        let map = varbinds_to_map(varbinds, "10.0.0.1", ".1.3.6.1.2.1.1").unwrap();
        assert_eq!(map.len(), 2);
        assert!(!map.contains_key(&Oid::new(".1.3.6.1.2.1.99.0")));
    }

    #[test]
    fn no_such_instance_is_skipped() {
        let varbinds = vec![
            make_varbind(
                ".1.3.6.1.2.1.1.5.0",
                OsideSnmpValue::OctetString(b"router1".to_vec()),
            ),
            make_varbind(".1.3.6.1.2.1.99.1", OsideSnmpValue::NoSuchInstance),
        ];

        let map = varbinds_to_map(varbinds, "10.0.0.1", ".1.3.6.1.2.1.1").unwrap();
        assert_eq!(map.len(), 1);
        assert!(!map.contains_key(&Oid::new(".1.3.6.1.2.1.99.1")));
    }

    // ── Sentinel: EndOfMibView terminates ─────────────────────────────────

    #[test]
    fn end_of_mib_view_terminates_walk_normally() {
        let varbinds = vec![
            make_varbind(
                ".1.3.6.1.2.1.1.5.0",
                OsideSnmpValue::OctetString(b"router1".to_vec()),
            ),
            make_varbind(".1.3.6.1.2.1.1.3.0", OsideSnmpValue::TimeTicks(100)),
            // EndOfMibView: entries after this must NOT be processed
            make_varbind(".1.3.6.1.2.1.9999.0", OsideSnmpValue::EndOfMibView),
            make_varbind(".1.3.6.1.3.0.0", OsideSnmpValue::Integer(1)),
        ];

        let map = varbinds_to_map(varbinds, "10.0.0.1", ".1.3.6.1.2.1.1").unwrap();
        assert_eq!(map.len(), 2);
        assert!(!map.contains_key(&Oid::new(".1.3.6.1.3.0.0")));
    }

    // ── Empty result → EmptyWalkResult error ──────────────────────────────

    #[test]
    fn empty_varbinds_returns_empty_walk_result_error() {
        let result = varbinds_to_map(vec![], "10.0.0.1", ".1.3.6.1.2.1.1");
        assert!(matches!(
            result,
            Err(AysnmpError::EmptyWalkResult { .. })
        ));
    }

    #[test]
    fn all_sentinels_returns_empty_walk_result_error() {
        let varbinds = vec![
            make_varbind(".1.3.6.1.2.1.99.0", OsideSnmpValue::NoSuchObject),
            make_varbind(".1.3.6.1.2.1.99.1", OsideSnmpValue::NoSuchInstance),
        ];

        let result = varbinds_to_map(varbinds, "10.0.0.1", ".1.3.6.1.2.1.99");
        assert!(matches!(
            result,
            Err(AysnmpError::EmptyWalkResult { .. })
        ));
    }

    #[test]
    fn only_end_of_mib_returns_empty_walk_result_error() {
        let varbinds = vec![make_varbind(
            ".1.3.6.1.2.1.9999.0",
            OsideSnmpValue::EndOfMibView,
        )];

        let result = varbinds_to_map(varbinds, "10.0.0.1", ".1.3.6.1.2.1.9999");
        assert!(matches!(
            result,
            Err(AysnmpError::EmptyWalkResult { .. })
        ));
    }

    // ── EmptyWalkResult carries correct target and oid ────────────────────

    #[test]
    fn empty_walk_result_error_carries_target_and_oid() {
        let result = varbinds_to_map(vec![], "192.168.1.1", ".1.3.6.1.2.1.2");
        match result {
            Err(AysnmpError::EmptyWalkResult { target, oid }) => {
                assert_eq!(target, "192.168.1.1");
                assert_eq!(oid, ".1.3.6.1.2.1.2");
            }
            _ => panic!("expected EmptyWalkResult"),
        }
    }
}
