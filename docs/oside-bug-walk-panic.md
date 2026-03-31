# oside bug: `walk()` panics on nonexistent OID response

## Summary

`OsideSnmpSession::walk()` panics with an index-out-of-bounds error when
walking an OID that doesn't exist on the target device. The device responds
with an SNMP response that oside's ASN.1 decoder doesn't handle gracefully.

## Reproduction

```rust
use oside::oside_snmp_session::{OsideSnmpSession, SnmpWalkConfig, SnmpVersion};
use std::time::Duration;

fn main() {
    let config = SnmpWalkConfig {
        target_host: "192.168.0.112".to_string(), // any real SNMP device
        port: 161,
        version: SnmpVersion::V2c("public".to_string()),
        starting_oid: ".1.3.6.1.2.1.999".to_string(), // nonexistent OID
        max_repetitions: 10,
        timeout: Duration::from_millis(5000),
        use_getbulk: true,
    };

    let mut session = OsideSnmpSession::new(config).unwrap();
    let result = session.walk(".1.3.6.1.2.1.999"); // panics here
    println!("{:?}", result);
}
```

## Panic message

```
thread 'main' panicked at oside/src/encdec/asn1.rs:596:45:
index out of bounds: the len is 0 but the index is 0
```

## Expected behavior

`walk()` should return `Ok(vec![])` (empty results) or
`Err(...)` for an OID with no data, not panic.

## Suggested test for oside

```rust
#[test]
fn walk_nonexistent_oid_does_not_panic() {
    // Requires a real SNMP device — skip if not available.
    let target = match std::env::var("OSIDE_TEST_TARGET") {
        Ok(t) => t,
        Err(_) => return, // skip
    };
    let community = std::env::var("OSIDE_TEST_COMMUNITY")
        .unwrap_or_else(|_| "public".to_string());

    let config = SnmpWalkConfig {
        target_host: target,
        port: 161,
        version: SnmpVersion::V2c(community),
        starting_oid: ".1.3.6.1.2.1.999".to_string(),
        max_repetitions: 10,
        timeout: std::time::Duration::from_millis(5000),
        use_getbulk: true,
    };

    let mut session = OsideSnmpSession::new(config).unwrap();
    // Should not panic — an empty result or error is fine.
    let result = session.walk(".1.3.6.1.2.1.999");
    // Either Ok(empty vec) or Err is acceptable, just not a panic.
    match result {
        Ok(bindings) => assert!(bindings.is_empty() || !bindings.is_empty()),
        Err(_) => {} // error is acceptable
    }
}
```

## Workaround

In aysnmp, we catch the panic via `tokio::task::spawn_blocking` which
converts it to a `JoinError::Panic`. The test asserts that walking a
nonexistent OID produces *some* error, regardless of type.

## Impact

Any caller of `walk()` that passes an OID not implemented by the target
device will see an unrecoverable panic instead of a graceful error.
