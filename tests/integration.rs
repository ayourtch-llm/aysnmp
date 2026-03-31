//! Integration tests for aysnmp.
//!
//! These tests require a real SNMP-speaking device on the network.
//! They are skipped automatically when the required environment variables
//! are not set, so they never block a plain `cargo test` run.
//!
//! IMPORTANT: Run with --test-threads=1 to avoid UDP socket contention:
//!   AYSNMP_TEST_TARGET=x.x.x.x AYSNMP_TEST_COMMUNITY=public \
//!     cargo test --test integration -- --test-threads=1
//!
//! # Required environment variables
//!
//! * `AYSNMP_TEST_TARGET`    — IP address of the test device (e.g. "192.168.1.1")
//! * `AYSNMP_TEST_COMMUNITY` — SNMPv2c community string   (e.g. "public")
//!
//! # Optional environment variables (SNMPv3 test only)
//!
//! * `AYSNMP_TEST_V3_USER`      — SNMPv3 username
//! * `AYSNMP_TEST_V3_AUTH_ALGO` — auth algorithm: "SHA", "MD5", …
//! * `AYSNMP_TEST_V3_AUTH_PASS` — auth passphrase
//! * `AYSNMP_TEST_V3_PRIV_ALGO` — priv algorithm: "AES", "DES", …
//! * `AYSNMP_TEST_V3_PRIV_PASS` — priv passphrase
//!
//! # Running
//!
//! ```sh
//! AYSNMP_TEST_TARGET=192.168.1.1 AYSNMP_TEST_COMMUNITY=public \
//!     cargo test --test integration
//! ```

use aysnmp::oids;
use aysnmp::error::AysnmpError;
use aysnmp::status::get_device_interface_status;
use aysnmp::types::{AuthAlgorithm, PrivAlgorithm, SnmpCredential, SnmpVersion};
use aysnmp::walk::snmp_walk;

// ── Helper: resolve required env vars, or return early (skip) ─────────────────

/// Returns `(target, community)` from environment variables, or `None` if
/// either variable is absent.  Call this at the top of every test that needs
/// a real device.
fn v2c_env() -> Option<(String, String)> {
    let target = std::env::var("AYSNMP_TEST_TARGET").ok()?;
    let community = std::env::var("AYSNMP_TEST_COMMUNITY").ok()?;
    Some((target, community))
}

/// Build an SNMPv2c `SnmpCredential` from `community`.
fn v2c_cred(community: &str) -> SnmpCredential {
    SnmpCredential::new(SnmpVersion::V2c {
        community: community.to_string(),
    })
}

// ── Test 1: walk sysName — exactly one result, non-empty string ───────────────

#[tokio::test]
async fn test_snmp_walk_sysname() {
    let (target, community) = match v2c_env() {
        Some(v) => v,
        None => {
            eprintln!(
                "SKIP test_snmp_walk_sysname: \
                 set AYSNMP_TEST_TARGET and AYSNMP_TEST_COMMUNITY to run"
            );
            return;
        }
    };

    let cred = v2c_cred(&community);
    let result = snmp_walk(&target, &cred, oids::SYS_NAME)
        .await
        .expect("snmp_walk for sysName should succeed");

    assert_eq!(result.len(), 1, "sysName walk should return exactly one entry");

    let value = result.values().next().unwrap();
    let name_str = value
        .as_str()
        .expect("sysName value should be a string (Bytes)");
    assert!(
        !name_str.is_empty(),
        "sysName should be a non-empty string, got empty"
    );

    eprintln!("sysName = {:?}", name_str);
}

// ── Test 2: walk ifDescr — multiple results ────────────────────────────────────

#[tokio::test]
async fn test_snmp_walk_interfaces() {
    let (target, community) = match v2c_env() {
        Some(v) => v,
        None => {
            eprintln!(
                "SKIP test_snmp_walk_interfaces: \
                 set AYSNMP_TEST_TARGET and AYSNMP_TEST_COMMUNITY to run"
            );
            return;
        }
    };

    let cred = v2c_cred(&community);
    let result = snmp_walk(&target, &cred, oids::IF_DESCRIPTION)
        .await
        .expect("snmp_walk for ifDescr should succeed");

    assert!(
        result.len() > 1,
        "ifDescr walk should return more than one interface, got {}",
        result.len()
    );

    eprintln!("Found {} interfaces", result.len());
    for (oid, val) in &result {
        eprintln!("  {} = {}", oid, val);
    }
}

// ── Test 3: walk a nonexistent OID — expect EmptyWalkResult ───────────────────

#[tokio::test]
async fn test_zz_snmp_walk_nonexistent_oid() {
    let (target, community) = match v2c_env() {
        Some(v) => v,
        None => {
            eprintln!(
                "SKIP test_snmp_walk_nonexistent_oid: \
                 set AYSNMP_TEST_TARGET and AYSNMP_TEST_COMMUNITY to run"
            );
            return;
        }
    };

    // .1.3.6.1.2.1.999 is not assigned to any standard MIB object.
    let bogus_oid = ".1.3.6.1.2.1.999";
    let cred = v2c_cred(&community);
    let result = snmp_walk(&target, &cred, bogus_oid).await;

    // Expect an error — either EmptyWalkResult (no data) or WalkFailed/JoinError
    // (oside may panic on certain malformed responses, which is an upstream bug).
    assert!(
        result.is_err(),
        "expected an error for bogus OID, got {:?}",
        result
    );
}

// ── Test 4: get_device_interface_status ───────────────────────────────────────

#[tokio::test]
async fn test_get_device_interface_status() {
    let (target, community) = match v2c_env() {
        Some(v) => v,
        None => {
            eprintln!(
                "SKIP test_get_device_interface_status: \
                 set AYSNMP_TEST_TARGET and AYSNMP_TEST_COMMUNITY to run"
            );
            return;
        }
    };

    let cred = v2c_cred(&community);
    let status = get_device_interface_status(&target, &cred, None, true)
        .await
        .expect("get_device_interface_status should succeed");

    // sys_name must be present (sysName.0 is mandatory in SNMPv2-MIB)
    assert!(
        status.system.sys_name.is_some(),
        "DeviceStatus.system.sys_name should be set"
    );
    let sys_name = status.system.sys_name.as_deref().unwrap();
    assert!(!sys_name.is_empty(), "sys_name should be non-empty");

    // There must be at least one interface
    assert!(
        !status.interfaces.is_empty(),
        "DeviceStatus.interfaces should contain at least one entry"
    );

    // Must round-trip through JSON without error
    let json = serde_json::to_string_pretty(&status)
        .expect("DeviceStatus should be serializable to JSON");
    assert!(!json.is_empty());

    eprintln!("sys_name = {:?}", sys_name);
    eprintln!("interface count = {}", status.interfaces.len());
    eprintln!("JSON length = {} bytes", json.len());
}

// ── Test 5: SNMPv3 walk ───────────────────────────────────────────────────────

/// Returns an SNMPv3 `SnmpCredential` built from the optional V3 env vars,
/// or `None` if any required V3 variable is absent.
fn v3_cred_from_env() -> Option<SnmpCredential> {
    let user = std::env::var("AYSNMP_TEST_V3_USER").ok()?;
    let auth_algo_str = std::env::var("AYSNMP_TEST_V3_AUTH_ALGO").ok()?;
    let auth_pass = std::env::var("AYSNMP_TEST_V3_AUTH_PASS").ok()?;
    let priv_algo_str = std::env::var("AYSNMP_TEST_V3_PRIV_ALGO").ok()?;
    let priv_pass = std::env::var("AYSNMP_TEST_V3_PRIV_PASS").ok()?;

    let auth_algorithm = auth_algo_str.parse::<AuthAlgorithm>().ok()?;
    let priv_algorithm = priv_algo_str.parse::<PrivAlgorithm>().ok()?;

    Some(SnmpCredential::new(SnmpVersion::V3 {
        user,
        auth_algorithm: Some(auth_algorithm),
        auth_password: Some(auth_pass),
        priv_algorithm: Some(priv_algorithm),
        priv_password: Some(priv_pass),
    }))
}

#[tokio::test]
async fn test_snmp_walk_v3() {
    let target = match std::env::var("AYSNMP_TEST_TARGET").ok() {
        Some(t) => t,
        None => {
            eprintln!(
                "SKIP test_snmp_walk_v3: set AYSNMP_TEST_TARGET to run"
            );
            return;
        }
    };

    let cred = match v3_cred_from_env() {
        Some(c) => c,
        None => {
            eprintln!(
                "SKIP test_snmp_walk_v3: set AYSNMP_TEST_V3_USER, \
                 AYSNMP_TEST_V3_AUTH_ALGO, AYSNMP_TEST_V3_AUTH_PASS, \
                 AYSNMP_TEST_V3_PRIV_ALGO, AYSNMP_TEST_V3_PRIV_PASS to run"
            );
            return;
        }
    };

    let result = snmp_walk(&target, &cred, oids::SYS_NAME)
        .await
        .expect("SNMPv3 walk for sysName should succeed");

    assert_eq!(
        result.len(),
        1,
        "SNMPv3 sysName walk should return exactly one entry"
    );

    let value = result.values().next().unwrap();
    let name_str = value
        .as_str()
        .expect("SNMPv3 sysName value should be a string (Bytes)");
    assert!(
        !name_str.is_empty(),
        "SNMPv3 sysName should be non-empty, got empty"
    );

    eprintln!("SNMPv3 sysName = {:?}", name_str);
}
