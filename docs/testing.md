# Integration Testing

The integration tests in `tests/integration.rs` require a real SNMP-speaking
device.  They skip themselves automatically when the required environment
variables are absent, so a plain `cargo test` run is never blocked.

---

## Environment variables

### Required (SNMPv2c)

| Variable                 | Description                              | Example          |
|--------------------------|------------------------------------------|------------------|
| `AYSNMP_TEST_TARGET`     | IP address of the test device            | `192.168.1.1`    |
| `AYSNMP_TEST_COMMUNITY`  | SNMPv2c read-only community string       | `public`         |

### Optional (SNMPv3)

All five must be set together or the SNMPv3 test is skipped.

| Variable                   | Description                          | Example        |
|----------------------------|--------------------------------------|----------------|
| `AYSNMP_TEST_V3_USER`      | SNMPv3 username                      | `v3user`       |
| `AYSNMP_TEST_V3_AUTH_ALGO` | Auth algorithm (`SHA`, `MD5`, …)     | `SHA`          |
| `AYSNMP_TEST_V3_AUTH_PASS` | Auth passphrase                      | `AuthPass123`  |
| `AYSNMP_TEST_V3_PRIV_ALGO` | Priv algorithm (`AES`, `DES`, …)     | `AES`          |
| `AYSNMP_TEST_V3_PRIV_PASS` | Priv passphrase                      | `PrivPass123`  |

---

## Example Cisco IOS device configuration

```
! SNMPv2c — read-only community
snmp-server community public RO

! SNMPv3 — authentication + privacy (authPriv security level)
snmp-server group v3group v3 priv
snmp-server user v3user v3group v3 auth sha AuthPass123 priv aes 128 PrivPass123
```

---

## Running the integration tests

```sh
# SNMPv2c only
AYSNMP_TEST_TARGET=192.168.1.1 AYSNMP_TEST_COMMUNITY=public \
    cargo test --test integration

# SNMPv2c + SNMPv3
AYSNMP_TEST_TARGET=192.168.1.1 \
AYSNMP_TEST_COMMUNITY=public \
AYSNMP_TEST_V3_USER=v3user \
AYSNMP_TEST_V3_AUTH_ALGO=SHA \
AYSNMP_TEST_V3_AUTH_PASS=AuthPass123 \
AYSNMP_TEST_V3_PRIV_ALGO=AES \
AYSNMP_TEST_V3_PRIV_PASS=PrivPass123 \
    cargo test --test integration

# Run with output visible (useful to see the skip/value messages)
AYSNMP_TEST_TARGET=192.168.1.1 AYSNMP_TEST_COMMUNITY=public \
    cargo test --test integration -- --nocapture
```

---

## Tests

| Test name                            | What it verifies                                                              |
|--------------------------------------|-------------------------------------------------------------------------------|
| `test_snmp_walk_sysname`             | Walk `sysName` → exactly one result, non-empty string value                  |
| `test_snmp_walk_interfaces`          | Walk `ifDescr` → more than one result                                         |
| `test_snmp_walk_nonexistent_oid`     | Walk `.1.3.6.1.2.1.999` → `AysnmpError::EmptyWalkResult`                    |
| `test_get_device_interface_status`   | Full device poll → `sys_name` set, at least one interface, JSON-serializable |
| `test_snmp_walk_v3`                  | Walk `sysName` with SNMPv3 authPriv → exactly one non-empty result           |
