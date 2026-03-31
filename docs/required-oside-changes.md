# Required Changes in oside

Changes needed in the `oside` crate to support aysnmp cleanly.

## 1. Replace `println!` with `tracing` in `OsideSnmpSession::walk()`

**File:** `src/oside_snmp_session.rs`

The `walk()` method contains `println!` calls (e.g., "Walking from OID: ...",
"Walk completed. Total results: ...") that print directly to stdout. In
aysnmp's bulk mode (polling hundreds of devices), this pollutes stdout and
corrupts structured JSON output.

**Fix:** Replace `println!` with `debug!()` or `trace!()` tracing macros.
This requires adding `tracing` as a dependency to oside (if not already
present) and importing the macros.

## 2. Support IPv6 targets in `OsideSnmpSession::new()`

**File:** `src/oside_snmp_session.rs`

`OsideSnmpSession::new()` hardcodes `UdpSocket::bind("0.0.0.0:0")`, which
creates an IPv4-only socket. Connecting to an IPv6 target address will fail.

**Fix:** Detect the target address family and bind accordingly:
- IPv4 target → bind to `0.0.0.0:0`
- IPv6 target → bind to `[::]:0`

Alternatively, bind to `[::]:0` (dual-stack) on platforms that support it.

This change is required for aysnmp's IPv6 support (the `--ip-policy`
prefer-v6, v6-only modes). Until this is fixed, aysnmp should default to
`--ip-policy v4-only` or `--ip-policy prefer-v4`.
