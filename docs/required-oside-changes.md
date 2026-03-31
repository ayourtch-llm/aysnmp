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
