# Required Changes in oside

All required changes have been applied.

## 1. ~~Replace `println!` with `tracing` in `OsideSnmpSession::walk()`~~ RESOLVED

Already fixed — oside now uses `tracing` macros (`debug!`, `trace!`, etc.)
throughout `oside_snmp_session.rs`. No `println!` calls remain.

## 2. ~~Support IPv6 targets in `OsideSnmpSession::new()`~~ RESOLVED

Fixed — oside now detects the target address family and binds accordingly.
