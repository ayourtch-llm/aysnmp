#[derive(Debug, thiserror::Error)]
pub enum AysnmpError {
    #[error("SNMP walk failed for {target}: {message}")]
    WalkFailed { target: String, message: String },

    #[error("No results from walk on {target} OID {oid}")]
    EmptyWalkResult { target: String, oid: String },

    #[error("Session creation failed: {0}")]
    SessionError(String),

    #[error("Device unreachable: {0}")]
    DeviceUnreachable(String),

    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),

    #[error("Task join error: {0}")]
    JoinError(#[from] tokio::task::JoinError),

    #[error("Parse error: {0}")]
    ParseError(String),

    #[error("Invalid OID: {0}")]
    InvalidOid(String),

    #[error("Unsupported SNMP value type: {0}")]
    UnsupportedValue(String),

    #[error("Serialization error: {0}")]
    SerializationError(String),
}

pub type Result<T> = std::result::Result<T, AysnmpError>;

#[cfg(test)]
mod tests {
    use super::*;
    use std::io;

    #[test]
    fn test_walk_failed_display() {
        let err = AysnmpError::WalkFailed {
            target: "192.168.1.1".to_string(),
            message: "timeout".to_string(),
        };
        assert_eq!(
            err.to_string(),
            "SNMP walk failed for 192.168.1.1: timeout"
        );
    }

    #[test]
    fn test_empty_walk_result_display() {
        let err = AysnmpError::EmptyWalkResult {
            target: "10.0.0.1".to_string(),
            oid: ".1.3.6.1.2.1.1.5".to_string(),
        };
        assert_eq!(
            err.to_string(),
            "No results from walk on 10.0.0.1 OID .1.3.6.1.2.1.1.5"
        );
    }

    #[test]
    fn test_session_error_display() {
        let err = AysnmpError::SessionError("could not bind UDP socket".to_string());
        assert_eq!(err.to_string(), "Session creation failed: could not bind UDP socket");
    }

    #[test]
    fn test_device_unreachable_display() {
        let err = AysnmpError::DeviceUnreachable("172.16.0.1".to_string());
        assert_eq!(err.to_string(), "Device unreachable: 172.16.0.1");
    }

    #[test]
    fn test_io_error_display() {
        let io_err = io::Error::new(io::ErrorKind::NotFound, "file not found");
        let err = AysnmpError::Io(io_err);
        assert!(err.to_string().starts_with("IO error:"));
    }

    #[test]
    fn test_parse_error_display() {
        let err = AysnmpError::ParseError("unexpected token".to_string());
        assert_eq!(err.to_string(), "Parse error: unexpected token");
    }

    #[test]
    fn test_invalid_oid_display() {
        let err = AysnmpError::InvalidOid("not.an.oid".to_string());
        assert_eq!(err.to_string(), "Invalid OID: not.an.oid");
    }

    #[test]
    fn test_unsupported_value_display() {
        let err = AysnmpError::UnsupportedValue("Unknown(42)".to_string());
        assert_eq!(err.to_string(), "Unsupported SNMP value type: Unknown(42)");
    }

    #[test]
    fn test_serialization_error_display() {
        let err = AysnmpError::SerializationError("missing field".to_string());
        assert_eq!(err.to_string(), "Serialization error: missing field");
    }

    #[test]
    fn test_from_io_error() {
        let io_err = io::Error::new(io::ErrorKind::PermissionDenied, "denied");
        let err: AysnmpError = io_err.into();
        assert!(matches!(err, AysnmpError::Io(_)));
        assert!(err.to_string().starts_with("IO error:"));
    }

    #[test]
    fn test_result_ok() {
        let r: Result<i32> = Ok(42);
        assert_eq!(r.unwrap(), 42);
    }

    #[test]
    fn test_result_err() {
        let r: Result<i32> = Err(AysnmpError::DeviceUnreachable("1.2.3.4".to_string()));
        assert!(r.is_err());
    }
}
