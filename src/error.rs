// SPDX-License-Identifier: MIT

use std::fmt;

use genetlink::GenetlinkError;
use netlink_packet_core::{ErrorMessage, NetlinkMessage};
use netlink_packet_generic::GenlMessage;

use crate::MptcpPathManagerMessage;

#[derive(Debug)]
#[non_exhaustive]
pub enum MptcpPathManagerError {
    UnexpectedMessage(NetlinkMessage<GenlMessage<MptcpPathManagerMessage>>),

    NetlinkError(ErrorMessage),

    Genetlink(GenetlinkError),

    NetlinkDumpError(i32),

    Bug(String),
}

impl fmt::Display for MptcpPathManagerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnexpectedMessage(msg) => {
                write!(f, "Received an unexpected message {msg:?}")
            }
            Self::NetlinkError(err) => {
                write!(f, "Received a netlink error message {err}")
            }
            Self::Genetlink(err) => {
                write!(f, "Netlink request failed: {err}")
            }
            Self::NetlinkDumpError(code) => {
                write!(f, "Netlink dump failed with code {code}")
            }
            Self::Bug(err) => {
                write!(f, "A bug in this crate: {err}")
            }
        }
    }
}

impl std::error::Error for MptcpPathManagerError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::NetlinkError(err) => Some(err),
            Self::Genetlink(err) => Some(err),
            _ => None,
        }
    }
}

impl From<GenetlinkError> for MptcpPathManagerError {
    fn from(err: GenetlinkError) -> Self {
        Self::Genetlink(err)
    }
}

#[cfg(test)]
mod tests {
    use netlink_packet_core::ErrorMessage;

    use super::MptcpPathManagerError;

    #[test]
    fn source_exposes_netlink_error() {
        let error = MptcpPathManagerError::NetlinkError(ErrorMessage::new(
            -22,
            Vec::new(),
            Vec::new(),
        ));

        assert!(std::error::Error::source(&error).is_some());
    }

    #[test]
    fn source_exposes_genetlink_error() {
        let error = MptcpPathManagerError::from(
            genetlink::GenetlinkError::NetlinkError(ErrorMessage::new(
                -22,
                Vec::new(),
                Vec::new(),
            )),
        );

        assert!(std::error::Error::source(&error).is_some());
    }

    #[test]
    fn display_messages() {
        assert_eq!(
            MptcpPathManagerError::NetlinkDumpError(-5).to_string(),
            "Netlink dump failed with code -5"
        );
        assert_eq!(
            MptcpPathManagerError::Bug("oops".to_string()).to_string(),
            "A bug in this crate: oops"
        );
    }
}
