// SPDX-License-Identifier: MIT

use thiserror::Error;

use genetlink::GenetlinkError;
use netlink_packet_core::{ErrorMessage, NetlinkMessage};
use netlink_packet_generic::GenlMessage;

use crate::MptcpPathManagerMessage;

#[derive(Debug, Error)]
#[non_exhaustive]
pub enum MptcpPathManagerError {
    #[error("Received an unexpected message {0:?}")]
    UnexpectedMessage(NetlinkMessage<GenlMessage<MptcpPathManagerMessage>>),

    #[error("Received a netlink error message {0}")]
    NetlinkError(#[source] ErrorMessage),

    #[error("Netlink request failed: {0}")]
    Genetlink(#[from] GenetlinkError),

    #[error("Netlink dump failed with code {0}")]
    NetlinkDumpError(i32),

    #[error("A bug in this crate: {0}")]
    Bug(String),
}
