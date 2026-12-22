// SPDX-License-Identifier: MIT

pub use genetlink;
pub use netlink_packet_core as packet_core;
pub use netlink_packet_generic as packet_generic;
pub use netlink_proto as proto;
pub use netlink_proto::sys;

mod address;
mod connection;
mod error;
mod handle;
mod limits;
mod macros;
mod message;
#[cfg(test)]
mod tests;

pub use address::{
    MptcpAddressFamily, MptcpPathManagerAddressAttr,
    MptcpPathManagerAddressFlags, MptcpPathManagerAddressGetRequest,
    MptcpPathManagerAddressHandle,
};
#[cfg(any(feature = "tokio_socket", feature = "async_io_socket"))]
pub use connection::new_connection;
pub use connection::{from_socket, new_connection_with_socket};
pub use error::MptcpPathManagerError;
pub use handle::MptcpPathManagerHandle;
pub use limits::{
    MptcpPathManagerLimitsAttr, MptcpPathManagerLimitsGetRequest,
    MptcpPathManagerLimitsHandle,
};
pub use message::{
    MptcpPathManagerAttr, MptcpPathManagerCmd, MptcpPathManagerMessage,
};

pub(crate) use handle::mptcp_execute;
