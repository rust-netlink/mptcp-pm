// SPDX-License-Identifier: MIT

pub use genetlink;
pub use netlink_packet_core as packet_core;
pub use netlink_packet_generic as packet_generic;
pub use netlink_proto as proto;
pub use netlink_proto::sys;

mod address;
mod connection;
mod error;
mod event;
mod handle;
mod limits;
mod macros;
mod message;
#[cfg(test)]
mod tests;
mod userspace;

pub use address::{
    MptcpAddressFamily, MptcpPathManagerAddressAddRequest,
    MptcpPathManagerAddressAttr, MptcpPathManagerAddressDelRequest,
    MptcpPathManagerAddressDeleteRequest, MptcpPathManagerAddressFlags,
    MptcpPathManagerAddressFlushRequest, MptcpPathManagerAddressGetRequest,
    MptcpPathManagerAddressHandle, MptcpPathManagerAddressSetFlagsRequest,
};
pub use connection::{
    from_socket, new_connection_with_socket,
    new_monitor_connection_with_socket, new_multicast_connection_with_socket,
    MptcpPathManagerMulticastGroup,
};
#[cfg(any(feature = "tokio_socket", feature = "async_io_socket"))]
pub use connection::{
    new_connection, new_monitor_connection, new_multicast_connection,
};
pub use error::MptcpPathManagerError;
pub use event::{
    MptcpPathManagerEvent, MptcpPathManagerEventAttr,
    MptcpPathManagerEventFlags, MptcpPathManagerEventType, MptcpResetReason,
};
pub use handle::MptcpPathManagerHandle;
pub use limits::{
    MptcpPathManagerLimitsGetRequest, MptcpPathManagerLimitsHandle,
    MptcpPathManagerLimitsSetRequest,
};
pub use message::{
    MptcpPathManagerAttr, MptcpPathManagerCmd, MptcpPathManagerMessage,
};
pub use userspace::{
    MptcpPathManagerAnnounceRequest, MptcpPathManagerRemoveRequest,
    MptcpPathManagerSubflowCreateRequest,
    MptcpPathManagerSubflowDestroyRequest, MptcpPathManagerUserspacePmHandle,
};

pub(crate) use handle::{
    default_mptcp_request_flags, mptcp_execute, mptcp_execute_ack,
};
