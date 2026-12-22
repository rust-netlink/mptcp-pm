// SPDX-License-Identifier: MIT

use std::io;

use genetlink::{GenetlinkHandle, GenlMulticastGroup, RawGenlMessage};
use netlink_proto::{sys::AsyncSocket, Connection, NetlinkUnsolicitedStream};

use crate::MptcpPathManagerHandle;

const MPTCP_PM_FAMILY_NAME: &str = "mptcp_pm";
const MPTCP_PM_EVENTS_GROUP_NAME: &str = "mptcp_pm_events";

/// Multicast groups of the `mptcp_pm` generic netlink family.
///
/// The `mptcp_pm` family currently publishes one group carrying MPTCP event
/// notifications (`MPTCP_PM_EV_GRP_NAME`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum MptcpPathManagerMulticastGroup {
    /// `mptcp_pm_events` group: MPTCP connection and path-manager events.
    Events,
}

impl MptcpPathManagerMulticastGroup {
    /// The kernel multicast group name.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Events => MPTCP_PM_EVENTS_GROUP_NAME,
        }
    }
}

impl From<MptcpPathManagerMulticastGroup> for GenlMulticastGroup {
    fn from(group: MptcpPathManagerMulticastGroup) -> Self {
        Self::new(MPTCP_PM_FAMILY_NAME, group.name())
    }
}

#[cfg(any(feature = "tokio_socket", feature = "async_io_socket"))]
#[allow(clippy::type_complexity)]
pub fn new_connection() -> io::Result<(
    Connection<RawGenlMessage>,
    MptcpPathManagerHandle,
    NetlinkUnsolicitedStream<RawGenlMessage>,
)> {
    new_connection_with_socket()
}

/// Create an MPTCP connection joined to the `mptcp_pm_events` multicast group,
/// equivalent to `ip mptcp monitor`.
#[cfg(any(feature = "tokio_socket", feature = "async_io_socket"))]
#[allow(clippy::type_complexity)]
pub fn new_monitor_connection() -> io::Result<(
    Connection<RawGenlMessage>,
    MptcpPathManagerHandle,
    NetlinkUnsolicitedStream<RawGenlMessage>,
)> {
    new_monitor_connection_with_socket()
}

/// Create an MPTCP connection joined to the given multicast groups.
#[cfg(any(feature = "tokio_socket", feature = "async_io_socket"))]
#[allow(clippy::type_complexity)]
pub fn new_multicast_connection(
    groups: &[MptcpPathManagerMulticastGroup],
) -> io::Result<(
    Connection<RawGenlMessage>,
    MptcpPathManagerHandle,
    NetlinkUnsolicitedStream<RawGenlMessage>,
)> {
    new_multicast_connection_with_socket(groups)
}

#[allow(clippy::type_complexity)]
pub fn new_connection_with_socket<S>() -> io::Result<(
    Connection<RawGenlMessage, S>,
    MptcpPathManagerHandle,
    NetlinkUnsolicitedStream<RawGenlMessage>,
)>
where
    S: AsyncSocket,
{
    let (conn, handle, messages) =
        genetlink::new_connection_with_socket().map_err(io::Error::other)?;
    Ok((conn, MptcpPathManagerHandle::from(handle), messages))
}

/// Variant of [`new_monitor_connection`] which allows specifying a socket
/// type to use for async handling.
#[allow(clippy::type_complexity)]
pub fn new_monitor_connection_with_socket<S>() -> io::Result<(
    Connection<RawGenlMessage, S>,
    MptcpPathManagerHandle,
    NetlinkUnsolicitedStream<RawGenlMessage>,
)>
where
    S: AsyncSocket,
{
    new_multicast_connection_with_socket(&[
        MptcpPathManagerMulticastGroup::Events,
    ])
}

/// Variant of [`new_multicast_connection`] which allows specifying a socket
/// type to use for async handling.
#[allow(clippy::type_complexity)]
pub fn new_multicast_connection_with_socket<S>(
    groups: &[MptcpPathManagerMulticastGroup],
) -> io::Result<(
    Connection<RawGenlMessage, S>,
    MptcpPathManagerHandle,
    NetlinkUnsolicitedStream<RawGenlMessage>,
)>
where
    S: AsyncSocket,
{
    let genl_groups: Vec<GenlMulticastGroup> =
        groups.iter().copied().map(Into::into).collect();
    let group_ids = genetlink::resolve_multicast_group_ids(&genl_groups)
        .map_err(io::Error::other)?;
    let (conn, handle, messages) =
        genetlink::new_connection_with_socket_and_group_ids::<S>(&group_ids)
            .map_err(io::Error::other)?;
    Ok((conn, MptcpPathManagerHandle::from(handle), messages))
}

#[allow(clippy::type_complexity)]
pub fn from_socket<S>(
    socket: S,
) -> (
    Connection<RawGenlMessage, S>,
    MptcpPathManagerHandle,
    NetlinkUnsolicitedStream<RawGenlMessage>,
)
where
    S: AsyncSocket,
{
    let (conn, handle, messages) = netlink_proto::from_socket(socket);
    (
        conn,
        MptcpPathManagerHandle::from(GenetlinkHandle::new(handle)),
        messages,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn multicast_group_maps_to_kernel_family_and_name() {
        assert_eq!(
            MptcpPathManagerMulticastGroup::Events.name(),
            "mptcp_pm_events"
        );
        let genl_group =
            GenlMulticastGroup::from(MptcpPathManagerMulticastGroup::Events);
        assert_eq!(genl_group.family_name(), "mptcp_pm");
        assert_eq!(genl_group.group_name(), "mptcp_pm_events");
    }
}
