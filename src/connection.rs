// SPDX-License-Identifier: MIT

use std::io;

use genetlink::{GenlMulticastGroup, RawGenlMessage};
use netlink_proto::{
    sys::{AsyncSocket, SocketAddr},
    Connection, NetlinkUnsolicitedStream,
};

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
    let (conn, connection, messages) =
        netlink_proto::new_connection_with_socket::<RawGenlMessage, S>(
            libc::NETLINK_GENERIC,
        )
        .map_err(io::Error::other)?;
    Ok((conn, MptcpPathManagerHandle::from(connection), messages))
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
    let (conn, connection, messages) =
        netlink_proto::new_connection_with_socket::<RawGenlMessage, S>(
            libc::NETLINK_GENERIC,
        )
        .map_err(io::Error::other)?;
    if !group_ids.is_empty() {
        let socket = conn.socket_ref().socket_ref();
        socket
            .bind(&SocketAddr::new(0, 0))
            .map_err(io::Error::other)?;
        for group_id in group_ids {
            socket.add_membership(group_id).map_err(io::Error::other)?;
        }
    }
    Ok((conn, MptcpPathManagerHandle::from(connection), messages))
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
    let (conn, connection, messages) = netlink_proto::from_socket(socket);
    (conn, MptcpPathManagerHandle::from(connection), messages)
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

#[cfg(all(test, feature = "tokio_socket"))]
mod lifecycle_tests {
    use std::time::Duration;

    use futures::{StreamExt, TryStreamExt};
    use netlink_packet_core::{NetlinkMessage, NetlinkPayload, NLM_F_REQUEST};
    use netlink_packet_generic::GenlMessage;

    use super::*;
    use crate::{MptcpPathManagerCmd, MptcpPathManagerMessage};

    #[tokio::test]
    async fn dropping_connection_closes_handle() {
        let (connection, handle, _messages) = new_connection().unwrap();
        drop(connection);
        let error = handle.closed().await.unwrap_err();
        assert!(matches!(
            error.as_ref(),
            netlink_proto::NetlinkProtoError::ConnectionClosed
        ));
    }

    #[tokio::test]
    async fn notify_sends_request_and_reply_uses_unsolicited_stream() {
        let (connection, handle, mut messages) = new_connection().unwrap();
        tokio::spawn(connection);

        let mut request = NetlinkMessage::from(GenlMessage::from_payload(
            MptcpPathManagerMessage::new_limits_get(),
        ));
        request.header.flags = NLM_F_REQUEST;
        handle.notify(request).await.unwrap();

        let (message, _) =
            tokio::time::timeout(Duration::from_secs(2), messages.next())
                .await
                .unwrap()
                .unwrap()
                .unwrap();
        let NetlinkPayload::InnerMessage(raw) = message.payload else {
            panic!("unexpected netlink payload: {:?}", message.payload);
        };
        let reply = raw
            .parse_into_genlmsg::<MptcpPathManagerMessage>()
            .unwrap()
            .payload;
        assert_eq!(reply.cmd, MptcpPathManagerCmd::LimitsGet);
    }

    #[tokio::test]
    async fn family_cache_can_be_invalidated_and_cleared() {
        let (connection, handle, _messages) = new_connection().unwrap();
        tokio::spawn(connection);

        let _: Vec<_> =
            handle.limits().get().execute().try_collect().await.unwrap();
        assert!(handle.invalidate_family_cache("mptcp_pm").await);
        assert!(!handle.invalidate_family_cache("mptcp_pm").await);

        let _: Vec<_> =
            handle.limits().get().execute().try_collect().await.unwrap();
        handle.clear_family_cache().await;
        assert!(!handle.invalidate_family_cache("mptcp_pm").await);
    }

    #[test]
    fn send_notify_rejects_unresolved_family_id() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .build()
            .unwrap();
        rt.block_on(async {
            let (connection, handle, _messages) = new_connection().unwrap();
            let request = NetlinkMessage::from(GenlMessage::from_payload(
                MptcpPathManagerMessage::new_limits_get(),
            ));
            assert!(matches!(
                handle.send_notify(request),
                Err(crate::MptcpPathManagerError::Genetlink(_))
            ));
            drop(connection);
        });
    }
}
