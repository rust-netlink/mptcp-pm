// SPDX-License-Identifier: MIT

use std::io;

use genetlink::{GenetlinkHandle, RawGenlMessage};
use netlink_proto::{sys::AsyncSocket, Connection, NetlinkUnsolicitedStream};

use crate::MptcpPathManagerHandle;

#[cfg(any(feature = "tokio_socket", feature = "async_io_socket"))]
#[allow(clippy::type_complexity)]
pub fn new_connection() -> io::Result<(
    Connection<RawGenlMessage>,
    MptcpPathManagerHandle,
    NetlinkUnsolicitedStream<RawGenlMessage>,
)> {
    new_connection_with_socket()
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
