// SPDX-License-Identifier: MIT

use genetlink::{GenetlinkError, RawGenlMessage};
use netlink_proto::{Connection, NetlinkUnsolicitedStream};
use netlink_sys::AsyncSocket;

use crate::MptcpPathManagerHandle;

#[cfg(any(feature = "tokio_socket", feature = "async_io_socket"))]
#[allow(clippy::type_complexity)]
pub fn new_connection() -> Result<
    (
        Connection<RawGenlMessage>,
        MptcpPathManagerHandle,
        NetlinkUnsolicitedStream<RawGenlMessage>,
    ),
    GenetlinkError,
> {
    new_connection_with_socket()
}

#[allow(clippy::type_complexity)]
pub fn new_connection_with_socket<S>() -> Result<
    (
        Connection<RawGenlMessage, S>,
        MptcpPathManagerHandle,
        NetlinkUnsolicitedStream<RawGenlMessage>,
    ),
    GenetlinkError,
>
where
    S: AsyncSocket,
{
    let (conn, handle, messages) = genetlink::new_connection_with_socket()?;
    Ok((conn, MptcpPathManagerHandle::new(handle), messages))
}
