// SPDX-License-Identifier: MIT

use std::{future::Future, sync::Arc};

use futures::{
    future::{self, Either},
    stream, Stream, StreamExt,
};
use genetlink::{GenetlinkHandle, RawGenlMessage};
use netlink_packet_core::{
    NetlinkMessage, NetlinkPayload, NLM_F_ACK, NLM_F_DUMP, NLM_F_REQUEST,
};
use netlink_packet_generic::GenlMessage;
use netlink_proto::{ConnectionHandle, NetlinkProtoError};

use crate::{
    MptcpPathManagerAddressHandle, MptcpPathManagerCmd, MptcpPathManagerError,
    MptcpPathManagerLimitsHandle, MptcpPathManagerMessage,
    MptcpPathManagerUserspacePmHandle,
};

#[derive(Clone, Debug)]
pub struct MptcpPathManagerHandle {
    handle: GenetlinkHandle,
    connection: ConnectionHandle<RawGenlMessage>,
}

impl From<ConnectionHandle<RawGenlMessage>> for MptcpPathManagerHandle {
    fn from(connection: ConnectionHandle<RawGenlMessage>) -> Self {
        Self {
            handle: GenetlinkHandle::new(connection.clone()),
            connection,
        }
    }
}

impl MptcpPathManagerHandle {
    // equivalent to `ip mptcp endpoint` command
    // Instead of using `endpoint`, we are aligning with kernel netlink name
    // `address` here.
    pub fn address(&self) -> MptcpPathManagerAddressHandle {
        MptcpPathManagerAddressHandle::new(self.clone())
    }

    // equivalent to `ip mptcp limits` command
    pub fn limits(&self) -> MptcpPathManagerLimitsHandle {
        MptcpPathManagerLimitsHandle::new(self.clone())
    }

    /// Userspace path manager operations requiring an MPTCP connection token.
    pub fn userspace_pm(&self) -> MptcpPathManagerUserspacePmHandle {
        MptcpPathManagerUserspacePmHandle::new(self.clone())
    }

    pub async fn request(
        &self,
        message: NetlinkMessage<GenlMessage<MptcpPathManagerMessage>>,
    ) -> Result<
        impl Stream<
                Item = Result<
                    NetlinkMessage<GenlMessage<MptcpPathManagerMessage>>,
                    MptcpPathManagerError,
                >,
            > + Send
            + use<>,
        MptcpPathManagerError,
    > {
        self.handle
            .request(message)
            .await
            .map(|stream| {
                stream.map(|reply| reply.map_err(MptcpPathManagerError::from))
            })
            .map_err(MptcpPathManagerError::from)
    }

    /// Send an MPTCP message without expecting a response on a request stream.
    ///
    /// The generic netlink family ID is resolved automatically when needed.
    /// Any reply from the kernel, including errors, is delivered to the
    /// unsolicited message stream returned by the connection constructor.
    pub async fn notify(
        &self,
        message: NetlinkMessage<GenlMessage<MptcpPathManagerMessage>>,
    ) -> Result<(), MptcpPathManagerError> {
        self.handle
            .notify(message)
            .await
            .map_err(MptcpPathManagerError::from)
    }

    /// Variant of [`Self::notify`] which requires an already resolved generic
    /// netlink family ID.
    pub fn send_notify(
        &self,
        message: NetlinkMessage<GenlMessage<MptcpPathManagerMessage>>,
    ) -> Result<(), MptcpPathManagerError> {
        self.handle
            .send_notify(message)
            .map_err(MptcpPathManagerError::from)
    }

    /// Resolves once the underlying connection has terminated.
    ///
    /// Yields `Ok(())` after a clean shutdown, or the terminal error that
    /// stopped the connection.
    pub fn closed(
        &self,
    ) -> impl Future<Output = Result<(), Arc<NetlinkProtoError>>>
           + Send
           // `use<>` captures no generic parameters or lifetimes, so the
           // returned future does not borrow `self`.
           + use<> {
        self.connection.closed()
    }

    /// Clear the generic netlink family ID cache.
    pub async fn clear_family_cache(&self) {
        self.handle.clear_family_cache().await;
    }

    /// Remove one family from the generic netlink family ID cache.
    ///
    /// Returns `true` if the family was cached. For the MPTCP path manager
    /// family, pass `"mptcp_pm"`.
    pub async fn invalidate_family_cache(&self, family_name: &str) -> bool {
        self.handle.invalidate_family_cache(family_name).await
    }
}

pub(crate) fn default_mptcp_request_flags(cmd: MptcpPathManagerCmd) -> u16 {
    match cmd {
        MptcpPathManagerCmd::AddressGet => NLM_F_REQUEST | NLM_F_DUMP,
        MptcpPathManagerCmd::AddressAdd
        | MptcpPathManagerCmd::AddressDel
        | MptcpPathManagerCmd::AddressFlush
        | MptcpPathManagerCmd::LimitsSet
        | MptcpPathManagerCmd::FlagsSet
        | MptcpPathManagerCmd::Announce
        | MptcpPathManagerCmd::Remove
        | MptcpPathManagerCmd::SubflowCreate
        | MptcpPathManagerCmd::SubflowDestroy => NLM_F_REQUEST | NLM_F_ACK,
        MptcpPathManagerCmd::LimitsGet
        | MptcpPathManagerCmd::Unspec
        | MptcpPathManagerCmd::Other(_) => NLM_F_REQUEST,
    }
}

fn parse_reply(
    reply: Result<
        NetlinkMessage<GenlMessage<MptcpPathManagerMessage>>,
        MptcpPathManagerError,
    >,
) -> Option<Result<MptcpPathManagerMessage, MptcpPathManagerError>> {
    match reply {
        Ok(msg) => {
            let (header, payload) = msg.into_parts();
            match payload {
                NetlinkPayload::InnerMessage(genl_msg) => {
                    Some(Ok(genl_msg.payload))
                }
                NetlinkPayload::Error(err) if err.code == 0 => None,
                NetlinkPayload::Error(err) => {
                    Some(Err(MptcpPathManagerError::NetlinkError(err)))
                }
                NetlinkPayload::Done(done)
                    if done.code.is_none_or(|code| code == 0) =>
                {
                    None
                }
                NetlinkPayload::Done(done) => {
                    Some(Err(MptcpPathManagerError::NetlinkDumpError(
                        done.code.unwrap_or(0),
                    )))
                }
                NetlinkPayload::Noop => None,
                payload => Some(Err(MptcpPathManagerError::UnexpectedMessage(
                    NetlinkMessage::new(header, payload),
                ))),
            }
        }
        Err(err) => Some(Err(err)),
    }
}

pub(crate) fn mptcp_execute(
    handle: MptcpPathManagerHandle,
    mptcp_msg: MptcpPathManagerMessage,
    nl_header_flags: u16,
) -> impl Stream<Item = Result<MptcpPathManagerMessage, MptcpPathManagerError>>
       + Send
       + Unpin {
    let mut nl_msg = NetlinkMessage::from(GenlMessage::from_payload(mptcp_msg));
    nl_msg.header.flags = nl_header_flags;

    Box::pin(
        stream::once(async move { handle.request(nl_msg).await }).flat_map(
            |result| match result {
                Ok(response) => Either::Left(
                    response
                        .filter_map(|reply| future::ready(parse_reply(reply))),
                ),
                Err(err) => {
                    Either::Right(stream::once(async move { Err(err) }))
                }
            },
        ),
    )
}

pub(crate) async fn mptcp_execute_ack(
    handle: MptcpPathManagerHandle,
    mptcp_msg: MptcpPathManagerMessage,
) -> Result<(), MptcpPathManagerError> {
    let mut stream =
        mptcp_execute(handle, mptcp_msg, NLM_F_REQUEST | NLM_F_ACK);
    while let Some(reply) = stream.next().await {
        reply?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use netlink_packet_core::{
        DoneMessage, ErrorMessage, NetlinkHeader, NetlinkPayload,
    };
    use netlink_packet_generic::GenlMessage;

    use super::*;

    type NetlinkMsg = NetlinkMessage<GenlMessage<MptcpPathManagerMessage>>;

    fn inner_reply() -> NetlinkMsg {
        NetlinkMessage::from(GenlMessage::from_payload(
            MptcpPathManagerMessage::new_limits_get(),
        ))
    }

    #[test]
    fn inner_message_is_unwrapped_to_payload() {
        let parsed = parse_reply(Ok(inner_reply()))
            .unwrap()
            .expect("inner message must not be skipped");
        assert_eq!(parsed, MptcpPathManagerMessage::new_limits_get());
    }

    #[test]
    fn successful_ack_and_done_are_skipped() {
        assert!(parse_reply(Ok(NetlinkMessage::new(
            NetlinkHeader::default(),
            NetlinkPayload::Error(ErrorMessage::default()),
        )))
        .is_none());
        assert!(parse_reply(Ok(NetlinkMessage::new(
            NetlinkHeader::default(),
            NetlinkPayload::Done(DoneMessage::default()),
        )))
        .is_none());
        assert!(parse_reply(Ok(NetlinkMessage::new(
            NetlinkHeader::default(),
            NetlinkPayload::Noop,
        )))
        .is_none());
    }

    #[test]
    fn netlink_error_is_reported() {
        let err = parse_reply(Ok(NetlinkMessage::new(
            NetlinkHeader::default(),
            NetlinkPayload::Error(ErrorMessage::new(
                -22,
                Vec::new(),
                Vec::new(),
            )),
        )))
        .unwrap()
        .unwrap_err();
        assert!(matches!(
            err,
            MptcpPathManagerError::NetlinkError(error) if error.code == -22
        ));
    }

    #[test]
    fn failed_dump_is_reported() {
        let err = parse_reply(Ok(NetlinkMessage::new(
            NetlinkHeader::default(),
            NetlinkPayload::Done(DoneMessage::new(-5)),
        )))
        .unwrap()
        .unwrap_err();
        assert!(matches!(err, MptcpPathManagerError::NetlinkDumpError(-5)));
    }

    #[test]
    fn overrun_is_unexpected_message() {
        let err = parse_reply(Ok(NetlinkMessage::new(
            NetlinkHeader::default(),
            NetlinkPayload::Overrun(Vec::new()),
        )))
        .unwrap()
        .unwrap_err();
        assert!(matches!(err, MptcpPathManagerError::UnexpectedMessage(_)));
    }

    #[test]
    fn stream_error_is_forwarded() {
        let err = parse_reply(Err(MptcpPathManagerError::Bug(
            "stream failure".to_string(),
        )))
        .unwrap()
        .unwrap_err();
        assert!(matches!(err, MptcpPathManagerError::Bug(_)));
    }

    #[test]
    fn default_request_flags_match_command_behavior() {
        assert_eq!(
            default_mptcp_request_flags(MptcpPathManagerCmd::AddressGet),
            NLM_F_REQUEST | NLM_F_DUMP
        );
        assert_eq!(
            default_mptcp_request_flags(MptcpPathManagerCmd::LimitsGet),
            NLM_F_REQUEST
        );
        assert_eq!(
            default_mptcp_request_flags(MptcpPathManagerCmd::LimitsSet),
            NLM_F_REQUEST | NLM_F_ACK
        );
    }
}
