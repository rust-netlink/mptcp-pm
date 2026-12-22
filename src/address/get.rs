// SPDX-License-Identifier: MIT

use futures::Stream;
use netlink_packet_core::{NLM_F_DUMP, NLM_F_REQUEST};

use crate::{
    mptcp_execute, MptcpPathManagerAddressAttr, MptcpPathManagerAttr,
    MptcpPathManagerCmd, MptcpPathManagerError, MptcpPathManagerHandle,
    MptcpPathManagerMessage,
};

/// A request to query MPTCP endpoints using `MPTCP_PM_CMD_GET_ADDR`.
///
/// Without filters this dumps all endpoints (`NLM_F_DUMP`). Setting
/// [`Self::id`] performs a single-endpoint lookup instead. Setting
/// [`Self::token`] selects the userspace path manager for an MPTCP
/// connection.
#[derive(Debug, Clone)]
#[must_use]
pub struct MptcpPathManagerAddressGetRequest {
    handle: MptcpPathManagerHandle,
    id: Option<u8>,
    token: Option<u32>,
}

impl MptcpPathManagerAddressGetRequest {
    pub(crate) fn new(handle: MptcpPathManagerHandle) -> Self {
        MptcpPathManagerAddressGetRequest {
            handle,
            id: None,
            token: None,
        }
    }

    /// Select the endpoint ID (`MPTCP_PM_ADDR_ATTR_ID`).
    ///
    /// This turns the request into a single-endpoint lookup without
    /// `NLM_F_DUMP`.
    pub fn id(mut self, id: u8) -> Self {
        self.id = Some(id);
        self
    }

    /// Alias of [`Self::id`].
    pub fn match_id(self, id: u8) -> Self {
        self.id(id)
    }

    /// Select the MPTCP connection token (`MPTCP_PM_ATTR_TOKEN`) for the
    /// userspace path manager.
    pub fn token(mut self, token: u32) -> Self {
        self.token = Some(token);
        self
    }

    /// Alias of [`Self::token`].
    pub fn match_token(self, token: u32) -> Self {
        self.token(token)
    }

    pub(crate) fn build_message(&self) -> (MptcpPathManagerMessage, u16) {
        build_get_message(self.id, self.token)
    }

    /// Execute the request and return the matching MPTCP messages.
    pub fn execute(
        self,
    ) -> impl Stream<Item = Result<MptcpPathManagerMessage, MptcpPathManagerError>>
           + Send
           + Unpin {
        let (mptcp_msg, flags) = self.build_message();
        let handle = self.handle;
        mptcp_execute(handle, mptcp_msg, flags)
    }
}

fn build_get_message(
    id: Option<u8>,
    token: Option<u32>,
) -> (MptcpPathManagerMessage, u16) {
    let mut attributes = Vec::new();
    let flags = if let Some(id) = id {
        attributes.push(MptcpPathManagerAttr::Address(vec![
            MptcpPathManagerAddressAttr::Id(id),
        ]));
        NLM_F_REQUEST
    } else {
        NLM_F_REQUEST | NLM_F_DUMP
    };
    if let Some(token) = token {
        attributes.push(MptcpPathManagerAttr::Token(token));
    }
    (
        MptcpPathManagerMessage::from_parts(
            MptcpPathManagerCmd::AddressGet,
            attributes,
        ),
        flags,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_get_is_a_dump_without_attributes() {
        let (message, flags) = build_get_message(None, None);
        assert_eq!(message.cmd, MptcpPathManagerCmd::AddressGet);
        assert!(message.attributes.is_empty());
        assert_eq!(flags, NLM_F_REQUEST | NLM_F_DUMP);
    }

    #[test]
    fn id_filter_performs_single_lookup() {
        let (message, flags) = build_get_message(Some(3), None);
        assert_eq!(flags, NLM_F_REQUEST);
        assert_eq!(flags & NLM_F_DUMP, 0);
        assert_eq!(
            message.attributes,
            vec![MptcpPathManagerAttr::Address(vec![
                MptcpPathManagerAddressAttr::Id(3),
            ])]
        );
    }

    #[test]
    fn token_filter_keeps_dump_and_adds_token() {
        let (message, flags) = build_get_message(None, Some(12345));
        assert_eq!(flags, NLM_F_REQUEST | NLM_F_DUMP);
        assert_eq!(
            message.attributes,
            vec![MptcpPathManagerAttr::Token(12345)]
        );
    }

    #[test]
    fn id_and_token_combine_for_userspace_lookup() {
        let (message, flags) = build_get_message(Some(1), Some(12345));
        assert_eq!(flags, NLM_F_REQUEST);
        assert_eq!(
            message.attributes,
            vec![
                MptcpPathManagerAttr::Address(vec![
                    MptcpPathManagerAddressAttr::Id(1),
                ]),
                MptcpPathManagerAttr::Token(12345),
            ]
        );
    }
}
