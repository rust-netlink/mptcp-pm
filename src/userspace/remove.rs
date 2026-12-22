// SPDX-License-Identifier: MIT

use crate::{
    mptcp_execute_ack, MptcpPathManagerAttr, MptcpPathManagerCmd,
    MptcpPathManagerError, MptcpPathManagerHandle, MptcpPathManagerMessage,
};

/// A request to announce removal of a local address using
/// `MPTCP_PM_CMD_REMOVE`.
///
/// This belongs to the userspace path manager and requires the MPTCP
/// connection token and the local address ID.
#[derive(Debug, Clone)]
#[must_use]
pub struct MptcpPathManagerRemoveRequest {
    handle: MptcpPathManagerHandle,
    token: u32,
    loc_id: Option<u8>,
}

impl MptcpPathManagerRemoveRequest {
    pub(crate) fn new(handle: MptcpPathManagerHandle, token: u32) -> Self {
        Self {
            handle,
            token,
            loc_id: None,
        }
    }

    /// Set the local address ID (`MPTCP_PM_ATTR_LOC_ID`).
    pub fn loc_id(mut self, loc_id: u8) -> Self {
        self.loc_id = Some(loc_id);
        self
    }

    /// Alias of [`Self::loc_id`].
    pub fn id(self, id: u8) -> Self {
        self.loc_id(id)
    }

    pub(crate) fn build_message(&self) -> MptcpPathManagerMessage {
        build_remove_message(self.token, self.loc_id)
    }

    /// Execute the request.
    pub async fn execute(self) -> Result<(), MptcpPathManagerError> {
        let message = self.build_message();
        mptcp_execute_ack(self.handle, message).await
    }
}

fn build_remove_message(
    token: u32,
    loc_id: Option<u8>,
) -> MptcpPathManagerMessage {
    let mut attributes = Vec::new();
    if let Some(loc_id) = loc_id {
        attributes.push(MptcpPathManagerAttr::LocId(loc_id));
    }
    attributes.push(MptcpPathManagerAttr::Token(token));
    MptcpPathManagerMessage {
        cmd: MptcpPathManagerCmd::Remove,
        attributes,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn remove_includes_loc_id_before_token() {
        let message = build_remove_message(12345, Some(7));
        assert_eq!(message.cmd, MptcpPathManagerCmd::Remove);
        assert_eq!(
            message.attributes,
            vec![
                MptcpPathManagerAttr::LocId(7),
                MptcpPathManagerAttr::Token(12345),
            ]
        );
    }

    #[test]
    fn remove_without_loc_id_still_has_token() {
        let message = build_remove_message(12345, None);
        assert_eq!(
            message.attributes,
            vec![MptcpPathManagerAttr::Token(12345)]
        );
    }
}
