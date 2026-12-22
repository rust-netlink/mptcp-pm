// SPDX-License-Identifier: MIT

use crate::{
    mptcp_execute_ack, MptcpPathManagerAttr, MptcpPathManagerCmd,
    MptcpPathManagerError, MptcpPathManagerHandle, MptcpPathManagerMessage,
};

/// A request to change MPTCP limits using `MPTCP_PM_CMD_SET_LIMITS`.
///
/// Equivalent to `ip mptcp limits set`.
#[derive(Debug, Clone)]
#[must_use]
pub struct MptcpPathManagerLimitsSetRequest {
    handle: MptcpPathManagerHandle,
    rcv_add_addrs: Option<u32>,
    subflows: Option<u32>,
}

impl MptcpPathManagerLimitsSetRequest {
    pub(crate) fn new(handle: MptcpPathManagerHandle) -> Self {
        Self {
            handle,
            rcv_add_addrs: None,
            subflows: None,
        }
    }

    /// Set the maximum number of accepted `ADD_ADDR` advertisements
    /// (`MPTCP_PM_ATTR_RCV_ADD_ADDRS`).
    pub fn rcv_add_addrs(mut self, value: u32) -> Self {
        self.rcv_add_addrs = Some(value);
        self
    }

    /// Alias of [`Self::rcv_add_addrs`] using the `ip mptcp` command name.
    pub fn add_addr_accepted(self, value: u32) -> Self {
        self.rcv_add_addrs(value)
    }

    /// Set the maximum number of additional subflows
    /// (`MPTCP_PM_ATTR_SUBFLOWS`).
    pub fn subflows(mut self, value: u32) -> Self {
        self.subflows = Some(value);
        self
    }

    pub(crate) fn build_message(&self) -> MptcpPathManagerMessage {
        build_set_limits_message(self.rcv_add_addrs, self.subflows)
    }

    /// Execute the request.
    pub async fn execute(self) -> Result<(), MptcpPathManagerError> {
        let message = self.build_message();
        mptcp_execute_ack(self.handle, message).await
    }
}

fn build_set_limits_message(
    rcv_add_addrs: Option<u32>,
    subflows: Option<u32>,
) -> MptcpPathManagerMessage {
    let mut attributes = Vec::new();
    if let Some(value) = rcv_add_addrs {
        attributes.push(MptcpPathManagerAttr::RcvAddAddrs(value));
    }
    if let Some(value) = subflows {
        attributes.push(MptcpPathManagerAttr::Subflows(value));
    }
    MptcpPathManagerMessage::from_parts(
        MptcpPathManagerCmd::LimitsSet,
        attributes,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn set_limits_builds_both_flat_attributes_in_order() {
        let message = build_set_limits_message(Some(2), Some(4));
        assert_eq!(message.cmd, MptcpPathManagerCmd::LimitsSet);
        assert_eq!(
            message.attributes,
            vec![
                MptcpPathManagerAttr::RcvAddAddrs(2),
                MptcpPathManagerAttr::Subflows(4),
            ]
        );
    }

    #[test]
    fn set_limits_allows_updating_one_limit() {
        let message = build_set_limits_message(None, Some(4));
        assert_eq!(message.attributes, vec![MptcpPathManagerAttr::Subflows(4)]);
        let message = build_set_limits_message(None, None);
        assert!(message.attributes.is_empty());
    }
}
