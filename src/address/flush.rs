// SPDX-License-Identifier: MIT

use crate::{
    mptcp_execute_ack, MptcpPathManagerCmd, MptcpPathManagerError,
    MptcpPathManagerHandle, MptcpPathManagerMessage,
};

/// A request to flush all MPTCP endpoints using `MPTCP_PM_CMD_FLUSH_ADDRS`.
///
/// Equivalent to `ip mptcp endpoint flush`.
#[derive(Debug, Clone)]
#[must_use]
pub struct MptcpPathManagerAddressFlushRequest {
    handle: MptcpPathManagerHandle,
}

impl MptcpPathManagerAddressFlushRequest {
    pub(crate) fn new(handle: MptcpPathManagerHandle) -> Self {
        Self { handle }
    }

    pub(crate) fn build_message(&self) -> MptcpPathManagerMessage {
        MptcpPathManagerMessage {
            cmd: MptcpPathManagerCmd::AddressFlush,
            attributes: Vec::new(),
        }
    }

    /// Execute the request.
    pub async fn execute(self) -> Result<(), MptcpPathManagerError> {
        let message = self.build_message();
        mptcp_execute_ack(self.handle, message).await
    }
}
