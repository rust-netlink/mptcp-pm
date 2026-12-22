// SPDX-License-Identifier: MIT

use futures::Stream;

use crate::{
    default_mptcp_request_flags, mptcp_execute, MptcpPathManagerError,
    MptcpPathManagerHandle, MptcpPathManagerMessage,
};

pub struct MptcpPathManagerAddressGetRequest {
    handle: MptcpPathManagerHandle,
}

impl MptcpPathManagerAddressGetRequest {
    pub(crate) fn new(handle: MptcpPathManagerHandle) -> Self {
        MptcpPathManagerAddressGetRequest { handle }
    }

    pub fn execute(
        self,
    ) -> impl Stream<Item = Result<MptcpPathManagerMessage, MptcpPathManagerError>>
           + Send
           + Unpin {
        let MptcpPathManagerAddressGetRequest { handle } = self;

        let mptcp_msg = MptcpPathManagerMessage::new_address_get();
        let flags = default_mptcp_request_flags(mptcp_msg.cmd);
        mptcp_execute(handle, mptcp_msg, flags)
    }
}
