// SPDX-License-Identifier: MIT

use futures::Stream;

use crate::{
    default_mptcp_request_flags, mptcp_execute, MptcpPathManagerError,
    MptcpPathManagerHandle, MptcpPathManagerMessage,
};

pub struct MptcpPathManagerLimitsGetRequest {
    handle: MptcpPathManagerHandle,
}

impl MptcpPathManagerLimitsGetRequest {
    pub(crate) fn new(handle: MptcpPathManagerHandle) -> Self {
        MptcpPathManagerLimitsGetRequest { handle }
    }

    pub fn execute(
        self,
    ) -> impl Stream<Item = Result<MptcpPathManagerMessage, MptcpPathManagerError>>
           + Send
           + Unpin {
        let MptcpPathManagerLimitsGetRequest { handle } = self;

        let mptcp_msg = MptcpPathManagerMessage::new_limits_get();
        let flags = default_mptcp_request_flags(mptcp_msg.cmd);
        mptcp_execute(handle, mptcp_msg, flags)
    }
}
