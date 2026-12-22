// SPDX-License-Identifier: MIT

use crate::{MptcpPathManagerHandle, MptcpPathManagerLimitsGetRequest};

pub struct MptcpPathManagerLimitsHandle(MptcpPathManagerHandle);

impl MptcpPathManagerLimitsHandle {
    pub fn new(handle: MptcpPathManagerHandle) -> Self {
        MptcpPathManagerLimitsHandle(handle)
    }

    /// Retrieve the multipath-TCP limits
    /// (equivalent to `ip mptcp limits show`)
    pub fn get(&mut self) -> MptcpPathManagerLimitsGetRequest {
        MptcpPathManagerLimitsGetRequest::new(self.0.clone())
    }
}
