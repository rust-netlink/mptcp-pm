// SPDX-License-Identifier: MIT

use crate::{
    MptcpPathManagerHandle, MptcpPathManagerLimitsGetRequest,
    MptcpPathManagerLimitsSetRequest,
};

#[derive(Debug, Clone)]
pub struct MptcpPathManagerLimitsHandle(MptcpPathManagerHandle);

impl MptcpPathManagerLimitsHandle {
    pub fn new(handle: MptcpPathManagerHandle) -> Self {
        MptcpPathManagerLimitsHandle(handle)
    }

    /// Retrieve the multipath-TCP limits
    /// (equivalent to `ip mptcp limits show`)
    pub fn get(&self) -> MptcpPathManagerLimitsGetRequest {
        MptcpPathManagerLimitsGetRequest::new(self.0.clone())
    }

    /// Change the multipath-TCP limits
    /// (equivalent to `ip mptcp limits set`)
    pub fn set(&self) -> MptcpPathManagerLimitsSetRequest {
        MptcpPathManagerLimitsSetRequest::new(self.0.clone())
    }
}
