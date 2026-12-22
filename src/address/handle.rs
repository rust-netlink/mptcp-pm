// SPDX-License-Identifier: MIT

use crate::{
    MptcpPathManagerAddressAddRequest, MptcpPathManagerAddressDelRequest,
    MptcpPathManagerAddressFlushRequest, MptcpPathManagerAddressGetRequest,
    MptcpPathManagerAddressSetFlagsRequest, MptcpPathManagerHandle,
};

#[derive(Debug, Clone)]
pub struct MptcpPathManagerAddressHandle(MptcpPathManagerHandle);

impl MptcpPathManagerAddressHandle {
    pub fn new(handle: MptcpPathManagerHandle) -> Self {
        MptcpPathManagerAddressHandle(handle)
    }

    /// Retrieve the multipath-TCP addresses
    /// (equivalent to `ip mptcp endpoint show`).
    ///
    /// Filter by endpoint ID or userspace PM token with
    /// [`MptcpPathManagerAddressGetRequest::id`] and
    /// [`MptcpPathManagerAddressGetRequest::token`].
    pub fn get(&self) -> MptcpPathManagerAddressGetRequest {
        MptcpPathManagerAddressGetRequest::new(self.0.clone())
    }

    /// Add a multipath-TCP endpoint
    /// (equivalent to `ip mptcp endpoint add`).
    pub fn add(&self) -> MptcpPathManagerAddressAddRequest {
        MptcpPathManagerAddressAddRequest::new(self.0.clone())
    }

    /// Delete a multipath-TCP endpoint
    /// (equivalent to `ip mptcp endpoint delete`).
    pub fn del(&self) -> MptcpPathManagerAddressDelRequest {
        MptcpPathManagerAddressDelRequest::new(self.0.clone())
    }

    /// Alias of [`Self::del`].
    pub fn delete(&self) -> MptcpPathManagerAddressDelRequest {
        self.del()
    }

    /// Flush all multipath-TCP endpoints
    /// (equivalent to `ip mptcp endpoint flush`).
    pub fn flush(&self) -> MptcpPathManagerAddressFlushRequest {
        MptcpPathManagerAddressFlushRequest::new(self.0.clone())
    }

    /// Change endpoint flags
    /// (equivalent to `ip mptcp endpoint change`).
    pub fn set_flags(&self) -> MptcpPathManagerAddressSetFlagsRequest {
        MptcpPathManagerAddressSetFlagsRequest::new(self.0.clone())
    }
}
