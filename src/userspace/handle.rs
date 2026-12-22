// SPDX-License-Identifier: MIT

use crate::{
    MptcpPathManagerAnnounceRequest, MptcpPathManagerHandle,
    MptcpPathManagerRemoveRequest, MptcpPathManagerSubflowCreateRequest,
    MptcpPathManagerSubflowDestroyRequest,
};

/// Handle for MPTCP operations which require the userspace path manager and
/// an MPTCP connection token.
#[derive(Debug, Clone)]
pub struct MptcpPathManagerUserspacePmHandle(MptcpPathManagerHandle);

impl MptcpPathManagerUserspacePmHandle {
    pub fn new(handle: MptcpPathManagerHandle) -> Self {
        MptcpPathManagerUserspacePmHandle(handle)
    }

    /// Announce a local address for the MPTCP connection with `token`
    /// (`MPTCP_PM_CMD_ANNOUNCE`).
    pub fn announce(&self, token: u32) -> MptcpPathManagerAnnounceRequest {
        MptcpPathManagerAnnounceRequest::new(self.0.clone(), token)
    }

    /// Announce removal of a local address for the MPTCP connection with
    /// `token` (`MPTCP_PM_CMD_REMOVE`).
    pub fn remove(&self, token: u32) -> MptcpPathManagerRemoveRequest {
        MptcpPathManagerRemoveRequest::new(self.0.clone(), token)
    }

    /// Create a subflow for the MPTCP connection with `token`
    /// (`MPTCP_PM_CMD_SUBFLOW_CREATE`).
    pub fn subflow_create(
        &self,
        token: u32,
    ) -> MptcpPathManagerSubflowCreateRequest {
        MptcpPathManagerSubflowCreateRequest::new(self.0.clone(), token)
    }

    /// Destroy a subflow of the MPTCP connection with `token`
    /// (`MPTCP_PM_CMD_SUBFLOW_DESTROY`).
    pub fn subflow_destroy(
        &self,
        token: u32,
    ) -> MptcpPathManagerSubflowDestroyRequest {
        MptcpPathManagerSubflowDestroyRequest::new(self.0.clone(), token)
    }
}
