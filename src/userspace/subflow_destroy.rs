// SPDX-License-Identifier: MIT

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::{
    address::AddressAttrs, mptcp_execute_ack, MptcpAddressFamily,
    MptcpPathManagerAddressAttr, MptcpPathManagerAddressFlags,
    MptcpPathManagerCmd, MptcpPathManagerError, MptcpPathManagerHandle,
    MptcpPathManagerMessage,
};

use super::build_subflow_message;

/// A request to destroy an existing subflow using
/// `MPTCP_PM_CMD_SUBFLOW_DESTROY`.
///
/// This belongs to the userspace path manager and requires the MPTCP
/// connection token, the local address and port, and the remote address
/// and port.
#[derive(Debug, Clone)]
#[must_use]
pub struct MptcpPathManagerSubflowDestroyRequest {
    handle: MptcpPathManagerHandle,
    token: u32,
    local: AddressAttrs,
    remote: AddressAttrs,
}

impl MptcpPathManagerSubflowDestroyRequest {
    pub(crate) fn new(handle: MptcpPathManagerHandle, token: u32) -> Self {
        Self {
            handle,
            token,
            local: AddressAttrs::new(),
            remote: AddressAttrs::new(),
        }
    }

    /// Set the local endpoint ID (`MPTCP_PM_ADDR_ATTR_ID`).
    pub fn local_id(mut self, id: u8) -> Self {
        self.local.set_id(id);
        self
    }

    /// Set the local address family (`MPTCP_PM_ADDR_ATTR_FAMILY`).
    pub fn local_family(mut self, family: MptcpAddressFamily) -> Self {
        self.local.set_family(family);
        self
    }

    /// Set the local address and its address family.
    pub fn local_address(mut self, address: impl Into<IpAddr>) -> Self {
        self.local.set_address(address.into());
        self
    }

    /// Set an IPv4 local address and `AF_INET`.
    pub fn local_addr4(mut self, address: Ipv4Addr) -> Self {
        self.local.set_addr4(address);
        self
    }

    /// Set an IPv6 local address and `AF_INET6`.
    pub fn local_addr6(mut self, address: Ipv6Addr) -> Self {
        self.local.set_addr6(address);
        self
    }

    /// Set the local port (`MPTCP_PM_ADDR_ATTR_PORT`).
    pub fn local_port(mut self, port: u16) -> Self {
        self.local.set_port(port);
        self
    }

    /// Set the local endpoint flags (`MPTCP_PM_ADDR_ATTR_FLAGS`).
    pub fn local_flags(mut self, flags: MptcpPathManagerAddressFlags) -> Self {
        self.local.set_flags(flags);
        self
    }

    /// Set the local interface index (`MPTCP_PM_ADDR_ATTR_IF_IDX`).
    pub fn local_ifindex(mut self, ifindex: i32) -> Self {
        self.local.set_ifindex(ifindex);
        self
    }

    /// Append an arbitrary nested local address attribute.
    pub fn local_attribute(
        mut self,
        attr: MptcpPathManagerAddressAttr,
    ) -> Self {
        self.local.push_attribute(attr);
        self
    }

    /// Set the remote endpoint ID (`MPTCP_PM_ADDR_ATTR_ID`).
    pub fn remote_id(mut self, id: u8) -> Self {
        self.remote.set_id(id);
        self
    }

    /// Set the remote address family (`MPTCP_PM_ADDR_ATTR_FAMILY`).
    pub fn remote_family(mut self, family: MptcpAddressFamily) -> Self {
        self.remote.set_family(family);
        self
    }

    /// Set the remote address and its address family.
    pub fn remote_address(mut self, address: impl Into<IpAddr>) -> Self {
        self.remote.set_address(address.into());
        self
    }

    /// Set an IPv4 remote address and `AF_INET`.
    pub fn remote_addr4(mut self, address: Ipv4Addr) -> Self {
        self.remote.set_addr4(address);
        self
    }

    /// Set an IPv6 remote address and `AF_INET6`.
    pub fn remote_addr6(mut self, address: Ipv6Addr) -> Self {
        self.remote.set_addr6(address);
        self
    }

    /// Set the remote port (`MPTCP_PM_ADDR_ATTR_PORT`).
    pub fn remote_port(mut self, port: u16) -> Self {
        self.remote.set_port(port);
        self
    }

    /// Append an arbitrary nested remote address attribute.
    pub fn remote_attribute(
        mut self,
        attr: MptcpPathManagerAddressAttr,
    ) -> Self {
        self.remote.push_attribute(attr);
        self
    }

    pub(crate) fn build_message(&self) -> MptcpPathManagerMessage {
        build_subflow_message(
            MptcpPathManagerCmd::SubflowDestroy,
            self.token,
            &self.local,
            &self.remote,
        )
    }

    /// Execute the request.
    pub async fn execute(self) -> Result<(), MptcpPathManagerError> {
        let message = self.build_message();
        mptcp_execute_ack(self.handle, message).await
    }
}
