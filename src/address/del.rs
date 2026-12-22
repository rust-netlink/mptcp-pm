// SPDX-License-Identifier: MIT

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::{
    mptcp_execute_ack, MptcpAddressFamily, MptcpPathManagerAddressAttr,
    MptcpPathManagerAddressFlags, MptcpPathManagerCmd, MptcpPathManagerError,
    MptcpPathManagerHandle, MptcpPathManagerMessage,
};

use super::builder::{address_message, AddressAttrs};

/// A request to delete an MPTCP endpoint using `MPTCP_PM_CMD_DEL_ADDR`.
///
/// Equivalent to `ip mptcp endpoint delete`.
#[derive(Debug, Clone)]
#[must_use]
pub struct MptcpPathManagerAddressDelRequest {
    handle: MptcpPathManagerHandle,
    attrs: AddressAttrs,
}

impl MptcpPathManagerAddressDelRequest {
    pub(crate) fn new(handle: MptcpPathManagerHandle) -> Self {
        Self {
            handle,
            attrs: AddressAttrs::new(),
        }
    }

    /// Set the endpoint ID (`MPTCP_PM_ADDR_ATTR_ID`).
    pub fn id(mut self, id: u8) -> Self {
        self.attrs.set_id(id);
        self
    }

    /// Set the address family (`MPTCP_PM_ADDR_ATTR_FAMILY`).
    pub fn family(mut self, family: MptcpAddressFamily) -> Self {
        self.attrs.set_family(family);
        self
    }

    /// Set the endpoint address and its address family.
    pub fn address(mut self, address: impl Into<IpAddr>) -> Self {
        self.attrs.set_address(address.into());
        self
    }

    /// Set an IPv4 endpoint address and `AF_INET`.
    pub fn addr4(mut self, address: Ipv4Addr) -> Self {
        self.attrs.set_addr4(address);
        self
    }

    /// Set an IPv6 endpoint address and `AF_INET6`.
    pub fn addr6(mut self, address: Ipv6Addr) -> Self {
        self.attrs.set_addr6(address);
        self
    }

    /// Set the port (`MPTCP_PM_ADDR_ATTR_PORT`).
    pub fn port(mut self, port: u16) -> Self {
        self.attrs.set_port(port);
        self
    }

    /// Set the endpoint flags (`MPTCP_PM_ADDR_ATTR_FLAGS`).
    pub fn flags(mut self, flags: MptcpPathManagerAddressFlags) -> Self {
        self.attrs.set_flags(flags);
        self
    }

    /// Set the interface index (`MPTCP_PM_ADDR_ATTR_IF_IDX`).
    pub fn ifindex(mut self, ifindex: i32) -> Self {
        self.attrs.set_ifindex(ifindex);
        self
    }

    /// Append an arbitrary nested address attribute.
    pub fn attribute(mut self, attr: MptcpPathManagerAddressAttr) -> Self {
        self.attrs.push_attribute(attr);
        self
    }

    pub(crate) fn build_message(&self) -> MptcpPathManagerMessage {
        address_message(MptcpPathManagerCmd::AddressDel, &self.attrs)
    }

    /// Execute the request.
    pub async fn execute(self) -> Result<(), MptcpPathManagerError> {
        let message = self.build_message();
        mptcp_execute_ack(self.handle, message).await
    }
}
