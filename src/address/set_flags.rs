// SPDX-License-Identifier: MIT

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::{
    mptcp_execute_ack, MptcpAddressFamily, MptcpPathManagerAddressAttr,
    MptcpPathManagerAddressFlags, MptcpPathManagerAttr, MptcpPathManagerCmd,
    MptcpPathManagerError, MptcpPathManagerHandle, MptcpPathManagerMessage,
};

use super::builder::AddressAttrs;

/// A request to change MPTCP endpoint flags using `MPTCP_PM_CMD_SET_FLAGS`.
///
/// Equivalent to `ip mptcp endpoint change`. When a userspace PM token is
/// set with [`Self::token`], the kernel user-space PM path is used and
/// [`Self::remote_address`] selects the subflow to notify.
#[derive(Debug, Clone)]
#[must_use]
pub struct MptcpPathManagerAddressSetFlagsRequest {
    handle: MptcpPathManagerHandle,
    attrs: AddressAttrs,
    token: Option<u32>,
    remote_attrs: AddressAttrs,
}

impl MptcpPathManagerAddressSetFlagsRequest {
    pub(crate) fn new(handle: MptcpPathManagerHandle) -> Self {
        Self {
            handle,
            attrs: AddressAttrs::new(),
            token: None,
            remote_attrs: AddressAttrs::new(),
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
    ///
    /// The kernel only changes the `Backup` and `Fullmesh` bits. Passing
    /// empty flags clears both bits.
    pub fn flags(mut self, flags: MptcpPathManagerAddressFlags) -> Self {
        self.attrs.set_flags(flags);
        self
    }

    /// Set the interface index (`MPTCP_PM_ADDR_ATTR_IF_IDX`).
    pub fn ifindex(mut self, ifindex: i32) -> Self {
        self.attrs.set_ifindex(ifindex);
        self
    }

    /// Append an arbitrary nested local address attribute.
    pub fn attribute(mut self, attr: MptcpPathManagerAddressAttr) -> Self {
        self.attrs.push_attribute(attr);
        self
    }

    /// Set the MPTCP connection token (`MPTCP_PM_ATTR_TOKEN`) to use the
    /// userspace path manager.
    pub fn token(mut self, token: u32) -> Self {
        self.token = Some(token);
        self
    }

    /// Set the remote endpoint ID (`MPTCP_PM_ADDR_ATTR_ID`) for userspace PM.
    pub fn remote_id(mut self, id: u8) -> Self {
        self.remote_attrs.set_id(id);
        self
    }

    /// Set the remote address family (`MPTCP_PM_ADDR_ATTR_FAMILY`) for
    /// userspace PM.
    pub fn remote_family(mut self, family: MptcpAddressFamily) -> Self {
        self.remote_attrs.set_family(family);
        self
    }

    /// Set the remote endpoint address for userspace PM.
    pub fn remote_address(mut self, address: impl Into<IpAddr>) -> Self {
        self.remote_attrs.set_address(address.into());
        self
    }

    /// Set an IPv4 remote endpoint address and `AF_INET`.
    pub fn remote_addr4(mut self, address: Ipv4Addr) -> Self {
        self.remote_attrs.set_addr4(address);
        self
    }

    /// Set an IPv6 remote endpoint address and `AF_INET6`.
    pub fn remote_addr6(mut self, address: Ipv6Addr) -> Self {
        self.remote_attrs.set_addr6(address);
        self
    }

    /// Set the remote port (`MPTCP_PM_ADDR_ATTR_PORT`) for userspace PM.
    pub fn remote_port(mut self, port: u16) -> Self {
        self.remote_attrs.set_port(port);
        self
    }

    /// Append an arbitrary nested remote address attribute.
    pub fn remote_attribute(
        mut self,
        attr: MptcpPathManagerAddressAttr,
    ) -> Self {
        self.remote_attrs.push_attribute(attr);
        self
    }

    pub(crate) fn build_message(&self) -> MptcpPathManagerMessage {
        build_set_flags_message(&self.attrs, self.token, &self.remote_attrs)
    }

    /// Execute the request.
    pub async fn execute(self) -> Result<(), MptcpPathManagerError> {
        let message = self.build_message();
        mptcp_execute_ack(self.handle, message).await
    }
}

fn build_set_flags_message(
    attrs: &AddressAttrs,
    token: Option<u32>,
    remote_attrs: &AddressAttrs,
) -> MptcpPathManagerMessage {
    let mut attributes = vec![MptcpPathManagerAttr::Address(
        attrs.clone().into_attributes(),
    )];
    if let Some(token) = token {
        attributes.push(MptcpPathManagerAttr::Token(token));
    }
    if !remote_attrs.is_empty() {
        attributes.push(MptcpPathManagerAttr::AddrRemote(
            remote_attrs.clone().into_attributes(),
        ));
    }
    MptcpPathManagerMessage::from_parts(
        MptcpPathManagerCmd::FlagsSet,
        attributes,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kernel_set_flags_builds_single_address_attribute() {
        let mut attrs = AddressAttrs::new();
        attrs.set_id(1);
        attrs.set_flags(MptcpPathManagerAddressFlags::Backup);
        let message =
            build_set_flags_message(&attrs, None, &AddressAttrs::new());
        assert_eq!(message.cmd, MptcpPathManagerCmd::FlagsSet);
        assert_eq!(
            message.attributes,
            vec![MptcpPathManagerAttr::Address(vec![
                MptcpPathManagerAddressAttr::Id(1),
                MptcpPathManagerAddressAttr::Flags(
                    MptcpPathManagerAddressFlags::Backup
                ),
            ])]
        );
    }

    #[test]
    fn userspace_set_flags_includes_token_and_remote() {
        let mut attrs = AddressAttrs::new();
        attrs.set_addr4("192.0.2.1".parse().unwrap());
        attrs.set_flags(MptcpPathManagerAddressFlags::Backup);
        let mut remote = AddressAttrs::new();
        remote.set_addr4("192.0.2.2".parse().unwrap());
        remote.set_port(50000);
        let message = build_set_flags_message(&attrs, Some(12345), &remote);
        assert_eq!(
            message.attributes,
            vec![
                MptcpPathManagerAttr::Address(vec![
                    MptcpPathManagerAddressAttr::Family(
                        MptcpAddressFamily::Inet
                    ),
                    MptcpPathManagerAddressAttr::Addr4(
                        "192.0.2.1".parse().unwrap()
                    ),
                    MptcpPathManagerAddressAttr::Flags(
                        MptcpPathManagerAddressFlags::Backup
                    ),
                ]),
                MptcpPathManagerAttr::Token(12345),
                MptcpPathManagerAttr::AddrRemote(vec![
                    MptcpPathManagerAddressAttr::Family(
                        MptcpAddressFamily::Inet
                    ),
                    MptcpPathManagerAddressAttr::Addr4(
                        "192.0.2.2".parse().unwrap()
                    ),
                    MptcpPathManagerAddressAttr::Port(50000),
                ]),
            ]
        );
    }
}
