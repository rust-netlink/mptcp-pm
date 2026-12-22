// SPDX-License-Identifier: MIT

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::{
    mptcp_execute_ack, MptcpAddressFamily, MptcpPathManagerAddressAttr,
    MptcpPathManagerAddressFlags, MptcpPathManagerAttr, MptcpPathManagerCmd,
    MptcpPathManagerError, MptcpPathManagerHandle, MptcpPathManagerMessage,
};

use crate::address::AddressAttrs;

/// A request to announce a local address using `MPTCP_PM_CMD_ANNOUNCE`.
///
/// This belongs to the userspace path manager and requires the MPTCP
/// connection token. The announcement uses the `Signal` flag by default.
#[derive(Debug, Clone)]
#[must_use]
pub struct MptcpPathManagerAnnounceRequest {
    handle: MptcpPathManagerHandle,
    token: u32,
    attrs: AddressAttrs,
    flags: Option<MptcpPathManagerAddressFlags>,
}

impl MptcpPathManagerAnnounceRequest {
    pub(crate) fn new(handle: MptcpPathManagerHandle, token: u32) -> Self {
        Self {
            handle,
            token,
            attrs: AddressAttrs::new(),
            flags: None,
        }
    }

    /// Set the local endpoint ID (`MPTCP_PM_ADDR_ATTR_ID`).
    pub fn id(mut self, id: u8) -> Self {
        self.attrs.set_id(id);
        self
    }

    /// Set the address family (`MPTCP_PM_ADDR_ATTR_FAMILY`).
    pub fn family(mut self, family: MptcpAddressFamily) -> Self {
        self.attrs.set_family(family);
        self
    }

    /// Set the local address and its address family.
    pub fn address(mut self, address: impl Into<IpAddr>) -> Self {
        self.attrs.set_address(address.into());
        self
    }

    /// Set an IPv4 local address and `AF_INET`.
    pub fn addr4(mut self, address: Ipv4Addr) -> Self {
        self.attrs.set_addr4(address);
        self
    }

    /// Set an IPv6 local address and `AF_INET6`.
    pub fn addr6(mut self, address: Ipv6Addr) -> Self {
        self.attrs.set_addr6(address);
        self
    }

    /// Set the advertised port (`MPTCP_PM_ADDR_ATTR_PORT`).
    pub fn port(mut self, port: u16) -> Self {
        self.attrs.set_port(port);
        self
    }

    /// Override the endpoint flags (`MPTCP_PM_ADDR_ATTR_FLAGS`).
    ///
    /// The default is `Signal`; the kernel rejects an announcement which
    /// does not have the `Signal` flag.
    pub fn flags(mut self, flags: MptcpPathManagerAddressFlags) -> Self {
        self.flags = Some(flags);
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
        build_announce_message(self.token, &self.attrs, self.flags)
    }

    /// Execute the request.
    pub async fn execute(self) -> Result<(), MptcpPathManagerError> {
        let message = self.build_message();
        mptcp_execute_ack(self.handle, message).await
    }
}

fn build_announce_message(
    token: u32,
    attrs: &AddressAttrs,
    flags: Option<MptcpPathManagerAddressFlags>,
) -> MptcpPathManagerMessage {
    let mut attrs = attrs.clone();
    if let Some(flags) = flags {
        attrs.set_flags(flags);
    } else if !attrs.has_flags() {
        attrs.set_flags(MptcpPathManagerAddressFlags::Signal);
    }
    MptcpPathManagerMessage::from_parts(
        MptcpPathManagerCmd::Announce,
        vec![
            MptcpPathManagerAttr::Address(attrs.into_attributes()),
            MptcpPathManagerAttr::Token(token),
        ],
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn announce_defaults_to_signal_flag() {
        let mut attrs = AddressAttrs::new();
        attrs.set_addr4("192.0.2.1".parse().unwrap());
        attrs.set_id(1);
        let message = build_announce_message(12345, &attrs, None);
        assert_eq!(message.cmd, MptcpPathManagerCmd::Announce);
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
                    MptcpPathManagerAddressAttr::Id(1),
                    MptcpPathManagerAddressAttr::Flags(
                        MptcpPathManagerAddressFlags::Signal
                    ),
                ]),
                MptcpPathManagerAttr::Token(12345),
            ]
        );
    }

    #[test]
    fn announce_preserves_explicit_flags_attribute() {
        let mut attrs = AddressAttrs::new();
        attrs.set_addr4("192.0.2.1".parse().unwrap());
        attrs.push_attribute(MptcpPathManagerAddressAttr::Flags(
            MptcpPathManagerAddressFlags::Backup,
        ));
        let message = build_announce_message(1, &attrs, None);
        assert_eq!(
            message.attributes[0],
            MptcpPathManagerAttr::Address(vec![
                MptcpPathManagerAddressAttr::Family(MptcpAddressFamily::Inet),
                MptcpPathManagerAddressAttr::Addr4(
                    "192.0.2.1".parse().unwrap()
                ),
                MptcpPathManagerAddressAttr::Flags(
                    MptcpPathManagerAddressFlags::Backup
                ),
            ])
        );
    }

    #[test]
    fn announce_explicit_flags_replace_default() {
        let mut attrs = AddressAttrs::new();
        attrs.set_addr6("2001:db8::1".parse().unwrap());
        let message = build_announce_message(
            7,
            &attrs,
            Some(MptcpPathManagerAddressFlags::Backup),
        );
        assert_eq!(
            message.attributes[0],
            MptcpPathManagerAttr::Address(vec![
                MptcpPathManagerAddressAttr::Family(MptcpAddressFamily::Inet6),
                MptcpPathManagerAddressAttr::Addr6(
                    "2001:db8::1".parse().unwrap()
                ),
                MptcpPathManagerAddressAttr::Flags(
                    MptcpPathManagerAddressFlags::Backup
                ),
            ])
        );
    }
}
