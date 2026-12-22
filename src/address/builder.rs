// SPDX-License-Identifier: MIT

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use netlink_packet_core::Nla;

use crate::{
    MptcpAddressFamily, MptcpPathManagerAddressAttr,
    MptcpPathManagerAddressFlags, MptcpPathManagerAttr, MptcpPathManagerCmd,
    MptcpPathManagerMessage,
};

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct AddressAttrs {
    attrs: Vec<MptcpPathManagerAddressAttr>,
}

impl AddressAttrs {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    pub(crate) fn set_id(&mut self, id: u8) {
        self.replace(MptcpPathManagerAddressAttr::Id(id));
    }

    pub(crate) fn set_family(&mut self, family: MptcpAddressFamily) {
        self.replace(MptcpPathManagerAddressAttr::Family(family));
    }

    pub(crate) fn set_address(&mut self, address: IpAddr) {
        match address {
            IpAddr::V4(address) => self.set_addr4(address),
            IpAddr::V6(address) => self.set_addr6(address),
        }
    }

    pub(crate) fn set_addr4(&mut self, address: Ipv4Addr) {
        self.set_family(MptcpAddressFamily::Inet);
        self.remove_address_attrs();
        self.attrs.push(MptcpPathManagerAddressAttr::Addr4(address));
    }

    pub(crate) fn set_addr6(&mut self, address: Ipv6Addr) {
        self.set_family(MptcpAddressFamily::Inet6);
        self.remove_address_attrs();
        self.attrs.push(MptcpPathManagerAddressAttr::Addr6(address));
    }

    pub(crate) fn set_port(&mut self, port: u16) {
        self.replace(MptcpPathManagerAddressAttr::Port(port));
    }

    pub(crate) fn set_flags(&mut self, flags: MptcpPathManagerAddressFlags) {
        self.replace(MptcpPathManagerAddressAttr::Flags(flags));
    }

    pub(crate) fn set_ifindex(&mut self, ifindex: i32) {
        self.replace(MptcpPathManagerAddressAttr::IfIndex(ifindex));
    }

    pub(crate) fn push_attribute(&mut self, attr: MptcpPathManagerAddressAttr) {
        self.attrs.push(attr);
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.attrs.is_empty()
    }

    pub(crate) fn has_flags(&self) -> bool {
        self.attrs
            .iter()
            .any(|attr| matches!(attr, MptcpPathManagerAddressAttr::Flags(_)))
    }

    pub(crate) fn into_attributes(self) -> Vec<MptcpPathManagerAddressAttr> {
        self.attrs
    }

    fn replace(&mut self, attr: MptcpPathManagerAddressAttr) {
        let kind = attr.kind();
        self.attrs.retain(|existing| existing.kind() != kind);
        self.attrs.push(attr);
    }

    fn remove_address_attrs(&mut self) {
        self.attrs.retain(|attr| {
            !matches!(
                attr,
                MptcpPathManagerAddressAttr::Addr4(_)
                    | MptcpPathManagerAddressAttr::Addr6(_)
            )
        });
    }
}

pub(crate) fn address_message(
    cmd: MptcpPathManagerCmd,
    attrs: &AddressAttrs,
) -> MptcpPathManagerMessage {
    MptcpPathManagerMessage::from_parts(
        cmd,
        vec![MptcpPathManagerAttr::Address(
            attrs.clone().into_attributes(),
        )],
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn address_sets_family_and_replaces_previous_address() {
        let mut attrs = AddressAttrs::new();
        attrs.set_address("192.0.2.1".parse().unwrap());
        attrs.set_address("2001:db8::1".parse().unwrap());
        assert_eq!(
            attrs.into_attributes(),
            vec![
                MptcpPathManagerAddressAttr::Family(MptcpAddressFamily::Inet6),
                MptcpPathManagerAddressAttr::Addr6(
                    "2001:db8::1".parse().unwrap()
                ),
            ]
        );
    }

    #[test]
    fn fields_replace_existing_attributes() {
        let mut attrs = AddressAttrs::new();
        attrs.set_id(1);
        attrs.set_id(2);
        attrs.set_port(1000);
        attrs.set_port(2000);
        attrs.set_flags(MptcpPathManagerAddressFlags::Signal);
        attrs.set_flags(MptcpPathManagerAddressFlags::Backup);
        attrs.set_ifindex(3);
        attrs.set_ifindex(4);
        attrs.push_attribute(MptcpPathManagerAddressAttr::Other(
            netlink_packet_core::DefaultNla::new(99, vec![1, 2]),
        ));
        assert_eq!(
            attrs.into_attributes(),
            vec![
                MptcpPathManagerAddressAttr::Id(2),
                MptcpPathManagerAddressAttr::Port(2000),
                MptcpPathManagerAddressAttr::Flags(
                    MptcpPathManagerAddressFlags::Backup
                ),
                MptcpPathManagerAddressAttr::IfIndex(4),
                MptcpPathManagerAddressAttr::Other(
                    netlink_packet_core::DefaultNla::new(99, vec![1, 2])
                ),
            ]
        );
    }

    #[test]
    fn address_message_wraps_attributes_in_nested_addr() {
        let mut attrs = AddressAttrs::new();
        attrs.set_id(7);
        let message = address_message(MptcpPathManagerCmd::AddressDel, &attrs);
        assert_eq!(message.cmd, MptcpPathManagerCmd::AddressDel);
        assert_eq!(
            message.attributes,
            vec![MptcpPathManagerAttr::Address(vec![
                MptcpPathManagerAddressAttr::Id(7)
            ])]
        );
    }
}
