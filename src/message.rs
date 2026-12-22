// SPDX-License-Identifier: MIT

use netlink_packet_core::{
    append_bytes, append_u32, parse_u32, parse_u8, DecodeError, DefaultNla,
    EmitWriter, Emitable, EncodeError, ErrorContext, Nla, NlasIterator,
    Parseable, ParseableParametrized, NLA_F_NESTED,
};
use netlink_packet_generic::{GenlFamily, GenlHeader};

use crate::address::MptcpPathManagerAddressAttr;

const MPTCP_PM_CMD_UNSPEC: u8 = 0;
const MPTCP_PM_CMD_ADD_ADDR: u8 = 1;
const MPTCP_PM_CMD_DEL_ADDR: u8 = 2;
const MPTCP_PM_CMD_GET_ADDR: u8 = 3;
const MPTCP_PM_CMD_FLUSH_ADDRS: u8 = 4;
const MPTCP_PM_CMD_SET_LIMITS: u8 = 5;
const MPTCP_PM_CMD_GET_LIMITS: u8 = 6;
const MPTCP_PM_CMD_SET_FLAGS: u8 = 7;
const MPTCP_PM_CMD_ANNOUNCE: u8 = 8;
const MPTCP_PM_CMD_REMOVE: u8 = 9;
const MPTCP_PM_CMD_SUBFLOW_CREATE: u8 = 10;
const MPTCP_PM_CMD_SUBFLOW_DESTROY: u8 = 11;

const MPTCP_PM_ATTR_ADDR: u16 = 1;
const MPTCP_PM_ATTR_RCV_ADD_ADDRS: u16 = 2;
const MPTCP_PM_ATTR_SUBFLOWS: u16 = 3;
const MPTCP_PM_ATTR_TOKEN: u16 = 4;
const MPTCP_PM_ATTR_LOC_ID: u16 = 5;
const MPTCP_PM_ATTR_ADDR_REMOTE: u16 = 6;

#[derive(Debug, PartialEq, Eq, Clone, Copy, Default)]
#[non_exhaustive]
pub enum MptcpPathManagerCmd {
    #[default]
    Unspec,
    AddressAdd,
    AddressDel,
    AddressGet,
    AddressFlush,
    LimitsSet,
    LimitsGet,
    FlagsSet,
    Announce,
    Remove,
    SubflowCreate,
    SubflowDestroy,
    Other(u8),
}

impl From<MptcpPathManagerCmd> for u8 {
    fn from(cmd: MptcpPathManagerCmd) -> Self {
        match cmd {
            MptcpPathManagerCmd::Unspec => MPTCP_PM_CMD_UNSPEC,
            MptcpPathManagerCmd::AddressAdd => MPTCP_PM_CMD_ADD_ADDR,
            MptcpPathManagerCmd::AddressDel => MPTCP_PM_CMD_DEL_ADDR,
            MptcpPathManagerCmd::AddressGet => MPTCP_PM_CMD_GET_ADDR,
            MptcpPathManagerCmd::AddressFlush => MPTCP_PM_CMD_FLUSH_ADDRS,
            MptcpPathManagerCmd::LimitsSet => MPTCP_PM_CMD_SET_LIMITS,
            MptcpPathManagerCmd::LimitsGet => MPTCP_PM_CMD_GET_LIMITS,
            MptcpPathManagerCmd::FlagsSet => MPTCP_PM_CMD_SET_FLAGS,
            MptcpPathManagerCmd::Announce => MPTCP_PM_CMD_ANNOUNCE,
            MptcpPathManagerCmd::Remove => MPTCP_PM_CMD_REMOVE,
            MptcpPathManagerCmd::SubflowCreate => MPTCP_PM_CMD_SUBFLOW_CREATE,
            MptcpPathManagerCmd::SubflowDestroy => MPTCP_PM_CMD_SUBFLOW_DESTROY,
            MptcpPathManagerCmd::Other(cmd) => cmd,
        }
    }
}

impl From<u8> for MptcpPathManagerCmd {
    fn from(cmd: u8) -> Self {
        match cmd {
            MPTCP_PM_CMD_UNSPEC => Self::Unspec,
            MPTCP_PM_CMD_ADD_ADDR => Self::AddressAdd,
            MPTCP_PM_CMD_DEL_ADDR => Self::AddressDel,
            MPTCP_PM_CMD_GET_ADDR => Self::AddressGet,
            MPTCP_PM_CMD_FLUSH_ADDRS => Self::AddressFlush,
            MPTCP_PM_CMD_SET_LIMITS => Self::LimitsSet,
            MPTCP_PM_CMD_GET_LIMITS => Self::LimitsGet,
            MPTCP_PM_CMD_SET_FLAGS => Self::FlagsSet,
            MPTCP_PM_CMD_ANNOUNCE => Self::Announce,
            MPTCP_PM_CMD_REMOVE => Self::Remove,
            MPTCP_PM_CMD_SUBFLOW_CREATE => Self::SubflowCreate,
            MPTCP_PM_CMD_SUBFLOW_DESTROY => Self::SubflowDestroy,
            cmd => Self::Other(cmd),
        }
    }
}

#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub enum MptcpPathManagerAttr {
    Address(Vec<MptcpPathManagerAddressAttr>),
    RcvAddAddrs(u32),
    Subflows(u32),
    Token(u32),
    LocId(u8),
    AddrRemote(Vec<MptcpPathManagerAddressAttr>),
    Other(DefaultNla),
}

impl Nla for MptcpPathManagerAttr {
    fn kind(&self) -> u16 {
        match self {
            Self::Address(_) => MPTCP_PM_ATTR_ADDR | NLA_F_NESTED,
            Self::RcvAddAddrs(_) => MPTCP_PM_ATTR_RCV_ADD_ADDRS,
            Self::Subflows(_) => MPTCP_PM_ATTR_SUBFLOWS,
            Self::Token(_) => MPTCP_PM_ATTR_TOKEN,
            Self::LocId(_) => MPTCP_PM_ATTR_LOC_ID,
            Self::AddrRemote(_) => MPTCP_PM_ATTR_ADDR_REMOTE | NLA_F_NESTED,
            Self::Other(attr) => attr.kind(),
        }
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::Address(attrs) | Self::AddrRemote(attrs) => {
                attrs.as_slice().emit_nested(out)?
            }
            Self::RcvAddAddrs(v) | Self::Subflows(v) | Self::Token(v) => {
                append_u32(out, *v)
            }
            Self::LocId(v) => out.push(*v),
            Self::Other(attr) => append_bytes(out, attr.value()),
        }
        Ok(())
    }
}

#[derive(Debug, Default, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub struct MptcpPathManagerMessage {
    pub cmd: MptcpPathManagerCmd,
    pub attributes: Vec<MptcpPathManagerAttr>,
}

impl GenlFamily for MptcpPathManagerMessage {
    fn family_name() -> &'static str {
        "mptcp_pm"
    }

    fn outbound_version() -> u8 {
        1
    }

    fn command(&self) -> u8 {
        self.cmd.into()
    }
}

impl MptcpPathManagerMessage {
    /// Create a message with no attributes.
    pub fn new(cmd: MptcpPathManagerCmd) -> Self {
        Self::from_parts(cmd, Vec::new())
    }

    /// Create a message from its command and attributes.
    pub fn from_parts(
        cmd: MptcpPathManagerCmd,
        attributes: Vec<MptcpPathManagerAttr>,
    ) -> Self {
        Self { cmd, attributes }
    }

    /// Replace the attributes of this message.
    pub fn with_attributes(
        mut self,
        attributes: Vec<MptcpPathManagerAttr>,
    ) -> Self {
        self.attributes = attributes;
        self
    }

    pub fn new_address_get() -> Self {
        Self::new(MptcpPathManagerCmd::AddressGet)
    }

    pub fn new_limits_get() -> Self {
        Self::new(MptcpPathManagerCmd::LimitsGet)
    }
}

impl Emitable for MptcpPathManagerMessage {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        self.attributes.as_slice().emit_nested(out)
    }
}

fn parse_attributes(
    buffer: &[u8],
) -> Result<Vec<MptcpPathManagerAttr>, DecodeError> {
    let mut attributes = Vec::new();
    for nla in NlasIterator::new(buffer)? {
        match nla.kind_bare() {
            MPTCP_PM_ATTR_ADDR => {
                attributes.push(MptcpPathManagerAttr::Address(
                    Vec::<MptcpPathManagerAddressAttr>::parse(&nla)
                        .context("Failed to parse MPTCP_PM_ATTR_ADDR")?,
                ))
            }
            MPTCP_PM_ATTR_ADDR_REMOTE => {
                attributes.push(MptcpPathManagerAttr::AddrRemote(
                    Vec::<MptcpPathManagerAddressAttr>::parse(&nla)
                        .context("Failed to parse MPTCP_PM_ATTR_ADDR_REMOTE")?,
                ))
            }
            MPTCP_PM_ATTR_RCV_ADD_ADDRS => {
                attributes.push(MptcpPathManagerAttr::RcvAddAddrs(
                    parse_u32(nla.value()).context(
                        "Failed to parse MPTCP_PM_ATTR_RCV_ADD_ADDRS",
                    )?,
                ))
            }
            MPTCP_PM_ATTR_SUBFLOWS => {
                attributes.push(MptcpPathManagerAttr::Subflows(
                    parse_u32(nla.value())
                        .context("Failed to parse MPTCP_PM_ATTR_SUBFLOWS")?,
                ))
            }
            MPTCP_PM_ATTR_TOKEN => {
                attributes.push(MptcpPathManagerAttr::Token(
                    parse_u32(nla.value())
                        .context("Failed to parse MPTCP_PM_ATTR_TOKEN")?,
                ))
            }
            MPTCP_PM_ATTR_LOC_ID => {
                attributes.push(MptcpPathManagerAttr::LocId(
                    parse_u8(nla.value())
                        .context("Failed to parse MPTCP_PM_ATTR_LOC_ID")?,
                ))
            }
            _ => attributes.push(MptcpPathManagerAttr::Other(
                DefaultNla::parse(&nla)
                    .context("invalid NLA (unknown kind)")?,
            )),
        }
    }
    Ok(attributes)
}

impl ParseableParametrized<[u8], GenlHeader> for MptcpPathManagerMessage {
    fn parse_with_param(
        buffer: &[u8],
        header: GenlHeader,
    ) -> Result<Self, DecodeError> {
        Ok(Self {
            cmd: header.cmd.into(),
            attributes: parse_attributes(buffer)?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::MptcpPathManagerAttr;

    #[test]
    fn construction_helpers_set_and_replace_attributes() {
        let empty =
            MptcpPathManagerMessage::new(MptcpPathManagerCmd::AddressGet);
        assert_eq!(empty.cmd, MptcpPathManagerCmd::AddressGet);
        assert!(empty.attributes.is_empty());

        let attrs = vec![MptcpPathManagerAttr::RcvAddAddrs(2)];
        let message = MptcpPathManagerMessage::from_parts(
            MptcpPathManagerCmd::LimitsGet,
            attrs.clone(),
        );
        assert_eq!(message.cmd, MptcpPathManagerCmd::LimitsGet);
        assert_eq!(message.attributes, attrs);

        let message =
            message.with_attributes(vec![MptcpPathManagerAttr::Subflows(4)]);
        assert_eq!(message.attributes, vec![MptcpPathManagerAttr::Subflows(4)]);
    }

    #[test]
    fn specialized_constructors_match_generic_new() {
        assert_eq!(
            MptcpPathManagerMessage::new_address_get(),
            MptcpPathManagerMessage::new(MptcpPathManagerCmd::AddressGet)
        );
        assert_eq!(
            MptcpPathManagerMessage::new_limits_get(),
            MptcpPathManagerMessage::new(MptcpPathManagerCmd::LimitsGet)
        );
    }
}
