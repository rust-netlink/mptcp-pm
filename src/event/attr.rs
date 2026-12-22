// SPDX-License-Identifier: MIT

use std::net::{Ipv4Addr, Ipv6Addr};

use bitflags::bitflags;
use netlink_packet_core::{
    append_bytes, append_i32, append_u16, append_u16_be, append_u32, parse_i32,
    parse_u16, parse_u16_be, parse_u32, parse_u8, DecodeError, DefaultNla,
    EmitWriter, EncodeError, ErrorContext, Nla, NlaBuffer, Parseable,
};

use crate::MptcpAddressFamily;

const MPTCP_ATTR_TOKEN: u16 = 1;
const MPTCP_ATTR_FAMILY: u16 = 2;
const MPTCP_ATTR_LOC_ID: u16 = 3;
const MPTCP_ATTR_REM_ID: u16 = 4;
const MPTCP_ATTR_SADDR4: u16 = 5;
const MPTCP_ATTR_SADDR6: u16 = 6;
const MPTCP_ATTR_DADDR4: u16 = 7;
const MPTCP_ATTR_DADDR6: u16 = 8;
const MPTCP_ATTR_SPORT: u16 = 9;
const MPTCP_ATTR_DPORT: u16 = 10;
const MPTCP_ATTR_BACKUP: u16 = 11;
const MPTCP_ATTR_ERROR: u16 = 12;
const MPTCP_ATTR_FLAGS: u16 = 13;
const MPTCP_ATTR_TIMEOUT: u16 = 14;
const MPTCP_ATTR_IF_IDX: u16 = 15;
const MPTCP_ATTR_RESET_REASON: u16 = 16;
const MPTCP_ATTR_RESET_FLAGS: u16 = 17;
const MPTCP_ATTR_SERVER_SIDE: u16 = 18;

const MPTCP_PM_EV_FLAG_DENY_JOIN_ID0: u16 = 1 << 0;
const MPTCP_PM_EV_FLAG_SERVER_SIDE: u16 = 1 << 1;

const MPTCP_RST_EUNSPEC: u32 = 0;
const MPTCP_RST_EMPTCP: u32 = 1;
const MPTCP_RST_ERESOURCE: u32 = 2;
const MPTCP_RST_EPROHIBIT: u32 = 3;
const MPTCP_RST_EWQ2BIG: u32 = 4;
const MPTCP_RST_EBADPERF: u32 = 5;
const MPTCP_RST_EMIDDLEBOX: u32 = 6;

bitflags! {
    /// Flags carried by `MPTCP_ATTR_FLAGS` in an MPTCP event.
    ///
    /// Unknown bits are retained when parsing and emitted unchanged.
    #[derive(Debug, PartialEq, Eq, Clone, Copy, Default, Hash)]
    #[non_exhaustive]
    pub struct MptcpPathManagerEventFlags: u16 {
        const DenyJoinId0 = MPTCP_PM_EV_FLAG_DENY_JOIN_ID0;
        const ServerSide = MPTCP_PM_EV_FLAG_SERVER_SIDE;
        const _ = !0;
    }
}

impl From<u16> for MptcpPathManagerEventFlags {
    fn from(value: u16) -> Self {
        Self::from_bits_retain(value)
    }
}

impl From<MptcpPathManagerEventFlags> for u16 {
    fn from(value: MptcpPathManagerEventFlags) -> Self {
        value.bits()
    }
}

/// Reset reason carried by `MPTCP_ATTR_RESET_REASON` in an MPTCP event.
///
/// Unknown values are retained for lossless round trips.
#[derive(Debug, PartialEq, Eq, Clone, Copy, Default, Hash)]
#[non_exhaustive]
pub enum MptcpResetReason {
    #[default]
    Unspec,
    Mptcp,
    Resource,
    Prohibit,
    Wq2Big,
    BadPerf,
    Middlebox,
    Other(u32),
}

impl From<u32> for MptcpResetReason {
    fn from(value: u32) -> Self {
        match value {
            MPTCP_RST_EUNSPEC => Self::Unspec,
            MPTCP_RST_EMPTCP => Self::Mptcp,
            MPTCP_RST_ERESOURCE => Self::Resource,
            MPTCP_RST_EPROHIBIT => Self::Prohibit,
            MPTCP_RST_EWQ2BIG => Self::Wq2Big,
            MPTCP_RST_EBADPERF => Self::BadPerf,
            MPTCP_RST_EMIDDLEBOX => Self::Middlebox,
            value => Self::Other(value),
        }
    }
}

impl From<MptcpResetReason> for u32 {
    fn from(value: MptcpResetReason) -> Self {
        match value {
            MptcpResetReason::Unspec => MPTCP_RST_EUNSPEC,
            MptcpResetReason::Mptcp => MPTCP_RST_EMPTCP,
            MptcpResetReason::Resource => MPTCP_RST_ERESOURCE,
            MptcpResetReason::Prohibit => MPTCP_RST_EPROHIBIT,
            MptcpResetReason::Wq2Big => MPTCP_RST_EWQ2BIG,
            MptcpResetReason::BadPerf => MPTCP_RST_EBADPERF,
            MptcpResetReason::Middlebox => MPTCP_RST_EMIDDLEBOX,
            MptcpResetReason::Other(value) => value,
        }
    }
}

/// Attributes carried by an MPTCP event (`MPTCP_ATTR_*`).
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub enum MptcpPathManagerEventAttr {
    Token(u32),
    Family(MptcpAddressFamily),
    LocId(u8),
    RemId(u8),
    SAddr4(Ipv4Addr),
    SAddr6(Ipv6Addr),
    DAddr4(Ipv4Addr),
    DAddr6(Ipv6Addr),
    SPort(u16),
    DPort(u16),
    Backup(u8),
    Error(u8),
    Flags(MptcpPathManagerEventFlags),
    Timeout(u32),
    IfIndex(i32),
    ResetReason(MptcpResetReason),
    ResetFlags(u32),
    ServerSide(u8),
    Other(DefaultNla),
}

impl Nla for MptcpPathManagerEventAttr {
    fn kind(&self) -> u16 {
        match self {
            Self::Token(_) => MPTCP_ATTR_TOKEN,
            Self::Family(_) => MPTCP_ATTR_FAMILY,
            Self::LocId(_) => MPTCP_ATTR_LOC_ID,
            Self::RemId(_) => MPTCP_ATTR_REM_ID,
            Self::SAddr4(_) => MPTCP_ATTR_SADDR4,
            Self::SAddr6(_) => MPTCP_ATTR_SADDR6,
            Self::DAddr4(_) => MPTCP_ATTR_DADDR4,
            Self::DAddr6(_) => MPTCP_ATTR_DADDR6,
            Self::SPort(_) => MPTCP_ATTR_SPORT,
            Self::DPort(_) => MPTCP_ATTR_DPORT,
            Self::Backup(_) => MPTCP_ATTR_BACKUP,
            Self::Error(_) => MPTCP_ATTR_ERROR,
            Self::Flags(_) => MPTCP_ATTR_FLAGS,
            Self::Timeout(_) => MPTCP_ATTR_TIMEOUT,
            Self::IfIndex(_) => MPTCP_ATTR_IF_IDX,
            Self::ResetReason(_) => MPTCP_ATTR_RESET_REASON,
            Self::ResetFlags(_) => MPTCP_ATTR_RESET_FLAGS,
            Self::ServerSide(_) => MPTCP_ATTR_SERVER_SIDE,
            Self::Other(attr) => attr.kind(),
        }
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::Token(v) | Self::Timeout(v) | Self::ResetFlags(v) => {
                append_u32(out, *v)
            }
            Self::Family(family) => append_u16(out, (*family).into()),
            Self::LocId(v)
            | Self::RemId(v)
            | Self::Backup(v)
            | Self::Error(v)
            | Self::ServerSide(v) => out.push(*v),
            Self::SAddr4(v) | Self::DAddr4(v) => append_bytes(out, &v.octets()),
            Self::SAddr6(v) | Self::DAddr6(v) => append_bytes(out, &v.octets()),
            Self::SPort(v) | Self::DPort(v) => append_u16_be(out, *v),
            Self::Flags(flags) => append_u16(out, flags.bits()),
            Self::IfIndex(v) => append_i32(out, *v),
            Self::ResetReason(reason) => append_u32(out, (*reason).into()),
            Self::Other(attr) => append_bytes(out, attr.value()),
        }
        Ok(())
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for MptcpPathManagerEventAttr {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let payload = buf.value();
        Ok(match buf.kind_bare() {
            MPTCP_ATTR_TOKEN => Self::Token(
                parse_u32(payload).context("Invalid MPTCP_ATTR_TOKEN value")?,
            ),
            MPTCP_ATTR_FAMILY => Self::Family(
                parse_u16(payload)
                    .context("Invalid MPTCP_ATTR_FAMILY value")?
                    .into(),
            ),
            MPTCP_ATTR_LOC_ID => Self::LocId(
                parse_u8(payload).context("Invalid MPTCP_ATTR_LOC_ID value")?,
            ),
            MPTCP_ATTR_REM_ID => Self::RemId(
                parse_u8(payload).context("Invalid MPTCP_ATTR_REM_ID value")?,
            ),
            MPTCP_ATTR_SADDR4 => Self::SAddr4(parse_ipv4(payload, "SADDR4")?),
            MPTCP_ATTR_SADDR6 => Self::SAddr6(parse_ipv6(payload, "SADDR6")?),
            MPTCP_ATTR_DADDR4 => Self::DAddr4(parse_ipv4(payload, "DADDR4")?),
            MPTCP_ATTR_DADDR6 => Self::DAddr6(parse_ipv6(payload, "DADDR6")?),
            MPTCP_ATTR_SPORT => Self::SPort(
                parse_u16_be(payload)
                    .context("Invalid MPTCP_ATTR_SPORT value")?,
            ),
            MPTCP_ATTR_DPORT => Self::DPort(
                parse_u16_be(payload)
                    .context("Invalid MPTCP_ATTR_DPORT value")?,
            ),
            MPTCP_ATTR_BACKUP => Self::Backup(
                parse_u8(payload).context("Invalid MPTCP_ATTR_BACKUP value")?,
            ),
            MPTCP_ATTR_ERROR => Self::Error(
                parse_u8(payload).context("Invalid MPTCP_ATTR_ERROR value")?,
            ),
            MPTCP_ATTR_FLAGS => {
                Self::Flags(MptcpPathManagerEventFlags::from_bits_retain(
                    parse_u16(payload)
                        .context("Invalid MPTCP_ATTR_FLAGS value")?,
                ))
            }
            MPTCP_ATTR_TIMEOUT => Self::Timeout(
                parse_u32(payload)
                    .context("Invalid MPTCP_ATTR_TIMEOUT value")?,
            ),
            MPTCP_ATTR_IF_IDX => Self::IfIndex(
                parse_i32(payload)
                    .context("Invalid MPTCP_ATTR_IF_IDX value")?,
            ),
            MPTCP_ATTR_RESET_REASON => Self::ResetReason(
                parse_u32(payload)
                    .context("Invalid MPTCP_ATTR_RESET_REASON value")?
                    .into(),
            ),
            MPTCP_ATTR_RESET_FLAGS => Self::ResetFlags(
                parse_u32(payload)
                    .context("Invalid MPTCP_ATTR_RESET_FLAGS value")?,
            ),
            MPTCP_ATTR_SERVER_SIDE => Self::ServerSide(
                parse_u8(payload)
                    .context("Invalid MPTCP_ATTR_SERVER_SIDE value")?,
            ),
            _ => Self::Other(
                DefaultNla::parse(buf).context("invalid NLA (unknown kind)")?,
            ),
        })
    }
}

fn parse_ipv4(payload: &[u8], name: &str) -> Result<Ipv4Addr, DecodeError> {
    let octets: [u8; 4] = payload.try_into().map_err(|_| {
        DecodeError::from(format!(
            "invalid MPTCP_ATTR_{name} length {}, expected 4",
            payload.len()
        ))
    })?;
    Ok(Ipv4Addr::from(octets))
}

fn parse_ipv6(payload: &[u8], name: &str) -> Result<Ipv6Addr, DecodeError> {
    let octets: [u8; 16] = payload.try_into().map_err(|_| {
        DecodeError::from(format!(
            "invalid MPTCP_ATTR_{name} length {}, expected 16",
            payload.len()
        ))
    })?;
    Ok(Ipv6Addr::from(octets))
}
