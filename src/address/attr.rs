// SPDX-License-Identifier: MIT

use std::net::{Ipv4Addr, Ipv6Addr};

use bitflags::bitflags;
use netlink_packet_core::{
    append_bytes, append_i32, append_u16, append_u32, parse_i32, parse_u16,
    parse_u32, parse_u8, DecodeError, DefaultNla, EmitWriter, EncodeError,
    ErrorContext, Nla, NlaBuffer, Parseable,
};

const MPTCP_PM_ADDR_ATTR_FAMILY: u16 = 1;
const MPTCP_PM_ADDR_ATTR_ID: u16 = 2;
const MPTCP_PM_ADDR_ATTR_ADDR4: u16 = 3;
const MPTCP_PM_ADDR_ATTR_ADDR6: u16 = 4;
const MPTCP_PM_ADDR_ATTR_PORT: u16 = 5;
const MPTCP_PM_ADDR_ATTR_FLAGS: u16 = 6;
const MPTCP_PM_ADDR_ATTR_IF_IDX: u16 = 7;

const MPTCP_PM_ADDR_FLAG_SIGNAL: u32 = 1 << 0;
const MPTCP_PM_ADDR_FLAG_SUBFLOW: u32 = 1 << 1;
const MPTCP_PM_ADDR_FLAG_BACKUP: u32 = 1 << 2;
const MPTCP_PM_ADDR_FLAG_FULLMESH: u32 = 1 << 3;
const MPTCP_PM_ADDR_FLAG_IMPLICIT: u32 = 1 << 4;
const MPTCP_PM_ADDR_FLAG_LAMINAR: u32 = 1 << 5;

const AF_UNSPEC: u16 = 0;
const AF_INET: u16 = 2;
const AF_INET6: u16 = 10;

/// Address family carried by `MPTCP_PM_ADDR_ATTR_FAMILY`.
///
/// The kernel currently uses only `AF_INET` and `AF_INET6`; unknown
/// 16-bit values are retained for lossless round trips.
#[derive(Debug, PartialEq, Eq, Clone, Copy, Default, Hash)]
#[non_exhaustive]
pub enum MptcpAddressFamily {
    #[default]
    Unspec,
    Inet,
    Inet6,
    Other(u16),
}

impl From<u16> for MptcpAddressFamily {
    fn from(value: u16) -> Self {
        match value {
            AF_UNSPEC => Self::Unspec,
            AF_INET => Self::Inet,
            AF_INET6 => Self::Inet6,
            value => Self::Other(value),
        }
    }
}

impl From<MptcpAddressFamily> for u16 {
    fn from(value: MptcpAddressFamily) -> Self {
        match value {
            MptcpAddressFamily::Unspec => AF_UNSPEC,
            MptcpAddressFamily::Inet => AF_INET,
            MptcpAddressFamily::Inet6 => AF_INET6,
            MptcpAddressFamily::Other(value) => value,
        }
    }
}

bitflags! {
    /// Flags carried by `MPTCP_PM_ADDR_ATTR_FLAGS`.
    ///
    /// Unknown bits are retained when parsing and are emitted unchanged.
    #[derive(Debug, PartialEq, Eq, Clone, Copy, Default, Hash)]
    #[non_exhaustive]
    pub struct MptcpPathManagerAddressFlags: u32 {
        const Signal = MPTCP_PM_ADDR_FLAG_SIGNAL;
        const Subflow = MPTCP_PM_ADDR_FLAG_SUBFLOW;
        const Backup = MPTCP_PM_ADDR_FLAG_BACKUP;
        const Fullmesh = MPTCP_PM_ADDR_FLAG_FULLMESH;
        const Implicit = MPTCP_PM_ADDR_FLAG_IMPLICIT;
        const Laminar = MPTCP_PM_ADDR_FLAG_LAMINAR;
        const _ = !0;
    }
}

impl From<u32> for MptcpPathManagerAddressFlags {
    fn from(value: u32) -> Self {
        Self::from_bits_retain(value)
    }
}

impl From<MptcpPathManagerAddressFlags> for u32 {
    fn from(value: MptcpPathManagerAddressFlags) -> Self {
        value.bits()
    }
}

#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub enum MptcpPathManagerAddressAttr {
    Family(MptcpAddressFamily),
    Id(u8),
    Addr4(Ipv4Addr),
    Addr6(Ipv6Addr),
    Port(u16),
    Flags(MptcpPathManagerAddressFlags),
    IfIndex(i32),
    Other(DefaultNla),
}

impl Nla for MptcpPathManagerAddressAttr {
    fn kind(&self) -> u16 {
        match self {
            Self::Family(_) => MPTCP_PM_ADDR_ATTR_FAMILY,
            Self::Id(_) => MPTCP_PM_ADDR_ATTR_ID,
            Self::Addr4(_) => MPTCP_PM_ADDR_ATTR_ADDR4,
            Self::Addr6(_) => MPTCP_PM_ADDR_ATTR_ADDR6,
            Self::Port(_) => MPTCP_PM_ADDR_ATTR_PORT,
            Self::Flags(_) => MPTCP_PM_ADDR_ATTR_FLAGS,
            Self::IfIndex(_) => MPTCP_PM_ADDR_ATTR_IF_IDX,
            Self::Other(attr) => attr.kind(),
        }
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::Family(family) => append_u16(out, (*family).into()),
            Self::Port(port) => append_u16(out, *port),
            Self::Addr4(i) => append_bytes(out, &i.octets()),
            Self::Addr6(i) => append_bytes(out, &i.octets()),
            Self::Id(d) => out.push(*d),
            Self::Flags(flags) => append_u32(out, flags.bits()),
            Self::IfIndex(d) => append_i32(out, *d),
            Self::Other(attr) => append_bytes(out, attr.value()),
        }
        Ok(())
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for MptcpPathManagerAddressAttr {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let payload = buf.value();
        Ok(match buf.kind_bare() {
            MPTCP_PM_ADDR_ATTR_FAMILY => Self::Family(
                parse_u16(payload)
                    .context("Invalid MPTCP_PM_ADDR_ATTR_FAMILY value")?
                    .into(),
            ),
            MPTCP_PM_ADDR_ATTR_ID => Self::Id(
                parse_u8(payload)
                    .context("Invalid MPTCP_PM_ADDR_ATTR_ID value")?,
            ),
            MPTCP_PM_ADDR_ATTR_ADDR4 => {
                let octets: [u8; 4] = payload.try_into().map_err(|_| {
                    DecodeError::from(format!(
                        "invalid MPTCP_PM_ADDR_ATTR_ADDR4 length {}, expected 4",
                        payload.len()
                    ))
                })?;
                Self::Addr4(Ipv4Addr::from(octets))
            }
            MPTCP_PM_ADDR_ATTR_ADDR6 => {
                let octets: [u8; 16] = payload.try_into().map_err(|_| {
                    DecodeError::from(format!(
                        "invalid MPTCP_PM_ADDR_ATTR_ADDR6 length {}, expected 16",
                        payload.len()
                    ))
                })?;
                Self::Addr6(Ipv6Addr::from(octets))
            }
            MPTCP_PM_ADDR_ATTR_PORT => Self::Port(
                parse_u16(payload)
                    .context("Invalid MPTCP_PM_ADDR_ATTR_PORT value")?,
            ),
            MPTCP_PM_ADDR_ATTR_FLAGS => {
                Self::Flags(MptcpPathManagerAddressFlags::from_bits_retain(
                    parse_u32(payload)
                        .context("Invalid MPTCP_PM_ADDR_ATTR_FLAGS value")?,
                ))
            }
            MPTCP_PM_ADDR_ATTR_IF_IDX => Self::IfIndex(
                parse_i32(payload)
                    .context("Invalid MPTCP_PM_ADDR_ATTR_IF_IDX value")?,
            ),
            _ => Self::Other(
                DefaultNla::parse(buf).context("invalid NLA (unknown kind)")?,
            ),
        })
    }
}

#[cfg(test)]
mod tests {
    use netlink_packet_core::NlaBuffer;

    use super::*;

    // `MPTCP_PM_ADDR_ATTR_FLAGS` from an nlmon capture of
    // `ip mptcp endpoint add 192.0.2.1 id 1 dev lo signal subflow backup
    // laminar` on Linux 7.3.9.
    #[cfg(not(target_endian = "big"))]
    #[test]
    fn test_nlmon_flags_round_trip() {
        let raw = [0x08, 0x00, 0x06, 0x00, 0x27, 0x00, 0x00, 0x00];
        let buf = NlaBuffer::new(&raw).unwrap();
        let parsed = MptcpPathManagerAddressAttr::parse(&buf).unwrap();
        assert_eq!(
            parsed,
            MptcpPathManagerAddressAttr::Flags(
                MptcpPathManagerAddressFlags::Signal
                    | MptcpPathManagerAddressFlags::Subflow
                    | MptcpPathManagerAddressFlags::Backup
                    | MptcpPathManagerAddressFlags::Laminar
            )
        );
        let mut emitted = Vec::new();
        parsed.emit(&mut emitted).unwrap();
        assert_eq!(emitted, raw);
    }

    #[test]
    fn test_unknown_flag_bits_are_preserved() {
        let raw_value = 0xffff_ffff;
        let flags = MptcpPathManagerAddressFlags::from(raw_value);
        assert_eq!(u32::from(flags), raw_value);
        assert!(flags.contains(MptcpPathManagerAddressFlags::Laminar));
        assert!(flags.contains(MptcpPathManagerAddressFlags::Implicit));
        assert_eq!(
            MptcpPathManagerAddressFlags::from_bits_retain(raw_value).bits(),
            raw_value
        );
    }
}

#[cfg(test)]
mod address_family_tests {
    use super::*;

    #[test]
    fn test_address_family_conversions_preserve_unknown_values() {
        assert_eq!(MptcpAddressFamily::from(0), MptcpAddressFamily::Unspec);
        assert_eq!(MptcpAddressFamily::from(2), MptcpAddressFamily::Inet);
        assert_eq!(MptcpAddressFamily::from(10), MptcpAddressFamily::Inet6);
        assert_eq!(
            MptcpAddressFamily::from(0x1234),
            MptcpAddressFamily::Other(0x1234)
        );
        assert_eq!(u16::from(MptcpAddressFamily::Unspec), 0);
        assert_eq!(u16::from(MptcpAddressFamily::Inet), 2);
        assert_eq!(u16::from(MptcpAddressFamily::Inet6), 10);
        assert_eq!(u16::from(MptcpAddressFamily::Other(0x1234)), 0x1234);
    }

    #[test]
    fn test_unknown_address_family_round_trips() {
        let attr = MptcpPathManagerAddressAttr::Family(
            MptcpAddressFamily::Other(0x1234),
        );
        let mut raw = Vec::new();
        attr.emit(&mut raw).unwrap();
        let buf = NlaBuffer::new(&raw).unwrap();
        assert_eq!(MptcpPathManagerAddressAttr::parse(&buf).unwrap(), attr);
    }
}

#[cfg(test)]
mod address_length_tests {
    use super::*;

    #[test]
    fn test_addr4_rejects_ipv6_length_payload() {
        let mut raw = vec![0x14, 0x00, 0x03, 0x00];
        raw.extend_from_slice(&[0u8; 16]);
        let buf = NlaBuffer::new(&raw).unwrap();
        assert!(MptcpPathManagerAddressAttr::parse(&buf).is_err());
    }

    #[test]
    fn test_addr6_rejects_ipv4_length_payload() {
        let raw = [0x08, 0x00, 0x04, 0x00, 192, 0, 2, 1];
        let buf = NlaBuffer::new(&raw).unwrap();
        assert!(MptcpPathManagerAddressAttr::parse(&buf).is_err());
    }
}
