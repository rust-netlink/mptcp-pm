// SPDX-License-Identifier: MIT

use netlink_packet_core::{
    DefaultNla, Emitable, Nla, ParseableParametrized, NLA_F_NESTED,
};
use netlink_packet_generic::{GenlFamily, GenlHeader, GenlMessage};

use crate::{
    MptcpAddressFamily, MptcpPathManagerAddressAttr,
    MptcpPathManagerAddressFlags, MptcpPathManagerAttr, MptcpPathManagerCmd,
    MptcpPathManagerLimitsAttr, MptcpPathManagerMessage,
};

/// Parse a captured generic netlink message (generic netlink header followed
/// by attributes) and check that emitting it reproduces the exact bytes.
fn assert_parse_and_emit(raw: &[u8], expected: &MptcpPathManagerMessage) {
    let header = GenlHeader::parse(raw).unwrap();
    assert_eq!(
        &MptcpPathManagerMessage::parse_with_param(&raw[4..], header).unwrap(),
        expected
    );
    let mut emitted = Vec::new();
    header.emit(&mut emitted).unwrap();
    expected.emit(&mut emitted).unwrap();
    assert_eq!(emitted, raw);
}

// All captures below were taken with nlmon0 in an isolated net/user namespace
// on Linux 7.3.9-arch1-1 after:
//
//     ip link set lo up
//     ip addr add 192.0.2.1/32 dev lo
//     ip addr add 192.0.2.2/32 dev lo
//     ip addr add 192.0.2.3/32 dev lo
//     ip -6 addr add 2001:db8::1/128 dev lo nodad
//     ip mptcp endpoint add 192.0.2.1 id 1 dev lo signal subflow backup laminar
//     ip mptcp endpoint add 192.0.2.2 id 2 subflow fullmesh
//     ip mptcp endpoint add 2001:db8::1 id 3 signal laminar
//     ip mptcp endpoint add 192.0.2.3 id 4 signal port 12345
//
// The netlink message header and nlmon cooked header are removed. Native
// integer fields in the captures are little-endian.
const NLMON_GET_ADDR_REQUEST: &[u8] = &[0x03, 0x01, 0x00, 0x00];

const NLMON_GET_ADDR_ID1_REPLY: &[u8] = &[
    0x03, 0x01, 0x00, 0x00, 0x34, 0x00, 0x01, 0x80, 0x06, 0x00, 0x01, 0x00,
    0x02, 0x00, 0x00, 0x00, 0x06, 0x00, 0x05, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x05, 0x00, 0x02, 0x00, 0x01, 0x00, 0x00, 0x00, 0x08, 0x00, 0x06, 0x00,
    0x27, 0x00, 0x00, 0x00, 0x08, 0x00, 0x07, 0x00, 0x01, 0x00, 0x00, 0x00,
    0x08, 0x00, 0x03, 0x00, 0xc0, 0x00, 0x02, 0x01,
];

const NLMON_GET_ADDR_ID2_REPLY: &[u8] = &[
    0x03, 0x01, 0x00, 0x00, 0x2c, 0x00, 0x01, 0x80, 0x06, 0x00, 0x01, 0x00,
    0x02, 0x00, 0x00, 0x00, 0x06, 0x00, 0x05, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x05, 0x00, 0x02, 0x00, 0x02, 0x00, 0x00, 0x00, 0x08, 0x00, 0x06, 0x00,
    0x0a, 0x00, 0x00, 0x00, 0x08, 0x00, 0x03, 0x00, 0xc0, 0x00, 0x02, 0x02,
];

const NLMON_GET_ADDR_ID3_REPLY: &[u8] = &[
    0x03, 0x01, 0x00, 0x00, 0x38, 0x00, 0x01, 0x80, 0x06, 0x00, 0x01, 0x00,
    0x0a, 0x00, 0x00, 0x00, 0x06, 0x00, 0x05, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x05, 0x00, 0x02, 0x00, 0x03, 0x00, 0x00, 0x00, 0x08, 0x00, 0x06, 0x00,
    0x21, 0x00, 0x00, 0x00, 0x14, 0x00, 0x04, 0x00, 0x20, 0x01, 0x0d, 0xb8,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
];

const NLMON_GET_ADDR_ID4_REPLY: &[u8] = &[
    0x03, 0x01, 0x00, 0x00, 0x2c, 0x00, 0x01, 0x80, 0x06, 0x00, 0x01, 0x00,
    0x02, 0x00, 0x00, 0x00, 0x06, 0x00, 0x05, 0x00, 0x39, 0x30, 0x00, 0x00,
    0x05, 0x00, 0x02, 0x00, 0x04, 0x00, 0x00, 0x00, 0x08, 0x00, 0x06, 0x00,
    0x01, 0x00, 0x00, 0x00, 0x08, 0x00, 0x03, 0x00, 0xc0, 0x00, 0x02, 0x03,
];

const NLMON_GET_ADDR_SINGLE_REQUEST: &[u8] = &[
    0x03, 0x01, 0x00, 0x00, 0x0c, 0x00, 0x01, 0x80, 0x05, 0x00, 0x02, 0x00,
    0x01, 0x00, 0x00, 0x00,
];

const NLMON_ADD_ADDR_ID1_REQUEST: &[u8] = &[
    0x01, 0x01, 0x00, 0x00, 0x2c, 0x00, 0x01, 0x80, 0x05, 0x00, 0x02, 0x00,
    0x01, 0x00, 0x00, 0x00, 0x08, 0x00, 0x06, 0x00, 0x27, 0x00, 0x00, 0x00,
    0x08, 0x00, 0x07, 0x00, 0x01, 0x00, 0x00, 0x00, 0x06, 0x00, 0x01, 0x00,
    0x02, 0x00, 0x00, 0x00, 0x08, 0x00, 0x03, 0x00, 0xc0, 0x00, 0x02, 0x01,
];

const NLMON_ADD_ADDR_ID2_REQUEST: &[u8] = &[
    0x01, 0x01, 0x00, 0x00, 0x24, 0x00, 0x01, 0x80, 0x05, 0x00, 0x02, 0x00,
    0x02, 0x00, 0x00, 0x00, 0x08, 0x00, 0x06, 0x00, 0x0a, 0x00, 0x00, 0x00,
    0x06, 0x00, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x08, 0x00, 0x03, 0x00,
    0xc0, 0x00, 0x02, 0x02,
];

const NLMON_ADD_ADDR_ID3_REQUEST: &[u8] = &[
    0x01, 0x01, 0x00, 0x00, 0x30, 0x00, 0x01, 0x80, 0x05, 0x00, 0x02, 0x00,
    0x03, 0x00, 0x00, 0x00, 0x08, 0x00, 0x06, 0x00, 0x21, 0x00, 0x00, 0x00,
    0x06, 0x00, 0x01, 0x00, 0x0a, 0x00, 0x00, 0x00, 0x14, 0x00, 0x04, 0x00,
    0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x01,
];

const NLMON_ADD_ADDR_ID4_REQUEST: &[u8] = &[
    0x01, 0x01, 0x00, 0x00, 0x2c, 0x00, 0x01, 0x80, 0x05, 0x00, 0x02, 0x00,
    0x04, 0x00, 0x00, 0x00, 0x08, 0x00, 0x06, 0x00, 0x01, 0x00, 0x00, 0x00,
    0x06, 0x00, 0x05, 0x00, 0x39, 0x30, 0x00, 0x00, 0x06, 0x00, 0x01, 0x00,
    0x02, 0x00, 0x00, 0x00, 0x08, 0x00, 0x03, 0x00, 0xc0, 0x00, 0x02, 0x03,
];

const NLMON_SET_LIMITS_REQUEST: &[u8] = &[
    0x05, 0x01, 0x00, 0x00, 0x08, 0x00, 0x02, 0x00, 0x02, 0x00, 0x00, 0x00,
    0x08, 0x00, 0x03, 0x00, 0x04, 0x00, 0x00, 0x00,
];

const NLMON_GET_LIMITS_REQUEST: &[u8] = &[0x06, 0x01, 0x00, 0x00];

const NLMON_GET_LIMITS_REPLY: &[u8] = &[
    0x06, 0x01, 0x00, 0x00, 0x08, 0x00, 0x02, 0x00, 0x02, 0x00, 0x00, 0x00,
    0x08, 0x00, 0x03, 0x00, 0x04, 0x00, 0x00, 0x00,
];

#[cfg(not(target_endian = "big"))]
#[test]
fn test_nlmon_get_addr_dump_request_round_trip() {
    assert_parse_and_emit(
        NLMON_GET_ADDR_REQUEST,
        &MptcpPathManagerMessage {
            cmd: MptcpPathManagerCmd::AddressGet,
            attributes: vec![],
        },
    );
}

#[cfg(not(target_endian = "big"))]
#[test]
fn test_nlmon_get_addr_dump_reply_id1_round_trip() {
    assert_parse_and_emit(
        NLMON_GET_ADDR_ID1_REPLY,
        &MptcpPathManagerMessage {
            cmd: MptcpPathManagerCmd::AddressGet,
            attributes: vec![MptcpPathManagerAttr::Address(vec![
                MptcpPathManagerAddressAttr::Family(MptcpAddressFamily::Inet),
                MptcpPathManagerAddressAttr::Port(0),
                MptcpPathManagerAddressAttr::Id(1),
                MptcpPathManagerAddressAttr::Flags(
                    MptcpPathManagerAddressFlags::Signal
                        | MptcpPathManagerAddressFlags::Subflow
                        | MptcpPathManagerAddressFlags::Backup
                        | MptcpPathManagerAddressFlags::Laminar,
                ),
                MptcpPathManagerAddressAttr::IfIndex(1),
                MptcpPathManagerAddressAttr::Addr4(
                    "192.0.2.1".parse().unwrap(),
                ),
            ])],
        },
    );
}

#[cfg(not(target_endian = "big"))]
#[test]
fn test_nlmon_get_addr_dump_reply_id2_round_trip() {
    assert_parse_and_emit(
        NLMON_GET_ADDR_ID2_REPLY,
        &MptcpPathManagerMessage {
            cmd: MptcpPathManagerCmd::AddressGet,
            attributes: vec![MptcpPathManagerAttr::Address(vec![
                MptcpPathManagerAddressAttr::Family(MptcpAddressFamily::Inet),
                MptcpPathManagerAddressAttr::Port(0),
                MptcpPathManagerAddressAttr::Id(2),
                MptcpPathManagerAddressAttr::Flags(
                    MptcpPathManagerAddressFlags::Subflow
                        | MptcpPathManagerAddressFlags::Fullmesh,
                ),
                MptcpPathManagerAddressAttr::Addr4(
                    "192.0.2.2".parse().unwrap(),
                ),
            ])],
        },
    );
}

#[cfg(not(target_endian = "big"))]
#[test]
fn test_nlmon_get_addr_dump_reply_id3_round_trip() {
    assert_parse_and_emit(
        NLMON_GET_ADDR_ID3_REPLY,
        &MptcpPathManagerMessage {
            cmd: MptcpPathManagerCmd::AddressGet,
            attributes: vec![MptcpPathManagerAttr::Address(vec![
                MptcpPathManagerAddressAttr::Family(MptcpAddressFamily::Inet6),
                MptcpPathManagerAddressAttr::Port(0),
                MptcpPathManagerAddressAttr::Id(3),
                MptcpPathManagerAddressAttr::Flags(
                    MptcpPathManagerAddressFlags::Signal
                        | MptcpPathManagerAddressFlags::Laminar,
                ),
                MptcpPathManagerAddressAttr::Addr6(
                    "2001:db8::1".parse().unwrap(),
                ),
            ])],
        },
    );
}

#[cfg(not(target_endian = "big"))]
#[test]
fn test_nlmon_get_addr_dump_reply_id4_round_trip() {
    assert_parse_and_emit(
        NLMON_GET_ADDR_ID4_REPLY,
        &MptcpPathManagerMessage {
            cmd: MptcpPathManagerCmd::AddressGet,
            attributes: vec![MptcpPathManagerAttr::Address(vec![
                MptcpPathManagerAddressAttr::Family(MptcpAddressFamily::Inet),
                MptcpPathManagerAddressAttr::Port(12345),
                MptcpPathManagerAddressAttr::Id(4),
                MptcpPathManagerAddressAttr::Flags(
                    MptcpPathManagerAddressFlags::Signal,
                ),
                MptcpPathManagerAddressAttr::Addr4(
                    "192.0.2.3".parse().unwrap(),
                ),
            ])],
        },
    );
}

#[cfg(not(target_endian = "big"))]
#[test]
fn test_nlmon_get_addr_single_request_round_trip() {
    assert_parse_and_emit(
        NLMON_GET_ADDR_SINGLE_REQUEST,
        &MptcpPathManagerMessage {
            cmd: MptcpPathManagerCmd::AddressGet,
            attributes: vec![MptcpPathManagerAttr::Address(vec![
                MptcpPathManagerAddressAttr::Id(1),
            ])],
        },
    );
}

#[cfg(not(target_endian = "big"))]
#[test]
fn test_nlmon_get_addr_single_reply_round_trip() {
    assert_parse_and_emit(
        NLMON_GET_ADDR_ID1_REPLY,
        &MptcpPathManagerMessage {
            cmd: MptcpPathManagerCmd::AddressGet,
            attributes: vec![MptcpPathManagerAttr::Address(vec![
                MptcpPathManagerAddressAttr::Family(MptcpAddressFamily::Inet),
                MptcpPathManagerAddressAttr::Port(0),
                MptcpPathManagerAddressAttr::Id(1),
                MptcpPathManagerAddressAttr::Flags(
                    MptcpPathManagerAddressFlags::Signal
                        | MptcpPathManagerAddressFlags::Subflow
                        | MptcpPathManagerAddressFlags::Backup
                        | MptcpPathManagerAddressFlags::Laminar,
                ),
                MptcpPathManagerAddressAttr::IfIndex(1),
                MptcpPathManagerAddressAttr::Addr4(
                    "192.0.2.1".parse().unwrap(),
                ),
            ])],
        },
    );
}

#[test]
fn test_addr_remote_is_nested_and_round_trips() {
    let message = MptcpPathManagerMessage {
        cmd: MptcpPathManagerCmd::LimitsGet,
        attributes: vec![MptcpPathManagerAttr::AddrRemote(vec![
            MptcpPathManagerAddressAttr::Family(MptcpAddressFamily::Inet),
            MptcpPathManagerAddressAttr::Id(7),
            MptcpPathManagerAddressAttr::Addr4("192.0.2.7".parse().unwrap()),
        ])],
    };
    assert_eq!(message.attributes[0].kind(), 6 | NLA_F_NESTED);
    let mut raw = Vec::new();
    message.emit(&mut raw).unwrap();
    let parsed = MptcpPathManagerMessage::parse_with_param(
        &raw,
        GenlHeader {
            cmd: message.cmd.into(),
            version: MptcpPathManagerMessage::outbound_version(),
        },
    )
    .unwrap();
    assert_eq!(parsed, message);
}

#[cfg(not(target_endian = "big"))]
#[test]
fn test_nlmon_add_addr_id1_request_round_trip() {
    assert_parse_and_emit(
        NLMON_ADD_ADDR_ID1_REQUEST,
        &MptcpPathManagerMessage {
            cmd: MptcpPathManagerCmd::AddressAdd,
            attributes: vec![MptcpPathManagerAttr::Address(vec![
                MptcpPathManagerAddressAttr::Id(1),
                MptcpPathManagerAddressAttr::Flags(
                    MptcpPathManagerAddressFlags::Signal
                        | MptcpPathManagerAddressFlags::Subflow
                        | MptcpPathManagerAddressFlags::Backup
                        | MptcpPathManagerAddressFlags::Laminar,
                ),
                MptcpPathManagerAddressAttr::IfIndex(1),
                MptcpPathManagerAddressAttr::Family(MptcpAddressFamily::Inet),
                MptcpPathManagerAddressAttr::Addr4(
                    "192.0.2.1".parse().unwrap(),
                ),
            ])],
        },
    );
}

#[cfg(not(target_endian = "big"))]
#[test]
fn test_nlmon_add_addr_id2_request_round_trip() {
    assert_parse_and_emit(
        NLMON_ADD_ADDR_ID2_REQUEST,
        &MptcpPathManagerMessage {
            cmd: MptcpPathManagerCmd::AddressAdd,
            attributes: vec![MptcpPathManagerAttr::Address(vec![
                MptcpPathManagerAddressAttr::Id(2),
                MptcpPathManagerAddressAttr::Flags(
                    MptcpPathManagerAddressFlags::Subflow
                        | MptcpPathManagerAddressFlags::Fullmesh,
                ),
                MptcpPathManagerAddressAttr::Family(MptcpAddressFamily::Inet),
                MptcpPathManagerAddressAttr::Addr4(
                    "192.0.2.2".parse().unwrap(),
                ),
            ])],
        },
    );
}

#[cfg(not(target_endian = "big"))]
#[test]
fn test_nlmon_add_addr_id3_request_round_trip() {
    assert_parse_and_emit(
        NLMON_ADD_ADDR_ID3_REQUEST,
        &MptcpPathManagerMessage {
            cmd: MptcpPathManagerCmd::AddressAdd,
            attributes: vec![MptcpPathManagerAttr::Address(vec![
                MptcpPathManagerAddressAttr::Id(3),
                MptcpPathManagerAddressAttr::Flags(
                    MptcpPathManagerAddressFlags::Signal
                        | MptcpPathManagerAddressFlags::Laminar,
                ),
                MptcpPathManagerAddressAttr::Family(MptcpAddressFamily::Inet6),
                MptcpPathManagerAddressAttr::Addr6(
                    "2001:db8::1".parse().unwrap(),
                ),
            ])],
        },
    );
}

#[cfg(not(target_endian = "big"))]
#[test]
fn test_nlmon_add_addr_id4_request_round_trip() {
    assert_parse_and_emit(
        NLMON_ADD_ADDR_ID4_REQUEST,
        &MptcpPathManagerMessage {
            cmd: MptcpPathManagerCmd::AddressAdd,
            attributes: vec![MptcpPathManagerAttr::Address(vec![
                MptcpPathManagerAddressAttr::Id(4),
                MptcpPathManagerAddressAttr::Flags(
                    MptcpPathManagerAddressFlags::Signal,
                ),
                MptcpPathManagerAddressAttr::Port(12345),
                MptcpPathManagerAddressAttr::Family(MptcpAddressFamily::Inet),
                MptcpPathManagerAddressAttr::Addr4(
                    "192.0.2.3".parse().unwrap(),
                ),
            ])],
        },
    );
}

#[cfg(not(target_endian = "big"))]
#[test]
fn test_nlmon_set_limits_request_round_trip() {
    assert_parse_and_emit(
        NLMON_SET_LIMITS_REQUEST,
        &MptcpPathManagerMessage {
            cmd: MptcpPathManagerCmd::LimitsSet,
            attributes: vec![
                MptcpPathManagerAttr::Limits(
                    MptcpPathManagerLimitsAttr::RcvAddAddrs(2),
                ),
                MptcpPathManagerAttr::Limits(
                    MptcpPathManagerLimitsAttr::Subflows(4),
                ),
            ],
        },
    );
}

#[cfg(not(target_endian = "big"))]
#[test]
fn test_nlmon_get_limits_request_round_trip() {
    assert_parse_and_emit(
        NLMON_GET_LIMITS_REQUEST,
        &MptcpPathManagerMessage {
            cmd: MptcpPathManagerCmd::LimitsGet,
            attributes: vec![],
        },
    );
}

#[cfg(not(target_endian = "big"))]
#[test]
fn test_nlmon_get_limits_reply_round_trip() {
    assert_parse_and_emit(
        NLMON_GET_LIMITS_REPLY,
        &MptcpPathManagerMessage {
            cmd: MptcpPathManagerCmd::LimitsGet,
            attributes: vec![
                MptcpPathManagerAttr::Limits(
                    MptcpPathManagerLimitsAttr::RcvAddAddrs(2),
                ),
                MptcpPathManagerAttr::Limits(
                    MptcpPathManagerLimitsAttr::Subflows(4),
                ),
            ],
        },
    );
}

#[test]
fn test_command_from_u8_preserves_unknown_values() {
    for cmd in [
        MptcpPathManagerCmd::Unspec,
        MptcpPathManagerCmd::AddressAdd,
        MptcpPathManagerCmd::AddressDel,
        MptcpPathManagerCmd::AddressGet,
        MptcpPathManagerCmd::AddressFlush,
        MptcpPathManagerCmd::LimitsSet,
        MptcpPathManagerCmd::LimitsGet,
        MptcpPathManagerCmd::FlagsSet,
        MptcpPathManagerCmd::Announce,
        MptcpPathManagerCmd::Remove,
        MptcpPathManagerCmd::SubflowCreate,
        MptcpPathManagerCmd::SubflowDestroy,
    ] {
        assert_eq!(MptcpPathManagerCmd::from(u8::from(cmd)), cmd);
    }
    assert_eq!(
        MptcpPathManagerCmd::from(42),
        MptcpPathManagerCmd::Other(42)
    );
    assert_eq!(u8::from(MptcpPathManagerCmd::Other(42)), 42);
}

#[test]
fn test_unknown_command_and_attribute_round_trip() {
    let message = MptcpPathManagerMessage {
        cmd: MptcpPathManagerCmd::Other(42),
        attributes: vec![MptcpPathManagerAttr::Other(DefaultNla::new(
            99,
            vec![1, 2, 3, 4],
        ))],
    };
    let mut raw = Vec::new();
    GenlHeader {
        cmd: 42,
        version: MptcpPathManagerMessage::outbound_version(),
    }
    .emit(&mut raw)
    .unwrap();
    message.emit(&mut raw).unwrap();
    assert_parse_and_emit(&raw, &message);
}

#[test]
fn test_error_source_is_preserved() {
    use std::error::Error;

    use genetlink::GenetlinkError;
    use netlink_packet_core::ErrorMessage;

    use crate::MptcpPathManagerError;

    let err = MptcpPathManagerError::from(GenetlinkError::NetlinkError(
        ErrorMessage::new(-22, Vec::new(), Vec::new()),
    ));
    assert!(err.source().is_some());
    assert!(matches!(err, MptcpPathManagerError::Genetlink(_)));

    let err = MptcpPathManagerError::NetlinkError(ErrorMessage::new(
        -22,
        Vec::new(),
        Vec::new(),
    ));
    assert!(err.source().is_some());
}

#[test]
fn test_done_message_error_is_not_reported_as_bug() {
    use netlink_packet_core::{
        DoneMessage, NetlinkHeader, NetlinkMessage, NetlinkPayload,
    };

    use crate::{try_mptcp, MptcpPathManagerError};

    fn parse_reply(
        msg: Result<
            NetlinkMessage<GenlMessage<MptcpPathManagerMessage>>,
            genetlink::GenetlinkError,
        >,
    ) -> Result<GenlMessage<MptcpPathManagerMessage>, MptcpPathManagerError>
    {
        Ok(try_mptcp!(msg))
    }

    let msg = NetlinkMessage::new(
        NetlinkHeader::default(),
        NetlinkPayload::Done(DoneMessage::new(-5)),
    );
    assert!(matches!(
        parse_reply(Ok(msg)),
        Err(MptcpPathManagerError::NetlinkDumpError(-5))
    ));
}

#[test]
fn test_top_level_token_and_loc_id_round_trip() {
    let message = MptcpPathManagerMessage {
        cmd: MptcpPathManagerCmd::Remove,
        attributes: vec![
            MptcpPathManagerAttr::Token(0x0102_0304),
            MptcpPathManagerAttr::LocId(7),
        ],
    };
    assert_eq!(message.attributes[0].kind(), 4);
    assert_eq!(message.attributes[1].kind(), 5);
    let mut raw = Vec::new();
    GenlHeader {
        cmd: message.cmd.into(),
        version: MptcpPathManagerMessage::outbound_version(),
    }
    .emit(&mut raw)
    .unwrap();
    message.emit(&mut raw).unwrap();
    assert_parse_and_emit(&raw, &message);
}
