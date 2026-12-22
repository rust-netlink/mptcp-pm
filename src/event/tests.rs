// SPDX-License-Identifier: MIT

use netlink_packet_core::{DefaultNla, Emitable, ParseableParametrized};
use netlink_packet_generic::{GenlFamily, GenlHeader};

use crate::{
    MptcpAddressFamily, MptcpPathManagerEvent, MptcpPathManagerEventAttr,
    MptcpPathManagerEventFlags, MptcpPathManagerEventType, MptcpResetReason,
};

/// Parse a captured generic netlink event and check that emitting it
/// reproduces the exact bytes.
fn assert_event_parse_and_emit(raw: &[u8], expected: &MptcpPathManagerEvent) {
    let header = GenlHeader::parse(raw).unwrap();
    assert_eq!(
        &MptcpPathManagerEvent::parse_with_param(&raw[4..], header).unwrap(),
        expected
    );
    let mut emitted = Vec::new();
    header.emit(&mut emitted).unwrap();
    expected.emit(&mut emitted).unwrap();
    assert_eq!(emitted, raw);
}

// All captures below were taken on Linux 7.3.9 with nlmon0 while
// `ip mptcp monitor` was subscribed to `mptcp_pm_events`. MPTCP connections
// were established over the loopback addresses 192.0.2.1 and 192.0.2.2, and
// endpoint changes / userspace PM operations triggered the events. The nlmon
// cooked header and the outer netlink message header are removed.

const NLMON_EVENT_LISTENER_CREATED: &[u8] = &[
    0x0f, 0x01, 0x00, 0x00, 0x06, 0x00, 0x02, 0x00, 0x02, 0x00, 0x00, 0x00,
    0x06, 0x00, 0x09, 0x00, 0x30, 0x39, 0x00, 0x00, 0x08, 0x00, 0x05, 0x00,
    0xc0, 0x00, 0x02, 0x01,
];

const NLMON_EVENT_CREATED_CLIENT: &[u8] = &[
    0x01, 0x01, 0x00, 0x00, 0x08, 0x00, 0x01, 0x00, 0x52, 0xe8, 0xae, 0xc9,
    0x06, 0x00, 0x02, 0x00, 0x02, 0x00, 0x00, 0x00, 0x08, 0x00, 0x05, 0x00,
    0xc0, 0x00, 0x02, 0x02, 0x08, 0x00, 0x07, 0x00, 0xc0, 0x00, 0x02, 0x01,
    0x06, 0x00, 0x09, 0x00, 0x80, 0x27, 0x00, 0x00, 0x06, 0x00, 0x0a, 0x00,
    0x30, 0x39, 0x00, 0x00, 0x05, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x05, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00,
];

const NLMON_EVENT_CREATED_SERVER: &[u8] = &[
    0x01, 0x01, 0x00, 0x00, 0x08, 0x00, 0x01, 0x00, 0x52, 0xac, 0xea, 0x90,
    0x05, 0x00, 0x12, 0x00, 0x01, 0x00, 0x00, 0x00, 0x06, 0x00, 0x0d, 0x00,
    0x02, 0x00, 0x00, 0x00, 0x06, 0x00, 0x02, 0x00, 0x02, 0x00, 0x00, 0x00,
    0x08, 0x00, 0x05, 0x00, 0xc0, 0x00, 0x02, 0x01, 0x08, 0x00, 0x07, 0x00,
    0xc0, 0x00, 0x02, 0x02, 0x06, 0x00, 0x09, 0x00, 0x30, 0x39, 0x00, 0x00,
    0x06, 0x00, 0x0a, 0x00, 0x80, 0x27, 0x00, 0x00, 0x05, 0x00, 0x03, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x05, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00,
];

const NLMON_EVENT_ESTABLISHED: &[u8] = &[
    0x02, 0x01, 0x00, 0x00, 0x08, 0x00, 0x01, 0x00, 0x32, 0x1f, 0x83, 0xfb,
    0x06, 0x00, 0x02, 0x00, 0x02, 0x00, 0x00, 0x00, 0x08, 0x00, 0x05, 0x00,
    0xc0, 0x00, 0x02, 0x02, 0x08, 0x00, 0x07, 0x00, 0xc0, 0x00, 0x02, 0x01,
    0x06, 0x00, 0x09, 0x00, 0xaf, 0x79, 0x00, 0x00, 0x06, 0x00, 0x0a, 0x00,
    0x30, 0x39, 0x00, 0x00, 0x05, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x05, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00,
];

const NLMON_EVENT_CLOSED: &[u8] = &[
    0x03, 0x01, 0x00, 0x00, 0x08, 0x00, 0x01, 0x00, 0x52, 0xe8, 0xae, 0xc9,
];

const NLMON_EVENT_ANNOUNCED: &[u8] = &[
    0x06, 0x01, 0x00, 0x00, 0x08, 0x00, 0x01, 0x00, 0x52, 0xac, 0xea, 0x90,
    0x05, 0x00, 0x04, 0x00, 0x01, 0x00, 0x00, 0x00, 0x06, 0x00, 0x0a, 0x00,
    0xc3, 0x50, 0x00, 0x00, 0x08, 0x00, 0x07, 0x00, 0xc0, 0x00, 0x02, 0x02,
];

const NLMON_EVENT_REMOVED: &[u8] = &[
    0x07, 0x01, 0x00, 0x00, 0x08, 0x00, 0x01, 0x00, 0x6c, 0xcc, 0xae, 0xbf,
    0x05, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00,
];

const NLMON_EVENT_SUB_ESTABLISHED: &[u8] = &[
    0x0a, 0x01, 0x00, 0x00, 0x08, 0x00, 0x01, 0x00, 0x52, 0xac, 0xea, 0x90,
    0x06, 0x00, 0x02, 0x00, 0x02, 0x00, 0x00, 0x00, 0x08, 0x00, 0x05, 0x00,
    0xc0, 0x00, 0x02, 0x01, 0x08, 0x00, 0x07, 0x00, 0xc0, 0x00, 0x02, 0x02,
    0x06, 0x00, 0x09, 0x00, 0xc7, 0xd5, 0x00, 0x00, 0x06, 0x00, 0x0a, 0x00,
    0xc3, 0x50, 0x00, 0x00, 0x05, 0x00, 0x03, 0x00, 0x17, 0x00, 0x00, 0x00,
    0x05, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05, 0x00, 0x0b, 0x00,
    0x00, 0x00, 0x00, 0x00,
];

const NLMON_EVENT_SUB_CLOSED: &[u8] = &[
    0x0b, 0x01, 0x00, 0x00, 0x08, 0x00, 0x01, 0x00, 0x32, 0x1f, 0x83, 0xfb,
    0x06, 0x00, 0x02, 0x00, 0x02, 0x00, 0x00, 0x00, 0x08, 0x00, 0x05, 0x00,
    0xc0, 0x00, 0x02, 0x02, 0x08, 0x00, 0x07, 0x00, 0xc0, 0x00, 0x02, 0x02,
    0x06, 0x00, 0x09, 0x00, 0x99, 0x4f, 0x00, 0x00, 0x06, 0x00, 0x0a, 0x00,
    0x30, 0x39, 0x00, 0x00, 0x05, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x05, 0x00, 0x04, 0x00, 0x02, 0x00, 0x00, 0x00, 0x05, 0x00, 0x0b, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x05, 0x00, 0x0c, 0x00, 0x6f, 0x00, 0x00, 0x00,
];

const NLMON_EVENT_SUB_PRIORITY: &[u8] = &[
    0x0d, 0x01, 0x00, 0x00, 0x08, 0x00, 0x01, 0x00, 0x32, 0x1f, 0x83, 0xfb,
    0x06, 0x00, 0x02, 0x00, 0x02, 0x00, 0x00, 0x00, 0x08, 0x00, 0x05, 0x00,
    0xc0, 0x00, 0x02, 0x02, 0x08, 0x00, 0x07, 0x00, 0xc0, 0x00, 0x02, 0x01,
    0x06, 0x00, 0x09, 0x00, 0xaf, 0x79, 0x00, 0x00, 0x06, 0x00, 0x0a, 0x00,
    0x30, 0x39, 0x00, 0x00, 0x05, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x05, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05, 0x00, 0x0b, 0x00,
    0x01, 0x00, 0x00, 0x00,
];

const NLMON_EVENT_LISTENER_CLOSED: &[u8] = &[
    0x10, 0x01, 0x00, 0x00, 0x06, 0x00, 0x02, 0x00, 0x02, 0x00, 0x00, 0x00,
    0x06, 0x00, 0x09, 0x00, 0xc3, 0x50, 0x00, 0x00, 0x08, 0x00, 0x05, 0x00,
    0xc0, 0x00, 0x02, 0x02,
];

#[test]
fn test_nlmon_event_listener_created_round_trip() {
    assert_event_parse_and_emit(
        NLMON_EVENT_LISTENER_CREATED,
        &MptcpPathManagerEvent {
            cmd: MptcpPathManagerEventType::ListenerCreated,
            attributes: vec![
                MptcpPathManagerEventAttr::Family(MptcpAddressFamily::Inet),
                MptcpPathManagerEventAttr::SPort(12345),
                MptcpPathManagerEventAttr::SAddr4("192.0.2.1".parse().unwrap()),
            ],
        },
    );
}

#[test]
fn test_nlmon_event_created_client_round_trip() {
    assert_event_parse_and_emit(
        NLMON_EVENT_CREATED_CLIENT,
        &MptcpPathManagerEvent {
            cmd: MptcpPathManagerEventType::Created,
            attributes: vec![
                MptcpPathManagerEventAttr::Token(0xc9ae_e852),
                MptcpPathManagerEventAttr::Family(MptcpAddressFamily::Inet),
                MptcpPathManagerEventAttr::SAddr4("192.0.2.2".parse().unwrap()),
                MptcpPathManagerEventAttr::DAddr4("192.0.2.1".parse().unwrap()),
                MptcpPathManagerEventAttr::SPort(32807),
                MptcpPathManagerEventAttr::DPort(12345),
                MptcpPathManagerEventAttr::LocId(0),
                MptcpPathManagerEventAttr::RemId(0),
            ],
        },
    );
}

#[test]
fn test_nlmon_event_created_server_round_trip() {
    assert_event_parse_and_emit(
        NLMON_EVENT_CREATED_SERVER,
        &MptcpPathManagerEvent {
            cmd: MptcpPathManagerEventType::Created,
            attributes: vec![
                MptcpPathManagerEventAttr::Token(0x90ea_ac52),
                MptcpPathManagerEventAttr::ServerSide(1),
                MptcpPathManagerEventAttr::Flags(
                    MptcpPathManagerEventFlags::ServerSide,
                ),
                MptcpPathManagerEventAttr::Family(MptcpAddressFamily::Inet),
                MptcpPathManagerEventAttr::SAddr4("192.0.2.1".parse().unwrap()),
                MptcpPathManagerEventAttr::DAddr4("192.0.2.2".parse().unwrap()),
                MptcpPathManagerEventAttr::SPort(12345),
                MptcpPathManagerEventAttr::DPort(32807),
                MptcpPathManagerEventAttr::LocId(0),
                MptcpPathManagerEventAttr::RemId(0),
            ],
        },
    );
}

#[test]
fn test_nlmon_event_established_round_trip() {
    assert_event_parse_and_emit(
        NLMON_EVENT_ESTABLISHED,
        &MptcpPathManagerEvent {
            cmd: MptcpPathManagerEventType::Established,
            attributes: vec![
                MptcpPathManagerEventAttr::Token(0xfb83_1f32),
                MptcpPathManagerEventAttr::Family(MptcpAddressFamily::Inet),
                MptcpPathManagerEventAttr::SAddr4("192.0.2.2".parse().unwrap()),
                MptcpPathManagerEventAttr::DAddr4("192.0.2.1".parse().unwrap()),
                MptcpPathManagerEventAttr::SPort(44921),
                MptcpPathManagerEventAttr::DPort(12345),
                MptcpPathManagerEventAttr::LocId(0),
                MptcpPathManagerEventAttr::RemId(0),
            ],
        },
    );
}

#[test]
fn test_nlmon_event_closed_round_trip() {
    assert_event_parse_and_emit(
        NLMON_EVENT_CLOSED,
        &MptcpPathManagerEvent {
            cmd: MptcpPathManagerEventType::Closed,
            attributes: vec![MptcpPathManagerEventAttr::Token(0xc9ae_e852)],
        },
    );
}

#[test]
fn test_nlmon_event_announced_round_trip() {
    assert_event_parse_and_emit(
        NLMON_EVENT_ANNOUNCED,
        &MptcpPathManagerEvent {
            cmd: MptcpPathManagerEventType::Announced,
            attributes: vec![
                MptcpPathManagerEventAttr::Token(0x90ea_ac52),
                MptcpPathManagerEventAttr::RemId(1),
                MptcpPathManagerEventAttr::DPort(50000),
                MptcpPathManagerEventAttr::DAddr4("192.0.2.2".parse().unwrap()),
            ],
        },
    );
}

#[test]
fn test_nlmon_event_removed_round_trip() {
    assert_event_parse_and_emit(
        NLMON_EVENT_REMOVED,
        &MptcpPathManagerEvent {
            cmd: MptcpPathManagerEventType::Removed,
            attributes: vec![
                MptcpPathManagerEventAttr::Token(0xbfae_cc6c),
                MptcpPathManagerEventAttr::RemId(0),
            ],
        },
    );
}

#[test]
fn test_nlmon_event_sub_established_round_trip() {
    assert_event_parse_and_emit(
        NLMON_EVENT_SUB_ESTABLISHED,
        &MptcpPathManagerEvent {
            cmd: MptcpPathManagerEventType::SubflowEstablished,
            attributes: vec![
                MptcpPathManagerEventAttr::Token(0x90ea_ac52),
                MptcpPathManagerEventAttr::Family(MptcpAddressFamily::Inet),
                MptcpPathManagerEventAttr::SAddr4("192.0.2.1".parse().unwrap()),
                MptcpPathManagerEventAttr::DAddr4("192.0.2.2".parse().unwrap()),
                MptcpPathManagerEventAttr::SPort(51157),
                MptcpPathManagerEventAttr::DPort(50000),
                MptcpPathManagerEventAttr::LocId(23),
                MptcpPathManagerEventAttr::RemId(0),
                MptcpPathManagerEventAttr::Backup(0),
            ],
        },
    );
}

#[test]
fn test_nlmon_event_sub_closed_round_trip() {
    assert_event_parse_and_emit(
        NLMON_EVENT_SUB_CLOSED,
        &MptcpPathManagerEvent {
            cmd: MptcpPathManagerEventType::SubflowClosed,
            attributes: vec![
                MptcpPathManagerEventAttr::Token(0xfb83_1f32),
                MptcpPathManagerEventAttr::Family(MptcpAddressFamily::Inet),
                MptcpPathManagerEventAttr::SAddr4("192.0.2.2".parse().unwrap()),
                MptcpPathManagerEventAttr::DAddr4("192.0.2.2".parse().unwrap()),
                MptcpPathManagerEventAttr::SPort(39247),
                MptcpPathManagerEventAttr::DPort(12345),
                MptcpPathManagerEventAttr::LocId(0),
                MptcpPathManagerEventAttr::RemId(2),
                MptcpPathManagerEventAttr::Backup(0),
                MptcpPathManagerEventAttr::Error(111),
            ],
        },
    );
}

#[test]
fn test_nlmon_event_sub_priority_round_trip() {
    assert_event_parse_and_emit(
        NLMON_EVENT_SUB_PRIORITY,
        &MptcpPathManagerEvent {
            cmd: MptcpPathManagerEventType::SubflowPriority,
            attributes: vec![
                MptcpPathManagerEventAttr::Token(0xfb83_1f32),
                MptcpPathManagerEventAttr::Family(MptcpAddressFamily::Inet),
                MptcpPathManagerEventAttr::SAddr4("192.0.2.2".parse().unwrap()),
                MptcpPathManagerEventAttr::DAddr4("192.0.2.1".parse().unwrap()),
                MptcpPathManagerEventAttr::SPort(44921),
                MptcpPathManagerEventAttr::DPort(12345),
                MptcpPathManagerEventAttr::LocId(0),
                MptcpPathManagerEventAttr::RemId(0),
                MptcpPathManagerEventAttr::Backup(1),
            ],
        },
    );
}

#[test]
fn test_nlmon_event_listener_closed_round_trip() {
    assert_event_parse_and_emit(
        NLMON_EVENT_LISTENER_CLOSED,
        &MptcpPathManagerEvent {
            cmd: MptcpPathManagerEventType::ListenerClosed,
            attributes: vec![
                MptcpPathManagerEventAttr::Family(MptcpAddressFamily::Inet),
                MptcpPathManagerEventAttr::SPort(50000),
                MptcpPathManagerEventAttr::SAddr4("192.0.2.2".parse().unwrap()),
            ],
        },
    );
}

#[test]
fn test_remaining_event_attributes_round_trip() {
    let event = MptcpPathManagerEvent::from_parts(
        MptcpPathManagerEventType::SubflowClosed,
        vec![
            MptcpPathManagerEventAttr::Token(0x1234_5678),
            MptcpPathManagerEventAttr::Family(MptcpAddressFamily::Inet6),
            MptcpPathManagerEventAttr::LocId(2),
            MptcpPathManagerEventAttr::RemId(3),
            MptcpPathManagerEventAttr::SAddr4("192.0.2.1".parse().unwrap()),
            MptcpPathManagerEventAttr::SAddr6("2001:db8::1".parse().unwrap()),
            MptcpPathManagerEventAttr::DAddr4("192.0.2.2".parse().unwrap()),
            MptcpPathManagerEventAttr::DAddr6("2001:db8::2".parse().unwrap()),
            MptcpPathManagerEventAttr::SPort(40000),
            MptcpPathManagerEventAttr::DPort(50000),
            MptcpPathManagerEventAttr::Backup(1),
            MptcpPathManagerEventAttr::Error(104),
            MptcpPathManagerEventAttr::Flags(
                MptcpPathManagerEventFlags::from_bits_retain(0x8003),
            ),
            MptcpPathManagerEventAttr::Timeout(30),
            MptcpPathManagerEventAttr::IfIndex(4),
            MptcpPathManagerEventAttr::ResetReason(MptcpResetReason::Other(99)),
            MptcpPathManagerEventAttr::ResetFlags(0x1234),
            MptcpPathManagerEventAttr::ServerSide(1),
            MptcpPathManagerEventAttr::Other(DefaultNla::new(
                200,
                vec![1, 2, 3],
            )),
        ],
    );
    let mut raw = Vec::new();
    GenlHeader {
        cmd: event.cmd.into(),
        version: MptcpPathManagerEvent::outbound_version(),
    }
    .emit(&mut raw)
    .unwrap();
    event.emit(&mut raw).unwrap();
    assert_event_parse_and_emit(&raw, &event);
}

#[test]
fn test_unknown_event_type_and_attribute_round_trip() {
    let event =
        MptcpPathManagerEvent::new(MptcpPathManagerEventType::Other(42))
            .with_attributes(vec![MptcpPathManagerEventAttr::Other(
                DefaultNla::new(99, vec![0xaa, 0xbb]),
            )]);
    let mut raw = Vec::new();
    GenlHeader {
        cmd: 42,
        version: MptcpPathManagerEvent::outbound_version(),
    }
    .emit(&mut raw)
    .unwrap();
    event.emit(&mut raw).unwrap();
    assert_event_parse_and_emit(&raw, &event);
}

#[test]
fn test_event_type_conversions_preserve_unknown_values() {
    for event in [
        MptcpPathManagerEventType::Unspec,
        MptcpPathManagerEventType::Created,
        MptcpPathManagerEventType::Established,
        MptcpPathManagerEventType::Closed,
        MptcpPathManagerEventType::Announced,
        MptcpPathManagerEventType::Removed,
        MptcpPathManagerEventType::SubflowEstablished,
        MptcpPathManagerEventType::SubflowClosed,
        MptcpPathManagerEventType::SubflowPriority,
        MptcpPathManagerEventType::ListenerCreated,
        MptcpPathManagerEventType::ListenerClosed,
    ] {
        assert_eq!(MptcpPathManagerEventType::from(u8::from(event)), event);
    }
    assert_eq!(
        MptcpPathManagerEventType::from(42),
        MptcpPathManagerEventType::Other(42)
    );
    assert_eq!(u8::from(MptcpPathManagerEventType::Other(42)), 42);
}

#[test]
fn test_event_flags_preserve_unknown_bits() {
    let flags = MptcpPathManagerEventFlags::from(0xffff);
    assert!(flags.contains(MptcpPathManagerEventFlags::DenyJoinId0));
    assert!(flags.contains(MptcpPathManagerEventFlags::ServerSide));
    assert_eq!(u16::from(flags), 0xffff);
}

#[test]
fn test_reset_reason_conversions_preserve_unknown_values() {
    for reason in [
        MptcpResetReason::Unspec,
        MptcpResetReason::Mptcp,
        MptcpResetReason::Resource,
        MptcpResetReason::Prohibit,
        MptcpResetReason::Wq2Big,
        MptcpResetReason::BadPerf,
        MptcpResetReason::Middlebox,
    ] {
        assert_eq!(MptcpResetReason::from(u32::from(reason)), reason);
    }
    assert_eq!(MptcpResetReason::from(42), MptcpResetReason::Other(42));
    assert_eq!(u32::from(MptcpResetReason::Other(42)), 42);
}
