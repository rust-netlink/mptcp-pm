// SPDX-License-Identifier: MIT

use netlink_packet_core::{
    DecodeError, EmitWriter, Emitable, EncodeError, ErrorContext, NlasIterator,
    Parseable, ParseableParametrized,
};
use netlink_packet_generic::{GenlFamily, GenlHeader};

use super::attr::MptcpPathManagerEventAttr;

const MPTCP_EVENT_UNSPEC: u8 = 0;
const MPTCP_EVENT_CREATED: u8 = 1;
const MPTCP_EVENT_ESTABLISHED: u8 = 2;
const MPTCP_EVENT_CLOSED: u8 = 3;
const MPTCP_EVENT_ANNOUNCED: u8 = 6;
const MPTCP_EVENT_REMOVED: u8 = 7;
const MPTCP_EVENT_SUB_ESTABLISHED: u8 = 10;
const MPTCP_EVENT_SUB_CLOSED: u8 = 11;
const MPTCP_EVENT_SUB_PRIORITY: u8 = 13;
const MPTCP_EVENT_LISTENER_CREATED: u8 = 15;
const MPTCP_EVENT_LISTENER_CLOSED: u8 = 16;

/// Event type carried in the generic netlink command field of an MPTCP event
/// (`MPTCP_EVENT_*`).
///
/// Event values overlap the `MPTCP_PM_CMD_*` command values, so they are kept
/// in a separate type from [`crate::MptcpPathManagerCmd`].
#[derive(Debug, PartialEq, Eq, Clone, Copy, Default)]
#[non_exhaustive]
pub enum MptcpPathManagerEventType {
    #[default]
    Unspec,
    Created,
    Established,
    Closed,
    Announced,
    Removed,
    SubflowEstablished,
    SubflowClosed,
    SubflowPriority,
    ListenerCreated,
    ListenerClosed,
    Other(u8),
}

impl From<MptcpPathManagerEventType> for u8 {
    fn from(event: MptcpPathManagerEventType) -> Self {
        match event {
            MptcpPathManagerEventType::Unspec => MPTCP_EVENT_UNSPEC,
            MptcpPathManagerEventType::Created => MPTCP_EVENT_CREATED,
            MptcpPathManagerEventType::Established => MPTCP_EVENT_ESTABLISHED,
            MptcpPathManagerEventType::Closed => MPTCP_EVENT_CLOSED,
            MptcpPathManagerEventType::Announced => MPTCP_EVENT_ANNOUNCED,
            MptcpPathManagerEventType::Removed => MPTCP_EVENT_REMOVED,
            MptcpPathManagerEventType::SubflowEstablished => {
                MPTCP_EVENT_SUB_ESTABLISHED
            }
            MptcpPathManagerEventType::SubflowClosed => MPTCP_EVENT_SUB_CLOSED,
            MptcpPathManagerEventType::SubflowPriority => {
                MPTCP_EVENT_SUB_PRIORITY
            }
            MptcpPathManagerEventType::ListenerCreated => {
                MPTCP_EVENT_LISTENER_CREATED
            }
            MptcpPathManagerEventType::ListenerClosed => {
                MPTCP_EVENT_LISTENER_CLOSED
            }
            MptcpPathManagerEventType::Other(event) => event,
        }
    }
}

impl From<u8> for MptcpPathManagerEventType {
    fn from(event: u8) -> Self {
        match event {
            MPTCP_EVENT_UNSPEC => Self::Unspec,
            MPTCP_EVENT_CREATED => Self::Created,
            MPTCP_EVENT_ESTABLISHED => Self::Established,
            MPTCP_EVENT_CLOSED => Self::Closed,
            MPTCP_EVENT_ANNOUNCED => Self::Announced,
            MPTCP_EVENT_REMOVED => Self::Removed,
            MPTCP_EVENT_SUB_ESTABLISHED => Self::SubflowEstablished,
            MPTCP_EVENT_SUB_CLOSED => Self::SubflowClosed,
            MPTCP_EVENT_SUB_PRIORITY => Self::SubflowPriority,
            MPTCP_EVENT_LISTENER_CREATED => Self::ListenerCreated,
            MPTCP_EVENT_LISTENER_CLOSED => Self::ListenerClosed,
            event => Self::Other(event),
        }
    }
}

/// An MPTCP event message received from the `mptcp_pm_events` multicast group
/// of the `mptcp_pm` generic netlink family.
///
/// This is a separate payload type from [`crate::MptcpPathManagerMessage`]
/// because `MPTCP_EVENT_*` values overlap `MPTCP_PM_CMD_*` values.
#[derive(Debug, Default, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub struct MptcpPathManagerEvent {
    pub cmd: MptcpPathManagerEventType,
    pub attributes: Vec<MptcpPathManagerEventAttr>,
}

impl MptcpPathManagerEvent {
    /// Create an event message with no attributes.
    pub fn new(cmd: MptcpPathManagerEventType) -> Self {
        Self::from_parts(cmd, Vec::new())
    }

    /// Create an event message from its event type and attributes.
    pub fn from_parts(
        cmd: MptcpPathManagerEventType,
        attributes: Vec<MptcpPathManagerEventAttr>,
    ) -> Self {
        Self { cmd, attributes }
    }

    /// Replace the attributes of this event message.
    pub fn with_attributes(
        mut self,
        attributes: Vec<MptcpPathManagerEventAttr>,
    ) -> Self {
        self.attributes = attributes;
        self
    }
}

impl GenlFamily for MptcpPathManagerEvent {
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

impl Emitable for MptcpPathManagerEvent {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        self.attributes.as_slice().emit_nested(out)
    }
}

impl ParseableParametrized<[u8], GenlHeader> for MptcpPathManagerEvent {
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

fn parse_attributes(
    buffer: &[u8],
) -> Result<Vec<MptcpPathManagerEventAttr>, DecodeError> {
    let mut attributes = Vec::new();
    for nla in NlasIterator::new(buffer)? {
        attributes.push(
            MptcpPathManagerEventAttr::parse(&nla)
                .context("Failed to parse MPTCP event attribute")?,
        );
    }
    Ok(attributes)
}
