// SPDX-License-Identifier: MIT

mod announce;
mod handle;
mod remove;
mod subflow_create;
mod subflow_destroy;

pub use announce::MptcpPathManagerAnnounceRequest;
pub use handle::MptcpPathManagerUserspacePmHandle;
pub use remove::MptcpPathManagerRemoveRequest;
pub use subflow_create::MptcpPathManagerSubflowCreateRequest;
pub use subflow_destroy::MptcpPathManagerSubflowDestroyRequest;

use crate::{
    address::AddressAttrs, MptcpPathManagerAttr, MptcpPathManagerCmd,
    MptcpPathManagerMessage,
};

pub(crate) fn build_subflow_message(
    cmd: MptcpPathManagerCmd,
    token: u32,
    local: &AddressAttrs,
    remote: &AddressAttrs,
) -> MptcpPathManagerMessage {
    MptcpPathManagerMessage {
        cmd,
        attributes: vec![
            MptcpPathManagerAttr::Address(local.clone().into_attributes()),
            MptcpPathManagerAttr::AddrRemote(remote.clone().into_attributes()),
            MptcpPathManagerAttr::Token(token),
        ],
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        MptcpAddressFamily, MptcpPathManagerAddressAttr,
        MptcpPathManagerAddressFlags,
    };

    #[test]
    fn subflow_message_contains_local_remote_and_token() {
        let mut local = AddressAttrs::new();
        local.set_addr4("192.0.2.1".parse().unwrap());
        local.set_id(1);
        local.set_flags(MptcpPathManagerAddressFlags::Subflow);
        let mut remote = AddressAttrs::new();
        remote.set_addr4("192.0.2.2".parse().unwrap());
        remote.set_port(50000);
        let message = build_subflow_message(
            MptcpPathManagerCmd::SubflowCreate,
            12345,
            &local,
            &remote,
        );
        assert_eq!(message.cmd, MptcpPathManagerCmd::SubflowCreate);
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
                        MptcpPathManagerAddressFlags::Subflow
                    ),
                ]),
                MptcpPathManagerAttr::AddrRemote(vec![
                    MptcpPathManagerAddressAttr::Family(
                        MptcpAddressFamily::Inet
                    ),
                    MptcpPathManagerAddressAttr::Addr4(
                        "192.0.2.2".parse().unwrap()
                    ),
                    MptcpPathManagerAddressAttr::Port(50000),
                ]),
                MptcpPathManagerAttr::Token(12345),
            ]
        );
    }

    #[test]
    fn subflow_destroy_uses_destroy_command() {
        let message = build_subflow_message(
            MptcpPathManagerCmd::SubflowDestroy,
            1,
            &AddressAttrs::new(),
            &AddressAttrs::new(),
        );
        assert_eq!(message.cmd, MptcpPathManagerCmd::SubflowDestroy);
        assert_eq!(message.attributes.len(), 3);
    }
}
