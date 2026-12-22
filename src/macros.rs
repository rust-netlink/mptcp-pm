// SPDX-License-Identifier: MIT

#[macro_export]
macro_rules! try_mptcp {
    ($msg: expr) => {{
        use netlink_packet_core::{NetlinkMessage, NetlinkPayload};
        use $crate::MptcpPathManagerError;

        match $msg {
            Ok(msg) => {
                let (header, payload) = msg.into_parts();
                match payload {
                    NetlinkPayload::InnerMessage(msg) => msg.payload,
                    NetlinkPayload::Error(err) => {
                        return Err(MptcpPathManagerError::NetlinkError(err))
                    }
                    NetlinkPayload::Done(done) => {
                        let code = done.code.unwrap_or(0);
                        if code != 0 {
                            return Err(
                                MptcpPathManagerError::NetlinkDumpError(code),
                            );
                        }
                        return Err(MptcpPathManagerError::UnexpectedMessage(
                            NetlinkMessage::new(
                                header,
                                NetlinkPayload::Done(done),
                            ),
                        ));
                    }
                    _ => {
                        return Err(MptcpPathManagerError::UnexpectedMessage(
                            NetlinkMessage::new(header, payload),
                        ))
                    }
                }
            }
            Err(e) => return Err(e.into()),
        }
    }};
}
