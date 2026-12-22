// SPDX-License-Identifier: MIT

#![cfg(any(feature = "tokio_socket", feature = "async_io_socket"))]

use std::net::{IpAddr, Ipv4Addr};
use std::process::Command;
use std::time::Duration;

use futures::{StreamExt, TryStreamExt};
use mptcp_pm::packet_core::NetlinkPayload;
use mptcp_pm::{
    MptcpAddressFamily, MptcpPathManagerAddressAttr,
    MptcpPathManagerAddressFlags, MptcpPathManagerAttr, MptcpPathManagerCmd,
    MptcpPathManagerError, MptcpPathManagerEvent, MptcpPathManagerEventAttr,
    MptcpPathManagerEventType, MptcpPathManagerMulticastGroup,
};

#[test]
fn test_high_level_mptcp_requests() {
    assert!(Command::new("sysctl")
        .arg("-w")
        .arg("net.mptcp.enabled=1")
        .status()
        .unwrap()
        .success());

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()
        .unwrap();
    rt.block_on(assert_high_level_requests());
}

async fn assert_high_level_requests() {
    let (connection, handle, _) = mptcp_pm::new_connection().unwrap();
    tokio::spawn(connection);

    // Verify the monitor connection constructors resolve and join the
    // `mptcp_pm_events` multicast group.
    let (monitor_conn, _monitor_handle, mut monitor_messages) =
        mptcp_pm::new_monitor_connection().unwrap();
    tokio::spawn(monitor_conn);
    let (multicast_conn, _multicast_handle, _multicast_messages) =
        mptcp_pm::new_multicast_connection(&[
            MptcpPathManagerMulticastGroup::Events,
        ])
        .unwrap();
    drop(multicast_conn);

    handle.address().flush().execute().await.unwrap();
    handle
        .limits()
        .set()
        .rcv_add_addrs(2)
        .subflows(4)
        .execute()
        .await
        .unwrap();

    handle
        .address()
        .add()
        .id(1)
        .address(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)))
        .flags(MptcpPathManagerAddressFlags::Signal)
        .execute()
        .await
        .unwrap();

    let msgs: Vec<_> = handle
        .address()
        .get()
        .id(1)
        .execute()
        .try_collect()
        .await
        .unwrap();
    assert_eq!(msgs.len(), 1);
    assert_eq!(msgs[0].cmd, MptcpPathManagerCmd::AddressGet);
    assert!(msgs[0].attributes.iter().any(|attr| matches!(
        attr,
        MptcpPathManagerAttr::Address(attrs)
            if attrs.contains(&MptcpPathManagerAddressAttr::Id(1))
                && attrs.contains(&MptcpPathManagerAddressAttr::Addr4(
                    Ipv4Addr::new(192, 0, 2, 1)
                ))
    )));

    handle
        .address()
        .set_flags()
        .id(1)
        .flags(MptcpPathManagerAddressFlags::Backup)
        .execute()
        .await
        .unwrap();

    let msgs: Vec<_> = handle
        .address()
        .get()
        .id(1)
        .execute()
        .try_collect()
        .await
        .unwrap();
    assert!(msgs[0].attributes.iter().any(|attr| matches!(
        attr,
        MptcpPathManagerAttr::Address(attrs)
            if attrs.iter().any(|attr| matches!(
                attr,
                MptcpPathManagerAddressAttr::Flags(flags)
                    if flags
                        .contains(MptcpPathManagerAddressFlags::Backup)
            ))
    )));

    handle.address().del().id(1).execute().await.unwrap();
    let err = handle
        .address()
        .get()
        .id(1)
        .execute()
        .try_collect::<Vec<_>>()
        .await
        .unwrap_err();
    assert!(matches!(err, MptcpPathManagerError::NetlinkError(_)));

    let limits: Vec<_> =
        handle.limits().get().execute().try_collect().await.unwrap();
    assert_eq!(limits.len(), 1);
    assert!(limits[0]
        .attributes
        .contains(&MptcpPathManagerAttr::RcvAddAddrs(2)));
    assert!(limits[0]
        .attributes
        .contains(&MptcpPathManagerAttr::Subflows(4)));

    handle.address().flush().execute().await.unwrap();

    // Adding an endpoint with a port creates an MPTCP listener which emits a
    // `LISTENER_CREATED` multicast event on `mptcp_pm_events`.
    handle
        .address()
        .add()
        .id(2)
        .address(IpAddr::V4(Ipv4Addr::LOCALHOST))
        .port(40000)
        .flags(MptcpPathManagerAddressFlags::Signal)
        .execute()
        .await
        .unwrap();
    let (message, _) =
        tokio::time::timeout(Duration::from_secs(2), monitor_messages.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
    let NetlinkPayload::InnerMessage(raw) = message.payload else {
        panic!("unexpected netlink payload: {:?}", message.payload);
    };
    let event = raw
        .parse_into_genlmsg::<MptcpPathManagerEvent>()
        .unwrap()
        .payload;
    assert_eq!(event.cmd, MptcpPathManagerEventType::ListenerCreated);
    assert_eq!(
        event.attributes,
        vec![
            MptcpPathManagerEventAttr::Family(MptcpAddressFamily::Inet),
            MptcpPathManagerEventAttr::SPort(40000),
            MptcpPathManagerEventAttr::SAddr4(Ipv4Addr::LOCALHOST),
        ]
    );
    handle.address().flush().execute().await.unwrap();

    // Userspace PM requests with an unknown token are rejected by the kernel.
    // Reaching that netlink error verifies that the token request types encode
    // and execute correctly.
    for result in [
        handle
            .userspace_pm()
            .announce(12345)
            .id(1)
            .address(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)))
            .execute()
            .await,
        handle
            .userspace_pm()
            .remove(12345)
            .loc_id(1)
            .execute()
            .await,
        handle
            .userspace_pm()
            .subflow_create(12345)
            .local_address(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)))
            .local_id(1)
            .remote_address(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)))
            .remote_port(50000)
            .execute()
            .await,
        handle
            .userspace_pm()
            .subflow_destroy(12345)
            .local_address(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)))
            .local_port(40000)
            .remote_address(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)))
            .remote_port(50000)
            .execute()
            .await,
    ] {
        assert!(matches!(
            result,
            Err(MptcpPathManagerError::NetlinkError(_))
        ));
    }
}
