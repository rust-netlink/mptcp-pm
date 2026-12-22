// SPDX-License-Identifier: MIT

#![cfg(any(feature = "tokio_socket", feature = "async_io_socket"))]

use std::net::{IpAddr, Ipv4Addr};
use std::process::Command;

use futures::TryStreamExt;
use mptcp_pm::{
    MptcpPathManagerAddressAttr, MptcpPathManagerAddressFlags,
    MptcpPathManagerAttr, MptcpPathManagerCmd, MptcpPathManagerError,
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
        .build()
        .unwrap();
    rt.block_on(assert_high_level_requests());
}

async fn assert_high_level_requests() {
    let (connection, handle, _) = mptcp_pm::new_connection().unwrap();
    tokio::spawn(connection);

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
