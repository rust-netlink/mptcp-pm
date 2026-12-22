// SPDX-License-Identifier: MIT

mod add;
mod attr;
pub(crate) mod builder;
mod del;
mod flush;
mod get;
mod handle;
mod set_flags;

pub use add::MptcpPathManagerAddressAddRequest;
pub use attr::{
    MptcpAddressFamily, MptcpPathManagerAddressAttr,
    MptcpPathManagerAddressFlags,
};
pub use del::MptcpPathManagerAddressDelRequest;
pub use flush::MptcpPathManagerAddressFlushRequest;
pub use get::MptcpPathManagerAddressGetRequest;
pub use handle::MptcpPathManagerAddressHandle;
pub use set_flags::MptcpPathManagerAddressSetFlagsRequest;

pub type MptcpPathManagerAddressDeleteRequest =
    MptcpPathManagerAddressDelRequest;

pub(crate) use builder::AddressAttrs;
