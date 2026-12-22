# TODO

Remaining 1.0 API decisions and feature work for `mptcp-pm`:

- [ ] Normalize public packet API naming before the 1.0 freeze:
  - Decide between `Attr` and `Attribute` suffixes for
    `MptcpPathManagerAttr`, `MptcpPathManagerAddressAttr`, and
    `MptcpPathManagerLimitsAttr`.
  - Rename `MptcpPathManagerMessage::nlas` to `attributes` if aligning
    with `netlink-packet-route` and the other generic-netlink crates.
  - Decide whether `MptcpPathManagerCmd` variants should use UAPI-aligned
    names (`GetAddr`, `AddAddr`, `GetLimits`, ...) instead of the current
    `AddressGet`/`LimitsGet` naming style.
- [ ] Decide whether to flatten `MptcpPathManagerLimitsAttr` into
  `MptcpPathManagerAttr` (`RcvAddAddrs`, `Subflows`) so the top-level
  attribute enum matches the flat wire format.
- [ ] Align high-level query execution with `rtnetlink`: return a
  synchronous `Stream<Item = Result<MptcpPathManagerMessage, _>>` instead
  of an async `TryStream<GenlMessage<MptcpPathManagerMessage>>`, and
  decide whether dump-only `address().get()` becomes `dump()` or grows
  an explicit lookup path.
- [ ] Add high-level request types for the remaining path-manager
  operations: address add/delete/flush/set-flags, limits set,
  announce/remove, subflow create/destroy, and userspace PM token
  handling. Add builders/filters for `GET_ADDR` by id/token.
- [ ] Add MPTCP event (`mptcp_pm_events`) multicast support and monitor
  connection constructors. Event command values overlap `MPTCP_PM_CMD_*`
  values, so events should use a distinct message type rather than being
  folded into `MptcpPathManagerMessage`.
- [ ] Expose any needed handle lifecycle helpers (for example
  `notify`, `closed`, and generic-netlink family cache invalidation) on
  `MptcpPathManagerHandle`.
- [ ] Add `MptcpPathManagerMessage` construction helpers (`new`,
  `from_parts`, `with_attributes`) and direct `Parseable<NlaBuffer>`
  support for `MptcpPathManagerAttr` if desired.
- [ ] Add public API snapshot tests and document the feature flags,
  error behavior, and packet/round-trip test coverage in the README.
