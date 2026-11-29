# IANA destination-prefix source data

These CSV files were retrieved on 2026-11-22 from the official IANA IPv4 and
IPv6 Special-Purpose Address Registries. The registry pages report their most
recent update as 2025-10-09. HomeOS includes only rows with `Destination=True`
when building destination policy; `Globally Reachable` is interpreted using
longest-prefix matching. An empty or `N/A` global-reachability value is treated
as not globally reachable.

- https://www.iana.org/assignments/iana-ipv4-special-registry
- https://www.iana.org/assignments/iana-ipv6-special-registry

The source CSV is embedded into the egress service so policy generation works
offline. Refreshing either file requires reviewing the diff and updating the
prefix-policy tests.
