# Mullvad VPN for Windows 10 Mobile (unofficial)

A port of the [Mullvad VPN app](https://github.com/mullvad/mullvadvpn-app) to Windows 10 Mobile.
It is not made or supported by Mullvad VPN AB.

Mullvad's own apps are a system service (Rust) with a separate user interface. A phone app can't
run a service or install a network driver, so this port is built the way Windows 10 Mobile allows:
a UWP app with a **VPN plug-in**, which Windows runs when the app's VPN profile connects.

- `native/mullvad_tun`: the WireGuard tunnel, a small C interface around the protocol core of
  [GotaTun](https://github.com/mullvad/gotatun), the WireGuard implementation Mullvad's apps use.
  Multihop works as in the original: the exit relay's tunnel runs inside the entry relay's.
- `native/gotatun`: GotaTun 0.8.2 with two additions (MPL-2.0, marked in the source): a pure Rust
  crypto backend (`rustcrypto`), because neither `ring` nor `aws-lc-rs` builds for 32-bit ARM
  Windows, and an `io` feature that the sockets and tokio runtime parts moved behind, so that the
  protocol core builds without them.
- `src/MullvadVpn.Tunnel`: the VPN plug-in (C#). Windows hands it packets; it passes them through
  the native library and keeps WireGuard's timers running.
- `src/MullvadVpn`: the app (C#/XAML): login, devices, the relay list and relay selection, VPN
  settings, following Mullvad's API client, relay selector and daemon.

## What works, what doesn't

Ported: login and account creation, device management, key rotation, the location list, relay
selection by weight, connect/disconnect, multihop, DNS content blockers, custom DNS, local network
sharing, port and MTU settings, voucher redemption.

Not ported yet: obfuscation (UDP-over-TCP, Shadowsocks, QUIC, LWO), DAITA, quantum-resistant
tunnels, relay filters (ownership, provider), auto-connect, API access methods, problem reports,
translations.

Not possible on this platform: a full kill switch. Windows 10 Mobile gives apps no way to block
traffic while the VPN is down. The "Kill switch (always-on VPN)" setting is this port's own
substitute: it makes the VPN profile always-on, so Windows connects the tunnel by itself at startup
and after a network change. A short gap remains before the tunnel is up. IPv6 is always routed into
the tunnel so that it can't go around it.

## Building

Needs Visual Studio 2022 with the UWP workload and the ARM build tools, Windows SDKs 10.0.16299
and 10.0.22621, and Rust's nightly toolchain with `rust-src` (the phone's target,
`thumbv7a-uwp-windows-msvc`, is tier 3).

    .\tools\build.ps1

produces `MullvadVpn_ARM.appx`, signed with a self-signed certificate made on first use, and the
framework packages it depends on in `Dependencies\arm`. Install them through the phone's Device
Portal.

The plug-in logs to `LocalState\tunnel.log` (Settings > Tunnel log in the app). The log has no keys
and no traffic in it.

## License

GPL-3.0-or-later, like the original (see `LICENSE.md`). `native/gotatun` is MPL-2.0.
