# Mullvad VPN for Windows 10 Mobile (unofficial)

A port of the [Mullvad VPN app](https://github.com/mullvad/mullvadvpn-app) to Windows 10 Mobile.

> **Not made, endorsed or supported by Mullvad VPN AB.** Please don't contact Mullvad's support
> about this app. Report problems on this fork's issue tracker.

> **Early software.** It has been used on one phone, a Lumia 950 on build 15254, over Wi-Fi. Read
> [Known issues](#known-issues) before you rely on it.

You need a Mullvad account with time on it, as with the official apps.

## Installing

1. Download `MullvadVpn_ARM.appx` from the
   [releases page](https://github.com/Starkka15/mullvadvpn-app/releases).
2. On the phone, turn on developer mode and Device Portal (Settings > Update & security > For
   developers).
3. Install the package through Device Portal (Apps > Install app), or with any other sideloading
   tool.

If the install is refused for a missing framework, add the three packages from
`Dependencies_ARM.zip` (.NET Native 1.7 framework and runtime, VCLibs 14) as dependencies in the
same dialog. Most phones already have them from other apps.

The package is 32-bit ARM only and signed with a self-signed certificate. There is no update
check: watch the releases page. **Disconnect before you install an update** (see Known issues).

## What works

Confirmed on the Lumia 950:

- Login with an existing account number
- The location list, connect, disconnect, reconnect
- IPv4 and IPv6 both leave through Mullvad
- Multihop (the exit relay's tunnel runs inside the entry relay's, as in the original)
- Mullvad's own leak checks, opened in the phone's browser, are all green, with multihop on
- The tunnel stays up when the app is closed
- With the screen off nothing goes around the tunnel, and the connection comes back on wake

In the app but not confirmed on a phone yet:

- Account creation, voucher redemption, device management (including "too many devices")
- Key rotation (every 30 days)
- DNS content blockers and custom DNS
- Local network sharing
- Port and MTU settings
- The kill switch setting reconnecting by itself after a restart or a network change
- Cellular data, and moving between Wi-Fi and cellular

## Not ported

Things Mullvad's own apps have that this one doesn't:

| Feature | State |
| --- | --- |
| Obfuscation: UDP-over-TCP, Shadowsocks, LWO | Not ported. Networks that block WireGuard block this app. |
| QUIC obfuscation | Not ported; needs a QUIC stack built for 32-bit ARM Windows. |
| Quantum-resistant tunnels | Not ported. |
| DAITA | Not ported. |
| API access methods (bridges, proxies) | Not ported. Where Mullvad's API is blocked, login fails. |
| Server IP override | Not ported. |
| Relay filters (ownership, provider) | Not ported. |
| Custom lists and recent locations | Not ported. |
| Auto-connect | Only through the kill switch setting. |
| Choice of IPv4 or IPv6 to reach the relay; IPv6 on/off in the tunnel | Not ported. The relay is reached over IPv4; IPv6 is always routed into the tunnel. |
| Account expiry warnings | Not ported. The account page shows the paid-until date. |
| Problem report | Not ported, on purpose for now: Mullvad's support doesn't know this app. |
| In-app purchases | Not applicable to a sideloaded app. |
| Translations | English only. |
| The map | Not ported. |
| Split tunneling | Not possible: Windows 10 Mobile gives a VPN plug-in no per-app control. |
| Lockdown mode / a full kill switch | Not possible, see below. |

## Known issues

**No full kill switch.** Windows 10 Mobile gives apps no way to block traffic while the VPN is
down. The "Kill switch (always-on VPN)" setting is this port's substitute: it makes the VPN
profile always-on, so Windows connects the tunnel by itself at startup and after a network change,
and while the tunnel is up but can't reach the relay, traffic waits instead of going around it.
What it can't cover are the moments when no tunnel exists: at startup before Windows has
connected, and while the connection is being restarted (changing location or settings).

**The network goes quiet while the phone sleeps.** With the screen off and nothing using the
network, Windows stops calling the plug-in, so it can't send WireGuard's keepalives and the
session with the relay lapses. Nothing leaks while this lasts: the routes still point into the
tunnel. The first traffic after wake makes a new handshake and the connection is back within a
moment. The practical cost is that anything waiting on the server to reach the phone (push
notifications, incoming messages, background sync) can arrive late or only on wake.

**Closing the app restarts the tunnel.** Swiping the app away makes Windows stop the plug-in and
start it again; it reconnects by itself in about five seconds. Traffic may go out directly during
that gap. Leave the app in the background instead of closing it if that matters to you.

**Updating while connected can leave the VPN stuck.** If the app is replaced while its tunnel is
up, the old plug-in process can survive and block every new connection ("Could not connect
(Other)"). Only restarting the phone clears it. Disconnect first.

**Disconnect in the app, not in Windows' VPN settings.** The app tells the plug-in to let go of
its background task before it disconnects. Disconnecting from Settings > Network & wireless > VPN
skips that, and with the kill switch on Windows will connect again anyway.

**The app's own requests are cut off while connected.** Windows routes the VPN app's own
connections differently from every other app's, and its web requests were seen failing outright
while the tunnel was up. Effects:

- The "Out" address on the main screen doesn't show.
- The app can't check for leaks itself. Settings > Leak check opens Mullvad's checks in the
  browser instead, which is the result that counts.
- Account details, the relay list and key rotation probably only update while disconnected. This
  is expected from the above, not confirmed.

**Slow first seconds.** For roughly the first ten seconds after connecting, most packets go
unanswered; after that it runs normally. Cause not found yet.

**Battery use is unmeasured.** While connected, the plug-in keeps a background task running, runs
a timer four times a second and forces a garbage collection every second (without it Windows runs
out of packet buffers on a quiet tunnel).

**A handshake retry needs traffic.** Once the tunnel has started, the plug-in can only send when
Windows calls it. If the first handshake is lost, the retry goes out with the next packet any app
sends, so a connection on a completely idle phone can take longer to come up.

**Things in the log that are harmless:** "profile unreadable" on every connect (the app recreates
the VPN profile when Windows won't report its state).

## How it is built

Mullvad's own apps are a system service (Rust) with a separate user interface. A phone app can't
run a service or install a network driver, so this port is built the way Windows 10 Mobile allows:
a UWP app with a **VPN plug-in**, which Windows runs when the app's VPN profile connects.

- `native/mullvad_tun`: the WireGuard tunnel, a small C interface around the protocol core of
  [GotaTun](https://github.com/mullvad/gotatun), the WireGuard implementation Mullvad's apps use.
- `native/gotatun`: GotaTun 0.8.2 with two additions (MPL-2.0, marked in the source): a pure Rust
  crypto backend (`rustcrypto`), because neither `ring` nor `aws-lc-rs` builds for 32-bit ARM
  Windows, and an `io` feature that the sockets and tokio runtime parts moved behind, so that the
  protocol core builds without them.
- `src/MullvadVpn.Tunnel`: the VPN plug-in (C#). Windows hands it packets; it passes them through
  the native library and keeps WireGuard's timers running. It runs in its own process, apart from
  the app.
- `src/MullvadVpn`: the app (C#/XAML): login, devices, the relay list and relay selection, VPN
  settings, following Mullvad's API client, relay selector and daemon.

The account number and the WireGuard private key are kept in the phone's credential locker. The
plug-in logs to `LocalState\tunnel.log` (Settings > Tunnel log in the app). The log has relay
names and addresses, the phone's own network addresses, packet counts and errors in it; no keys, no
account number and no traffic. Look it over before you post it anywhere. It is cut off at 256 KB.

## Building

Needs Visual Studio 2022 with the UWP workload and the ARM build tools, Windows SDKs 10.0.16299
and 10.0.22621, and Rust's nightly toolchain with `rust-src` (the phone's target,
`thumbv7a-uwp-windows-msvc`, is tier 3).

    .\tools\build.ps1

produces `MullvadVpn_ARM.appx`, signed with a self-signed certificate made on first use, and the
framework packages it depends on in `Dependencies\arm`. Install them through the phone's Device
Portal.

## License

GPL-3.0-or-later, like the original (see `LICENSE.md` at the top of the repository).
`native/gotatun` is MPL-2.0. "Mullvad" and its logo are trademarks of Mullvad VPN AB.
