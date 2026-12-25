//! C interface to the WireGuard protocol core of Mullvad's GotaTun, for the Windows 10 Mobile
//! VPN plug-in. The plug-in owns the sockets and the packet buffers; this library only turns
//! IP packets into WireGuard packets and back, and keeps the handshake and timers going.
//!
//! Every function that produces a packet writes it to `out` and returns its length. A return
//! of 0 means "nothing to send", a negative return is one of the `MTUN_ERR_*` codes.

use std::slice;
use std::sync::Arc;

use bytes::BytesMut;
use gotatun::noise::errors::WireGuardError;
use gotatun::noise::index_table::IndexTable;
use gotatun::noise::rate_limiter::RateLimiter;
use gotatun::noise::{Tunn, TunnResult};
use gotatun::packet::{Packet, WgKind};
use gotatun::tun::MtuWatcher;
use gotatun::x25519::{PublicKey, StaticSecret};

/// The output buffer is too small for the packet.
pub const MTUN_ERR_BUFFER: i32 = -1;
/// The input isn't a WireGuard packet, or failed authentication.
pub const MTUN_ERR_PACKET: i32 = -2;
/// The session expired: no handshake has succeeded for too long.
pub const MTUN_ERR_EXPIRED: i32 = -3;
/// A null or otherwise unusable argument.
pub const MTUN_ERR_ARGUMENT: i32 = -4;

/// `mtun_decapsulate` produced nothing.
pub const MTUN_NONE: i32 = 0;
/// `mtun_decapsulate` produced a WireGuard packet to send to the relay.
pub const MTUN_TO_NETWORK: i32 = 1;
/// `mtun_decapsulate` produced an IP packet for the tunnel interface.
pub const MTUN_TO_TUNNEL: i32 = 2;

const HANDSHAKE_RATE_LIMIT: u64 = 100;

/// What multihop adds to each packet: an IPv4 header, a UDP header and the exit relay's
/// WireGuard data header and tag.
const MULTIHOP_OVERHEAD: u16 = 20 + 8 + 32;
const IPV4_HEADER_LEN: usize = 20;
const UDP_HEADER_LEN: usize = 8;

/// The inner tunnel of a multihop connection: its WireGuard packets travel as UDP packets
/// through the outer tunnel, from our tunnel address to the exit relay.
struct Exit {
    tunn: Tunn,
    mtu: MtuWatcher,
    source: [u8; 4],
    relay: [u8; 4],
    port: u16,
}

impl Exit {
    /// Our end's UDP port. Any value will do; the exit relay answers to it.
    const SOURCE_PORT: u16 = 51820;

    /// Puts a WireGuard packet for the exit relay in an IPv4 and UDP header.
    fn wrap(&self, kind: WgKind) -> Packet {
        let payload: Packet = kind.into();
        let payload: &[u8] = payload.as_ref();
        let total = IPV4_HEADER_LEN + UDP_HEADER_LEN + payload.len();
        let mut out = BytesMut::zeroed(total);
        out[0] = 0x45;
        out[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        out[6] = 0x40; // don't fragment
        out[8] = 64; // time to live
        out[9] = 17; // UDP
        out[12..16].copy_from_slice(&self.source);
        out[16..20].copy_from_slice(&self.relay);
        let checksum = ipv4_checksum(&out[..IPV4_HEADER_LEN]);
        out[10..12].copy_from_slice(&checksum.to_be_bytes());
        out[20..22].copy_from_slice(&Self::SOURCE_PORT.to_be_bytes());
        out[22..24].copy_from_slice(&self.port.to_be_bytes());
        out[24..26].copy_from_slice(&((UDP_HEADER_LEN + payload.len()) as u16).to_be_bytes());
        // The UDP checksum stays 0 ("none"), which IPv4 allows; WireGuard authenticates the
        // payload itself.
        out[IPV4_HEADER_LEN + UDP_HEADER_LEN..].copy_from_slice(payload);
        Packet::from_bytes(out)
    }

    /// The reverse of `wrap`: the WireGuard packet in a UDP packet from the exit relay.
    fn unwrap(&self, ip: &[u8]) -> Option<WgKind> {
        if ip.len() < IPV4_HEADER_LEN + UDP_HEADER_LEN || ip[0] >> 4 != 4 || ip[9] != 17 {
            return None;
        }
        let header_len = usize::from(ip[0] & 0x0f) * 4;
        let total = usize::from(u16::from_be_bytes([ip[2], ip[3]]));
        if header_len < IPV4_HEADER_LEN || total > ip.len() || total < header_len + UDP_HEADER_LEN
        {
            return None;
        }
        if ip[12..16] != self.relay || ip[header_len..header_len + 2] != self.port.to_be_bytes() {
            return None;
        }
        let udp_len = usize::from(u16::from_be_bytes([ip[header_len + 4], ip[header_len + 5]]));
        if udp_len < UDP_HEADER_LEN || header_len + udp_len > total {
            return None;
        }
        let payload = &ip[header_len + UDP_HEADER_LEN..header_len + udp_len];
        Packet::from_bytes(BytesMut::from(payload)).try_into_wg().ok()
    }
}

fn ipv4_checksum(header: &[u8]) -> u16 {
    let mut sum: u32 = header
        .chunks(2)
        .map(|pair| u32::from(u16::from_be_bytes([pair[0], pair[1]])))
        .sum();
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

pub struct Tun {
    /// The tunnel to the relay we send to: the only one, or the entry relay with multihop.
    tunn: Tunn,
    mtu: MtuWatcher,
    exit: Option<Exit>,
}

impl Tun {
    /// Sends a packet of the exit tunnel through the entry tunnel.
    fn through_entry(&mut self, kind: WgKind) -> Option<WgKind> {
        let wrapped = self.exit.as_ref()?.wrap(kind);
        self.tunn.handle_outgoing_packet(wrapped, Some(&mut self.mtu))
    }
}

fn write_out(bytes: &[u8], out: *mut u8, out_cap: usize) -> i32 {
    if bytes.len() > out_cap {
        return MTUN_ERR_BUFFER;
    }
    if !bytes.is_empty() {
        // SAFETY: the caller promises `out` points to `out_cap` writable bytes.
        unsafe { std::ptr::copy_nonoverlapping(bytes.as_ptr(), out, bytes.len()) };
    }
    bytes.len() as i32
}

fn write_wg(kind: WgKind, out: *mut u8, out_cap: usize) -> i32 {
    let packet: Packet = kind.into();
    write_out(packet.as_ref(), out, out_cap)
}

/// Fills `out` (32 bytes) with a new WireGuard private key.
///
/// # Safety
/// `out` must point to 32 writable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mtun_generate_private_key(out: *mut u8) -> i32 {
    if out.is_null() {
        return MTUN_ERR_ARGUMENT;
    }
    let secret = StaticSecret::random_from_rng(rand_core::OsRng);
    write_out(&secret.to_bytes(), out, 32)
}

/// Writes the public key (32 bytes) of `private_key` (32 bytes) to `out`.
///
/// # Safety
/// `private_key` must point to 32 readable bytes and `out` to 32 writable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mtun_public_key(private_key: *const u8, out: *mut u8) -> i32 {
    if private_key.is_null() || out.is_null() {
        return MTUN_ERR_ARGUMENT;
    }
    let mut key = [0u8; 32];
    key.copy_from_slice(unsafe { slice::from_raw_parts(private_key, 32) });
    let public = PublicKey::from(&StaticSecret::from(key));
    write_out(public.as_bytes(), out, 32)
}

/// Creates a tunnel to one peer. `preshared_key` may be null. `keepalive` is the persistent
/// keepalive in seconds (0 for none), `mtu` the tunnel interface's MTU.
///
/// # Safety
/// The key pointers must each point to 32 readable bytes (`preshared_key` may be null).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mtun_new(
    private_key: *const u8,
    peer_public_key: *const u8,
    preshared_key: *const u8,
    keepalive: u16,
    mtu: u16,
) -> *mut Tun {
    if private_key.is_null() || peer_public_key.is_null() {
        return std::ptr::null_mut();
    }
    let read_key = |p: *const u8| {
        let mut key = [0u8; 32];
        key.copy_from_slice(unsafe { slice::from_raw_parts(p, 32) });
        key
    };
    let psk = (!preshared_key.is_null()).then(|| read_key(preshared_key));
    let tunn = new_tunn(
        read_key(private_key),
        read_key(peer_public_key),
        psk,
        keepalive,
    );
    Box::into_raw(Box::new(Tun {
        tunn,
        mtu: MtuWatcher::new(mtu),
        exit: None,
    }))
}

fn new_tunn(private: [u8; 32], peer: [u8; 32], psk: Option<[u8; 32]>, keepalive: u16) -> Tunn {
    let private = StaticSecret::from(private);
    let public = PublicKey::from(&private);
    Tunn::new(
        private,
        PublicKey::from(peer),
        psk,
        (keepalive != 0).then_some(keepalive),
        IndexTable::from_os_rng(),
        Arc::new(RateLimiter::new(&public, HANDSHAKE_RATE_LIMIT)),
    )
}

/// Creates a multihop tunnel: a tunnel to the exit relay that runs inside a tunnel to the
/// entry relay, as Mullvad's own apps do it. The caller talks to the entry relay; the exit
/// relay is reached through it at `exit_address` (4 bytes) and `exit_port`. `tunnel_address`
/// (4 bytes) is the device's own IPv4 address in the tunnel. The preshared keys may be null.
///
/// # Safety
/// The key pointers must each point to 32 readable bytes (or be null where allowed), the
/// address pointers to 4 readable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mtun_new_multihop(
    private_key: *const u8,
    entry_public_key: *const u8,
    entry_preshared_key: *const u8,
    exit_public_key: *const u8,
    exit_preshared_key: *const u8,
    tunnel_address: *const u8,
    exit_address: *const u8,
    exit_port: u16,
    keepalive: u16,
    mtu: u16,
) -> *mut Tun {
    if private_key.is_null()
        || entry_public_key.is_null()
        || exit_public_key.is_null()
        || tunnel_address.is_null()
        || exit_address.is_null()
    {
        return std::ptr::null_mut();
    }
    let read_key = |p: *const u8| {
        let mut key = [0u8; 32];
        key.copy_from_slice(unsafe { slice::from_raw_parts(p, 32) });
        key
    };
    let read_address = |p: *const u8| {
        let mut address = [0u8; 4];
        address.copy_from_slice(unsafe { slice::from_raw_parts(p, 4) });
        address
    };
    let entry_psk = (!entry_preshared_key.is_null()).then(|| read_key(entry_preshared_key));
    let exit_psk = (!exit_preshared_key.is_null()).then(|| read_key(exit_preshared_key));

    let entry = new_tunn(
        read_key(private_key),
        read_key(entry_public_key),
        entry_psk,
        keepalive,
    );
    let exit = Exit {
        tunn: new_tunn(read_key(private_key), read_key(exit_public_key), exit_psk, 0),
        mtu: MtuWatcher::new(mtu),
        source: read_address(tunnel_address),
        relay: read_address(exit_address),
        port: exit_port,
    };
    Box::into_raw(Box::new(Tun {
        tunn: entry,
        mtu: MtuWatcher::new(mtu.saturating_add(MULTIHOP_OVERHEAD)),
        exit: Some(exit),
    }))
}

/// # Safety
/// `tun` must come from `mtun_new` and not be used afterwards.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mtun_free(tun: *mut Tun) {
    if !tun.is_null() {
        drop(unsafe { Box::from_raw(tun) });
    }
}

/// Writes a handshake initiation to `out`. With `force` 0 it returns 0 while a handshake is
/// already under way.
///
/// # Safety
/// `tun` must come from `mtun_new`; `out` must point to `out_cap` writable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mtun_handshake(
    tun: *mut Tun,
    force: i32,
    out: *mut u8,
    out_cap: usize,
) -> i32 {
    let Some(tun) = (unsafe { tun.as_mut() }) else {
        return MTUN_ERR_ARGUMENT;
    };
    match tun.tunn.format_handshake_initiation(force != 0) {
        Some(packet) => write_wg(packet.into(), out, out_cap),
        None => 0,
    }
}

/// Turns one IP packet into a WireGuard packet for the relay. Without a session the packet
/// is queued and the result is a handshake initiation, or 0 while one is under way.
///
/// # Safety
/// `tun` must come from `mtun_new`; `ip` must point to `ip_len` readable bytes and `out` to
/// `out_cap` writable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mtun_encapsulate(
    tun: *mut Tun,
    ip: *const u8,
    ip_len: usize,
    out: *mut u8,
    out_cap: usize,
) -> i32 {
    let Some(tun) = (unsafe { tun.as_mut() }) else {
        return MTUN_ERR_ARGUMENT;
    };
    if ip.is_null() {
        return MTUN_ERR_ARGUMENT;
    }
    let ip = unsafe { slice::from_raw_parts(ip, ip_len) };
    let packet = Packet::from_bytes(BytesMut::from(ip));
    let sent = match tun.exit.as_mut() {
        None => tun.tunn.handle_outgoing_packet(packet, Some(&mut tun.mtu)),
        Some(exit) => exit
            .tunn
            .handle_outgoing_packet(packet, Some(&mut exit.mtu))
            .and_then(|kind| tun.through_entry(kind)),
    };
    match sent {
        Some(kind) => write_wg(kind, out, out_cap),
        None => 0,
    }
}

/// Handles one packet received from the relay. The result is one of `MTUN_NONE`,
/// `MTUN_TO_NETWORK`, `MTUN_TO_TUNNEL` or an error, and `out_len` gets the packet's length.
/// After `MTUN_TO_NETWORK` (a handshake just finished) call `mtun_next_queued` until it
/// returns 0.
///
/// # Safety
/// `tun` must come from `mtun_new`; `wg` must point to `wg_len` readable bytes, `out` to
/// `out_cap` writable bytes and `out_len` to a writable `u32`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mtun_decapsulate(
    tun: *mut Tun,
    wg: *const u8,
    wg_len: usize,
    out: *mut u8,
    out_cap: usize,
    out_len: *mut u32,
) -> i32 {
    let Some(tun) = (unsafe { tun.as_mut() }) else {
        return MTUN_ERR_ARGUMENT;
    };
    if wg.is_null() || out_len.is_null() {
        return MTUN_ERR_ARGUMENT;
    }
    unsafe { *out_len = 0 };
    let wg = unsafe { slice::from_raw_parts(wg, wg_len) };
    let Ok(kind) = Packet::from_bytes(BytesMut::from(wg)).try_into_wg() else {
        return MTUN_ERR_PACKET;
    };
    let (what, written) = match tun.tunn.handle_incoming_packet(kind) {
        TunnResult::Done => return MTUN_NONE,
        TunnResult::Err(WireGuardError::ConnectionExpired) => return MTUN_ERR_EXPIRED,
        TunnResult::Err(_) => return MTUN_ERR_PACKET,
        TunnResult::WriteToNetwork(kind) => (MTUN_TO_NETWORK, write_wg(kind, out, out_cap)),
        TunnResult::WriteToTunnel(packet) => {
            if packet.is_empty() {
                // A keepalive.
                return MTUN_NONE;
            }
            if tun.exit.is_none() {
                (MTUN_TO_TUNNEL, write_out(packet.as_ref(), out, out_cap))
            } else {
                // With multihop this is a packet from the exit relay's tunnel.
                let exit = tun.exit.as_mut().unwrap();
                let Some(kind) = exit.unwrap(packet.as_ref()) else {
                    return MTUN_ERR_PACKET;
                };
                match exit.tunn.handle_incoming_packet(kind) {
                    TunnResult::Done => return MTUN_NONE,
                    TunnResult::Err(WireGuardError::ConnectionExpired) => {
                        return MTUN_ERR_EXPIRED;
                    }
                    TunnResult::Err(_) => return MTUN_ERR_PACKET,
                    TunnResult::WriteToNetwork(kind) => match tun.through_entry(kind) {
                        Some(kind) => (MTUN_TO_NETWORK, write_wg(kind, out, out_cap)),
                        None => return MTUN_NONE,
                    },
                    TunnResult::WriteToTunnel(packet) => {
                        if packet.is_empty() {
                            return MTUN_NONE;
                        }
                        (MTUN_TO_TUNNEL, write_out(packet.as_ref(), out, out_cap))
                    }
                }
            }
        }
    };
    if written < 0 {
        return written;
    }
    unsafe { *out_len = written as u32 };
    what
}

/// Writes the next packet that was queued while there was no session, now encapsulated.
/// Returns 0 when the queue is empty.
///
/// # Safety
/// `tun` must come from `mtun_new`; `out` must point to `out_cap` writable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mtun_next_queued(tun: *mut Tun, out: *mut u8, out_cap: usize) -> i32 {
    let Some(tun) = (unsafe { tun.as_mut() }) else {
        return MTUN_ERR_ARGUMENT;
    };
    let mut next = tun.tunn.get_queued_packets(&mut tun.mtu).next();
    if next.is_none() {
        // Then what waited for the exit relay's handshake.
        let from_exit = tun
            .exit
            .as_mut()
            .and_then(|exit| exit.tunn.get_queued_packets(&mut exit.mtu).next());
        next = from_exit.and_then(|kind| tun.through_entry(kind));
    }
    match next {
        Some(kind) => write_wg(kind, out, out_cap),
        None => 0,
    }
}

/// Runs the protocol timers; call a few times a second. May write a keepalive or a handshake
/// initiation to `out`.
///
/// # Safety
/// `tun` must come from `mtun_new`; `out` must point to `out_cap` writable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mtun_tick(tun: *mut Tun, out: *mut u8, out_cap: usize) -> i32 {
    let Some(tun) = (unsafe { tun.as_mut() }) else {
        return MTUN_ERR_ARGUMENT;
    };
    // The exit tunnel's timers first: what they send goes through the entry tunnel.
    let from_exit = match tun.exit.as_mut().map(|exit| exit.tunn.update_timers()) {
        Some(Ok(Some(kind))) => tun.through_entry(kind),
        Some(Err(WireGuardError::ConnectionExpired)) => return MTUN_ERR_EXPIRED,
        _ => None,
    };
    let from_entry = match tun.tunn.update_timers() {
        Ok(packet) => packet,
        Err(WireGuardError::ConnectionExpired) => return MTUN_ERR_EXPIRED,
        Err(_) => return MTUN_ERR_PACKET,
    };
    match (from_exit, from_entry) {
        (Some(kind), None) | (None, Some(kind)) => write_wg(kind, out, out_cap),
        (Some(first), Some(second)) => {
            // Both at once is rare (two handshakes due in the same tick). The entry
            // tunnel's packet matters more: without it nothing gets through, and the exit
            // tunnel's timers produce theirs again.
            drop(first);
            write_wg(second, out, out_cap)
        }
        (None, None) => 0,
    }
}

#[repr(C)]
pub struct MtunStats {
    /// Seconds since the last finished handshake, or -1 if there was none.
    pub handshake_age_secs: i64,
    pub tx_bytes: u64,
    pub rx_bytes: u64,
}

/// # Safety
/// `tun` must come from `mtun_new`; `stats` must point to a writable `MtunStats`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mtun_stats(tun: *const Tun, stats: *mut MtunStats) -> i32 {
    let (Some(tun), Some(stats)) = (unsafe { tun.as_ref() }, unsafe { stats.as_mut() }) else {
        return MTUN_ERR_ARGUMENT;
    };
    let (entry_age, tx, rx, _loss, _rtt) = tun.tunn.stats();
    // With multihop the connection works once the exit relay has answered.
    let age = match tun.exit.as_ref() {
        Some(exit) => exit.tunn.stats().0.and(entry_age),
        None => entry_age,
    };
    stats.handshake_age_secs = age.map_or(-1, |d| d.as_secs() as i64);
    stats.tx_bytes = tx as u64;
    stats.rx_bytes = rx as u64;
    0
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;

    /// Two tunnels talking to each other: handshake, then an IP packet each way.
    #[test]
    fn handshake_and_data() {
        unsafe {
            let (mut a_priv, mut a_pub) = ([0u8; 32], [0u8; 32]);
            let (mut b_priv, mut b_pub) = ([0u8; 32], [0u8; 32]);
            mtun_generate_private_key(a_priv.as_mut_ptr());
            mtun_generate_private_key(b_priv.as_mut_ptr());
            mtun_public_key(a_priv.as_ptr(), a_pub.as_mut_ptr());
            mtun_public_key(b_priv.as_ptr(), b_pub.as_mut_ptr());

            let a = mtun_new(a_priv.as_ptr(), b_pub.as_ptr(), std::ptr::null(), 0, 1280);
            let b = mtun_new(b_priv.as_ptr(), a_pub.as_ptr(), std::ptr::null(), 0, 1280);

            // A minimal IPv4 header with a few payload bytes.
            let mut ip = vec![0u8; 40];
            ip[0] = 0x45;
            ip[2..4].copy_from_slice(&40u16.to_be_bytes());
            ip[9] = 17;
            ip[12..16].copy_from_slice(&[10, 0, 0, 1]);
            ip[16..20].copy_from_slice(&[10, 0, 0, 2]);

            let mut buf1 = [0u8; 2048];
            let mut buf2 = [0u8; 2048];
            let mut len = 0u32;

            // No session yet: the packet is queued and we get a handshake initiation.
            let n = mtun_encapsulate(a, ip.as_ptr(), ip.len(), buf1.as_mut_ptr(), buf1.len());
            assert_eq!(n, 148);

            // B answers with a handshake response.
            let r = mtun_decapsulate(b, buf1.as_ptr(), n as usize, buf2.as_mut_ptr(), buf2.len(), &mut len);
            assert_eq!(r, MTUN_TO_NETWORK);
            assert_eq!(len, 92);

            // A finishes the handshake and sends a keepalive.
            let r = mtun_decapsulate(a, buf2.as_ptr(), len as usize, buf1.as_mut_ptr(), buf1.len(), &mut len);
            assert_eq!(r, MTUN_TO_NETWORK);
            let r = mtun_decapsulate(b, buf1.as_ptr(), len as usize, buf2.as_mut_ptr(), buf2.len(), &mut len);
            assert_eq!(r, MTUN_NONE);

            // The queued packet comes out encrypted and B can read it.
            let n = mtun_next_queued(a, buf1.as_mut_ptr(), buf1.len());
            assert!(n > 40);
            assert_eq!(mtun_next_queued(a, buf2.as_mut_ptr(), buf2.len()), 0);
            let r = mtun_decapsulate(b, buf1.as_ptr(), n as usize, buf2.as_mut_ptr(), buf2.len(), &mut len);
            assert_eq!(r, MTUN_TO_TUNNEL);
            assert_eq!(&buf2[..ip.len()], &ip[..]);

            // And the other way.
            let n = mtun_encapsulate(b, ip.as_ptr(), ip.len(), buf1.as_mut_ptr(), buf1.len());
            assert!(n > 40);
            let r = mtun_decapsulate(a, buf1.as_ptr(), n as usize, buf2.as_mut_ptr(), buf2.len(), &mut len);
            assert_eq!(r, MTUN_TO_TUNNEL);
            assert_eq!(&buf2[..ip.len()], &ip[..]);

            let mut stats = MtunStats { handshake_age_secs: 0, tx_bytes: 0, rx_bytes: 0 };
            assert_eq!(mtun_stats(a, &mut stats), 0);
            assert!(stats.handshake_age_secs >= 0 && stats.tx_bytes > 0 && stats.rx_bytes > 0);

            mtun_free(a);
            mtun_free(b);
        }
    }

    fn keypair() -> ([u8; 32], [u8; 32]) {
        let (mut private, mut public) = ([0u8; 32], [0u8; 32]);
        unsafe {
            mtun_generate_private_key(private.as_mut_ptr());
            mtun_public_key(private.as_ptr(), public.as_mut_ptr());
        }
        (private, public)
    }

    fn test_packet(source: [u8; 4], destination: [u8; 4]) -> Vec<u8> {
        let mut ip = vec![7u8; 48];
        ip[..20].fill(0);
        ip[0] = 0x45;
        ip[2..4].copy_from_slice(&48u16.to_be_bytes());
        ip[9] = 6;
        ip[12..16].copy_from_slice(&source);
        ip[16..20].copy_from_slice(&destination);
        ip
    }

    /// A multihop client against an entry relay and an exit relay, played by two plain
    /// tunnels with the entry relay forwarding UDP between them, as Mullvad's relays do.
    #[test]
    fn multihop() {
        const CLIENT: [u8; 4] = [10, 64, 1, 2];
        const EXIT_RELAY: [u8; 4] = [185, 213, 154, 68];
        const EXIT_PORT: u16 = 51820;

        let (client_private, client_public) = keypair();
        let (entry_private, entry_public) = keypair();
        let (exit_private, exit_public) = keypair();
        unsafe {
            let client = mtun_new_multihop(
                client_private.as_ptr(),
                entry_public.as_ptr(),
                std::ptr::null(),
                exit_public.as_ptr(),
                std::ptr::null(),
                CLIENT.as_ptr(),
                EXIT_RELAY.as_ptr(),
                EXIT_PORT,
                0,
                1280,
            );
            let entry = mtun_new(entry_private.as_ptr(), client_public.as_ptr(), std::ptr::null(), 0, 1400);
            let exit = mtun_new(exit_private.as_ptr(), client_public.as_ptr(), std::ptr::null(), 0, 1280);
            let exit_end = Exit {
                tunn: new_tunn([0; 32], [0; 32], None, 0),
                mtu: MtuWatcher::new(1280),
                source: EXIT_RELAY,
                relay: CLIENT,
                port: Exit::SOURCE_PORT,
            };

            let request = test_packet(CLIENT, [1, 1, 1, 1]);
            let reply = test_packet([1, 1, 1, 1], CLIENT);
            let mut got_request = false;
            let mut got_reply = false;

            // Packets on the wire between the client and the entry relay.
            let mut to_entry: VecDeque<Vec<u8>> = VecDeque::new();
            let mut to_client: VecDeque<Vec<u8>> = VecDeque::new();
            let mut buf = [0u8; 2048];
            let mut inner = [0u8; 2048];
            let mut len = 0u32;

            let n = mtun_encapsulate(client, request.as_ptr(), request.len(), buf.as_mut_ptr(), buf.len());
            assert_eq!(n, 148, "the entry relay's handshake comes first");
            to_entry.push_back(buf[..n as usize].to_vec());

            for _ in 0..40 {
                while let Some(packet) = to_entry.pop_front() {
                    match mtun_decapsulate(entry, packet.as_ptr(), packet.len(), buf.as_mut_ptr(), buf.len(), &mut len) {
                        MTUN_TO_NETWORK => to_client.push_back(buf[..len as usize].to_vec()),
                        MTUN_TO_TUNNEL => {
                            // The entry relay forwards the UDP packet to the exit relay.
                            let ip = &buf[..len as usize];
                            assert_eq!(&ip[12..16], &CLIENT);
                            assert_eq!(&ip[16..20], &EXIT_RELAY);
                            assert_eq!(ipv4_checksum(&ip[..20]), 0);
                            let total = usize::from(u16::from_be_bytes([ip[2], ip[3]]));
                            let wg = ip[28..total].to_vec();
                            let answer = match mtun_decapsulate(exit, wg.as_ptr(), wg.len(), inner.as_mut_ptr(), inner.len(), &mut len) {
                                MTUN_TO_NETWORK => Some(inner[..len as usize].to_vec()),
                                MTUN_TO_TUNNEL => {
                                    assert_eq!(&inner[..request.len()], &request[..]);
                                    got_request = true;
                                    let n = mtun_encapsulate(exit, reply.as_ptr(), reply.len(), buf.as_mut_ptr(), buf.len());
                                    assert!(n > 0);
                                    Some(buf[..n as usize].to_vec())
                                }
                                MTUN_NONE => None,
                                other => panic!("exit relay: {other}"),
                            };
                            if let Some(answer) = answer {
                                // Back through the entry relay, as UDP from the exit relay.
                                let kind = Packet::from_bytes(BytesMut::from(&answer[..])).try_into_wg().unwrap();
                                let wrapped = exit_end.wrap(kind);
                                let wrapped: &[u8] = wrapped.as_ref();
                                let n = mtun_encapsulate(entry, wrapped.as_ptr(), wrapped.len(), buf.as_mut_ptr(), buf.len());
                                assert!(n > 0);
                                to_client.push_back(buf[..n as usize].to_vec());
                            }
                        }
                        MTUN_NONE => {}
                        other => panic!("entry relay: {other}"),
                    }
                }
                while let Some(packet) = to_client.pop_front() {
                    match mtun_decapsulate(client, packet.as_ptr(), packet.len(), buf.as_mut_ptr(), buf.len(), &mut len) {
                        MTUN_TO_NETWORK => to_entry.push_back(buf[..len as usize].to_vec()),
                        MTUN_TO_TUNNEL => {
                            assert_eq!(&buf[..reply.len()], &reply[..]);
                            got_reply = true;
                        }
                        MTUN_NONE => {}
                        other => panic!("client: {other}"),
                    }
                    loop {
                        let n = mtun_next_queued(client, buf.as_mut_ptr(), buf.len());
                        if n <= 0 {
                            break;
                        }
                        to_entry.push_back(buf[..n as usize].to_vec());
                    }
                }
                if to_entry.is_empty() {
                    break;
                }
            }
            assert!(got_request, "the request reached the exit relay");
            assert!(got_reply, "the reply reached the client");

            let mut stats = MtunStats { handshake_age_secs: -1, tx_bytes: 0, rx_bytes: 0 };
            mtun_stats(client, &mut stats);
            assert!(stats.handshake_age_secs >= 0);

            mtun_free(client);
            mtun_free(entry);
            mtun_free(exit);
        }
    }
}
