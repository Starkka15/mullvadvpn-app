using System;
using System.Runtime.InteropServices;

namespace MullvadVpn.Tunnel
{
    /// <summary>
    /// mullvad_tun.dll (native\mullvad_tun): the WireGuard protocol core of Mullvad's GotaTun.
    /// </summary>
    internal static class Native
    {
        private const string Library = "mullvad_tun.dll";

        public const int ErrorBuffer = -1;
        public const int ErrorPacket = -2;
        public const int ErrorExpired = -3;
        public const int ErrorArgument = -4;

        public const int None = 0;
        public const int ToNetwork = 1;
        public const int ToTunnel = 2;

        [StructLayout(LayoutKind.Sequential)]
        public struct Stats
        {
            public long HandshakeAgeSeconds;
            public ulong BytesSent;
            public ulong BytesReceived;
        }

        [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
        public static extern int mtun_generate_private_key(byte[] output);

        [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
        public static extern int mtun_public_key(byte[] privateKey, byte[] output);

        [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
        public static extern IntPtr mtun_new(byte[] privateKey, byte[] peerPublicKey, byte[] presharedKey,
            ushort keepalive, ushort mtu);

        [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
        public static extern IntPtr mtun_new_multihop(byte[] privateKey, byte[] entryPublicKey,
            byte[] entryPresharedKey, byte[] exitPublicKey, byte[] exitPresharedKey, byte[] tunnelAddress,
            byte[] exitAddress, ushort exitPort, ushort keepalive, ushort mtu);

        [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
        public static extern void mtun_free(IntPtr tun);

        [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
        public static extern int mtun_handshake(IntPtr tun, int force, byte[] output, UIntPtr outputCapacity);

        [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
        public static extern int mtun_encapsulate(IntPtr tun, byte[] ip, UIntPtr ipLength, byte[] output,
            UIntPtr outputCapacity);

        [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
        public static extern int mtun_decapsulate(IntPtr tun, byte[] wg, UIntPtr wgLength, byte[] output,
            UIntPtr outputCapacity, out uint outputLength);

        [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
        public static extern int mtun_next_queued(IntPtr tun, byte[] output, UIntPtr outputCapacity);

        [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
        public static extern int mtun_tick(IntPtr tun, byte[] output, UIntPtr outputCapacity);

        [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
        public static extern int mtun_stats(IntPtr tun, out Stats stats);
    }
}
