using System;

namespace MullvadVpn.Tunnel
{
    /// <summary>Lets the app write to the plug-in's log, so that one file tells the whole story.</summary>
    public static class Diagnostics
    {
        public static void Log(string message)
        {
            TunnelLog.Write("[app] " + message);
        }
    }

    /// <summary>WireGuard key handling for the app, done by the native library.</summary>
    public static class Keys
    {
        /// <summary>A new private key, base64.</summary>
        public static string GeneratePrivateKey()
        {
            var key = new byte[32];
            if (Native.mtun_generate_private_key(key) != 32) throw new InvalidOperationException("Key generation failed.");
            return Convert.ToBase64String(key);
        }

        /// <summary>The public key (base64) that belongs to a private key (base64).</summary>
        public static string GetPublicKey(string privateKey)
        {
            byte[] key = Convert.FromBase64String(privateKey);
            if (key.Length != 32) throw new ArgumentException("Not a WireGuard key.", nameof(privateKey));
            var publicKey = new byte[32];
            if (Native.mtun_public_key(key, publicKey) != 32) throw new InvalidOperationException("Key derivation failed.");
            return Convert.ToBase64String(publicKey);
        }
    }
}
