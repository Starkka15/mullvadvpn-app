using System;
using System.Collections.Generic;
using Windows.Data.Json;
using Windows.Security.Credentials;
using Windows.Storage;

namespace MullvadVpn.Shared
{
    /// <summary>
    /// What the VPN plug-in needs to bring a tunnel up. The app writes it before it asks
    /// Windows to connect; the plug-in, which runs in its own background process, reads it.
    /// The private key isn't in here: it stays in the credential locker (<see cref="DeviceKey"/>).
    /// </summary>
    internal sealed class TunnelConfig
    {
        private const string SettingName = "TunnelConfig";

        /// <summary>The relay we send to: the only one, or the entry relay with multihop.</summary>
        public string EntryHostname = "";
        public string EntryPublicKey = "";
        public string EntryAddress = "";
        public int EntryPort;

        /// <summary>The exit relay with multihop; empty strings without it.</summary>
        public string ExitHostname = "";
        public string ExitPublicKey = "";
        public string ExitAddress = "";
        public int ExitPort;

        /// <summary>The device's addresses in the tunnel, without prefix length.</summary>
        public string Ipv4Address = "";
        public string Ipv6Address = "";

        public List<string> DnsServers = new List<string>();
        public int Mtu = 1280;
        public bool AllowLan;

        public bool IsMultihop => ExitPublicKey.Length > 0;

        public void Save()
        {
            var dns = new JsonArray();
            foreach (string server in DnsServers) dns.Add(JsonValue.CreateStringValue(server));
            var json = new JsonObject
            {
                ["entry_hostname"] = JsonValue.CreateStringValue(EntryHostname),
                ["entry_public_key"] = JsonValue.CreateStringValue(EntryPublicKey),
                ["entry_address"] = JsonValue.CreateStringValue(EntryAddress),
                ["entry_port"] = JsonValue.CreateNumberValue(EntryPort),
                ["exit_hostname"] = JsonValue.CreateStringValue(ExitHostname),
                ["exit_public_key"] = JsonValue.CreateStringValue(ExitPublicKey),
                ["exit_address"] = JsonValue.CreateStringValue(ExitAddress),
                ["exit_port"] = JsonValue.CreateNumberValue(ExitPort),
                ["ipv4_address"] = JsonValue.CreateStringValue(Ipv4Address),
                ["ipv6_address"] = JsonValue.CreateStringValue(Ipv6Address),
                ["dns_servers"] = dns,
                ["mtu"] = JsonValue.CreateNumberValue(Mtu),
                ["allow_lan"] = JsonValue.CreateBooleanValue(AllowLan),
            };
            ApplicationData.Current.LocalSettings.Values[SettingName] = json.Stringify();
        }

        /// <summary>The saved configuration, or null when there is none (or it can't be read).</summary>
        public static TunnelConfig Load()
        {
            if (!(ApplicationData.Current.LocalSettings.Values[SettingName] is string text)) return null;
            if (!JsonObject.TryParse(text, out JsonObject json)) return null;
            var config = new TunnelConfig
            {
                EntryHostname = json.GetNamedString("entry_hostname", ""),
                EntryPublicKey = json.GetNamedString("entry_public_key", ""),
                EntryAddress = json.GetNamedString("entry_address", ""),
                EntryPort = (int)json.GetNamedNumber("entry_port", 0),
                ExitHostname = json.GetNamedString("exit_hostname", ""),
                ExitPublicKey = json.GetNamedString("exit_public_key", ""),
                ExitAddress = json.GetNamedString("exit_address", ""),
                ExitPort = (int)json.GetNamedNumber("exit_port", 0),
                Ipv4Address = json.GetNamedString("ipv4_address", ""),
                Ipv6Address = json.GetNamedString("ipv6_address", ""),
                Mtu = (int)json.GetNamedNumber("mtu", 1280),
                AllowLan = json.GetNamedBoolean("allow_lan", false),
            };
            foreach (IJsonValue server in json.GetNamedArray("dns_servers", new JsonArray()))
            {
                if (server.ValueType == JsonValueType.String) config.DnsServers.Add(server.GetString());
            }
            return config;
        }

        public static void Clear()
        {
            ApplicationData.Current.LocalSettings.Values.Remove(SettingName);
        }
    }

    /// <summary>The device's WireGuard private key, kept in the credential locker.</summary>
    internal static class DeviceKey
    {
        private const string Resource = "MullvadVpn.Device";
        private const string UserName = "wireguard-private-key";

        /// <summary>The private key (32 bytes), or null when the device has none.</summary>
        public static byte[] Load()
        {
            try
            {
                PasswordCredential credential = new PasswordVault().Retrieve(Resource, UserName);
                credential.RetrievePassword();
                byte[] key = Convert.FromBase64String(credential.Password);
                return key.Length == 32 ? key : null;
            }
            catch (Exception)
            {
                // Retrieve throws when there is no such credential.
                return null;
            }
        }

        public static void Save(byte[] privateKey)
        {
            new PasswordVault().Add(new PasswordCredential(Resource, UserName, Convert.ToBase64String(privateKey)));
        }

        public static void Clear()
        {
            try
            {
                var vault = new PasswordVault();
                vault.Remove(vault.Retrieve(Resource, UserName));
            }
            catch (Exception)
            {
                // Nothing to remove.
            }
        }
    }

    /// <summary>
    /// What the plug-in reports back to the app, since the two don't share a process:
    /// whether the relay has answered, and how much went through.
    /// </summary>
    internal sealed class TunnelStatus
    {
        private const string SettingName = "TunnelStatus";

        /// <summary>True from the plug-in's Connect until its Disconnect.</summary>
        public bool Running;
        /// <summary>When the relay last completed a handshake (Unix seconds), 0 if it never did.</summary>
        public long LastHandshake;
        public ulong BytesSent;
        public ulong BytesReceived;
        /// <summary>Why the last connection attempt failed; empty if it didn't.</summary>
        public string Error = "";

        public void Save()
        {
            var values = new ApplicationDataCompositeValue
            {
                ["running"] = Running,
                ["last_handshake"] = LastHandshake,
                ["bytes_sent"] = BytesSent,
                ["bytes_received"] = BytesReceived,
                ["error"] = Error,
            };
            ApplicationData.Current.LocalSettings.Values[SettingName] = values;
        }

        public static TunnelStatus Load()
        {
            var status = new TunnelStatus();
            if (ApplicationData.Current.LocalSettings.Values[SettingName] is ApplicationDataCompositeValue values)
            {
                if (values["running"] is bool running) status.Running = running;
                if (values["last_handshake"] is long handshake) status.LastHandshake = handshake;
                if (values["bytes_sent"] is ulong sent) status.BytesSent = sent;
                if (values["bytes_received"] is ulong received) status.BytesReceived = received;
                if (values["error"] is string error) status.Error = error;
            }
            return status;
        }
    }
}
