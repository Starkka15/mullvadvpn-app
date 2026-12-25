using System;
using System.Collections.Generic;
using System.Threading.Tasks;
using MullvadVpn.Shared;
using MullvadVpn.Tunnel;
using Windows.ApplicationModel;
using Windows.Networking.Vpn;

namespace MullvadVpn.Services
{
    internal enum TunnelState
    {
        Disconnected,
        /// <summary>Windows is bringing the tunnel up, or it is up and the relay hasn't answered yet.</summary>
        Connecting,
        Connected,
        Disconnecting,
    }

    /// <summary>A connection attempt that failed, with a message for the user.</summary>
    internal sealed class VpnException : Exception
    {
        public VpnException(string message) : base(message) { }
    }

    /// <summary>
    /// Connects and disconnects through Windows' VPN platform. The app owns one VPN profile,
    /// which names this package as its plug-in; connecting that profile makes Windows start
    /// the plug-in (MullvadVpn.Tunnel) in the background. The profile also shows up in the
    /// phone's VPN settings, where it connects with the configuration saved last.
    /// </summary>
    internal static class VpnController
    {
        public const string ProfileName = "Mullvad VPN";
        /// <summary>The port exit relays listen on for traffic from entry relays (multihop).</summary>
        private const int MultihopExitPort = 51820;
        /// <summary>Low enough to fit through mobile carriers' own tunnels; IPv6's minimum.</summary>
        public const int DefaultMtu = 1280;
        public const int MinMtu = 1280;
        public const int MaxMtu = 1420;

        /// <summary>
        /// Windows' VPN service, asked for anew each time rather than kept, so that a
        /// call never depends on what an earlier one left behind.
        /// </summary>
        private static VpnManagementAgent Agent => new VpnManagementAgent();
        private static readonly Random Random = new Random();

        private static async Task<VpnPlugInProfile> FindProfileAsync()
        {
            foreach (IVpnProfile profile in await Agent.GetProfilesAsync())
            {
                if (profile is VpnPlugInProfile plugIn && plugIn.ProfileName == ProfileName) return plugIn;
            }
            return null;
        }

        /// <summary>
        /// The profile's connection status, or null when Windows can't give it: reading it
        /// throws for a profile whose connection Windows has lost track of.
        /// </summary>
        private static VpnManagementConnectionStatus? StatusOf(VpnPlugInProfile profile)
        {
            try
            {
                return profile.ConnectionStatus;
            }
            catch (Exception)
            {
                return null;
            }
        }

        public static async Task<TunnelState> GetStateAsync()
        {
            VpnPlugInProfile profile = await FindProfileAsync();
            if (profile == null) return TunnelState.Disconnected;
            switch (StatusOf(profile) ?? VpnManagementConnectionStatus.Disconnected)
            {
                case VpnManagementConnectionStatus.Connecting:
                    return TunnelState.Connecting;
                case VpnManagementConnectionStatus.Disconnecting:
                    return TunnelState.Disconnecting;
                case VpnManagementConnectionStatus.Connected:
                    // Windows calls it connected as soon as the interface is up. It is secure
                    // once the relay has answered our handshake.
                    return TunnelStatus.Load().LastHandshake != 0 ? TunnelState.Connected : TunnelState.Connecting;
                default:
                    return TunnelState.Disconnected;
            }
        }

        /// <summary>Picks relays for the current settings and asks Windows to connect.</summary>
        public static async Task ConnectAsync()
        {
            Diagnostics.Log("Connect requested (app process " +
                Windows.System.Diagnostics.ProcessDiagnosticInfo.GetForCurrentProcess().ProcessId + ")");
            TunnelConfig config = BuildConfig();
            config.Save();
            new TunnelStatus().Save();
            try
            {
                await ConnectProfileAsync(config);
            }
            catch (VpnException)
            {
                throw;
            }
            catch (Exception error)
            {
                Diagnostics.Log("Connect failed: " + error);
                throw new VpnException("Windows' VPN service failed (0x" + error.HResult.ToString("X8") +
                    "). Restarting the phone usually clears this.");
            }
        }

        private static async Task ConnectProfileAsync(TunnelConfig config)
        {
            VpnPlugInProfile profile = await FindProfileAsync();
            VpnManagementConnectionStatus? before = profile == null ? null : StatusOf(profile);
            Diagnostics.Log("Connect to " + config.EntryHostname + ":" + config.EntryPort + ", profile " +
                (profile == null ? "missing" : before == null ? "unreadable" : before.ToString()));
            bool connected = before == VpnManagementConnectionStatus.Connected ||
                before == VpnManagementConnectionStatus.Connecting;
            if (profile != null && (before == null || (!connected && IsAlwaysOn(profile) != AppSettings.KillSwitch)))
            {
                // Windows has the profile but can't say how it is doing, or it was made
                // for the other kill switch setting; replace it.
                Diagnostics.Log("DeleteProfileAsync: " + await Agent.DeleteProfileAsync(profile));
                profile = null;
            }
            if (profile == null) profile = await AddProfileAsync(config);

            VpnManagementErrorStatus status = await Agent.ConnectProfileAsync(profile);
            Diagnostics.Log("ConnectProfileAsync: " + status);
            if (status == VpnManagementErrorStatus.Other || status == VpnManagementErrorStatus.CannotFindProfile)
            {
                // A profile left over from an earlier install of the app can refuse to
                // connect; a new one doesn't.
                await Agent.DisconnectProfileAsync(profile);
                Diagnostics.Log("DeleteProfileAsync: " + await Agent.DeleteProfileAsync(profile));
                profile = await AddProfileAsync(config);
                status = await Agent.ConnectProfileAsync(profile);
                Diagnostics.Log("ConnectProfileAsync with a new profile: " + status);
            }
            if (status != VpnManagementErrorStatus.Ok && status != VpnManagementErrorStatus.AlreadyConnected)
            {
                string reason = TunnelStatus.Load().Error;
                throw new VpnException(reason.Length > 0 ? reason : "Could not connect (" + status + ").");
            }
        }

        /// <summary>
        /// Makes the app's VPN profile. It has to name a server, but the plug-in takes the
        /// relay from the saved configuration, so the profile never needs changing.
        /// </summary>
        private static async Task<VpnPlugInProfile> AddProfileAsync(TunnelConfig config)
        {
            var profile = new VpnPlugInProfile
            {
                ProfileName = ProfileName,
                VpnPluginPackageFamilyName = Package.Current.Id.FamilyName,
                RequireVpnClientAppUI = false,
                RememberCredentials = true,
            };
            profile.ServerUris.Add(new Uri("udp://" + config.EntryAddress + ":" + config.EntryPort));
            // The kill switch: Windows then connects the profile by itself at startup and
            // after a network change, with the configuration saved for the plug-in.
            profile.AlwaysOn = AppSettings.KillSwitch;

            VpnManagementErrorStatus status = await Agent.AddProfileFromObjectAsync(profile);
            Diagnostics.Log("AddProfileFromObjectAsync" + (AppSettings.KillSwitch ? " (always on)" : "") + ": " + status);
            if (status != VpnManagementErrorStatus.Ok && AppSettings.KillSwitch)
            {
                // Better a tunnel without the kill switch than none; the log says so.
                profile.AlwaysOn = false;
                status = await Agent.AddProfileFromObjectAsync(profile);
                Diagnostics.Log("AddProfileFromObjectAsync without always on: " + status);
            }
            if (status != VpnManagementErrorStatus.Ok)
            {
                throw new VpnException(status == VpnManagementErrorStatus.AccessDenied
                    ? "Windows didn't allow the app to set up its VPN profile."
                    : "Could not save the VPN profile (" + status + ").");
            }
            // Connect the profile as Windows stored it.
            return await FindProfileAsync() ?? profile;
        }

        public static async Task DisconnectAsync()
        {
            VpnPlugInProfile profile = await FindProfileAsync();
            if (profile == null) return;
            // The plug-in keeps its background task running while the tunnel is up, and
            // lets it go on this signal so that Windows can deliver the disconnect.
            Windows.Storage.ApplicationData.Current.LocalSettings.Values["ReleaseTasks"] = DateTime.UtcNow.Ticks;
            await Task.Delay(1500);
            bool alwaysOn = IsAlwaysOn(profile);
            Diagnostics.Log("DisconnectProfileAsync: " + await Agent.DisconnectProfileAsync(profile));
            if (alwaysOn)
            {
                // An always-on profile left behind would be connected again by Windows;
                // disconnecting in the app means off until the next connect.
                Diagnostics.Log("DeleteProfileAsync (always on): " + await Agent.DeleteProfileAsync(profile));
            }
        }

        private static bool IsAlwaysOn(VpnPlugInProfile profile)
        {
            try
            {
                return profile.AlwaysOn;
            }
            catch (Exception)
            {
                return false;
            }
        }

        /// <summary>Connects again with the current settings, if the tunnel is up.</summary>
        public static async Task ReconnectIfConnectedAsync()
        {
            if (await GetStateAsync() == TunnelState.Disconnected) return;
            await ReconnectOrConnectAsync();
        }

        /// <summary>Connects with the current settings, dropping the tunnel first if it is up.</summary>
        public static async Task ReconnectOrConnectAsync()
        {
            if (await GetStateAsync() != TunnelState.Disconnected)
            {
                await DisconnectAsync();
                // Windows refuses to connect a profile that is still going down.
                for (int i = 0; i < 40 && await GetStateAsync() != TunnelState.Disconnected; i++)
                {
                    await Task.Delay(250);
                }
            }
            await ConnectAsync();
        }

        /// <summary>Disconnects and removes the profile from Windows, for logging out.</summary>
        public static async Task RemoveProfileAsync()
        {
            VpnPlugInProfile profile = await FindProfileAsync();
            if (profile == null) return;
            await Agent.DisconnectProfileAsync(profile);
            await Agent.DeleteProfileAsync(profile);
            TunnelConfig.Clear();
        }

        /// <summary>Turns the settings into a tunnel configuration, picking the relays.</summary>
        private static TunnelConfig BuildConfig()
        {
            RelayList relays = RelayList.Current;
            if (relays == null) throw new VpnException("The list of Mullvad's servers hasn't been downloaded yet.");
            if (AppSettings.DeviceIpv4.Length == 0) throw new VpnException("This device isn't logged in.");

            Relay exit = relays.PickRelay(AppSettings.Location, Random);
            if (exit == null)
            {
                throw new VpnException("No server is available in " + relays.DescribeLocation(AppSettings.Location) + ". Pick another location.");
            }

            int port = AppSettings.Port;
            if (port == 0 || !relays.IsValidPort(port)) port = relays.PickPort(Random);

            var config = new TunnelConfig
            {
                Ipv4Address = AppSettings.DeviceIpv4,
                Ipv6Address = AppSettings.DeviceIpv6,
                AllowLan = AppSettings.AllowLan,
                Mtu = AppSettings.Mtu >= MinMtu && AppSettings.Mtu <= MaxMtu ? AppSettings.Mtu : DefaultMtu,
                DnsServers = DnsServers(relays),
            };

            if (AppSettings.Multihop)
            {
                // The exit relay's tunnel runs inside the entry relay's.
                Relay entry = relays.PickRelay(AppSettings.EntryLocation, Random, exit);
                if (entry == null)
                {
                    throw new VpnException("No other server is available in " + relays.DescribeLocation(AppSettings.EntryLocation) + " to enter through. Pick another entry location.");
                }
                config.EntryHostname = entry.Hostname;
                config.EntryPublicKey = entry.PublicKey;
                config.EntryAddress = entry.Ipv4Address;
                config.EntryPort = port;
                config.ExitHostname = exit.Hostname;
                config.ExitPublicKey = exit.PublicKey;
                config.ExitAddress = exit.Ipv4Address;
                config.ExitPort = MultihopExitPort;
            }
            else
            {
                config.EntryHostname = exit.Hostname;
                config.EntryPublicKey = exit.PublicKey;
                config.EntryAddress = exit.Ipv4Address;
                config.EntryPort = port;
            }
            return config;
        }

        /// <summary>
        /// The DNS servers for the tunnel (mullvad-daemon's dns.rs): the user's own, else
        /// Mullvad's blocking resolver for the chosen blockers, else the relay itself.
        /// </summary>
        private static List<string> DnsServers(RelayList relays)
        {
            var servers = new List<string>();
            if (AppSettings.UseCustomDns)
            {
                foreach (string server in AppSettings.CustomDnsServers.Split(new[] { ',' }, StringSplitOptions.RemoveEmptyEntries))
                {
                    if (server.Trim().Length > 0) servers.Add(server.Trim());
                }
                if (servers.Count > 0) return servers;
            }

            int blockers = 0;
            if (AppSettings.BlockAds) blockers |= 1 << 0;
            if (AppSettings.BlockTrackers) blockers |= 1 << 1;
            if (AppSettings.BlockMalware) blockers |= 1 << 2;
            if (AppSettings.BlockAdultContent) blockers |= 1 << 3;
            if (AppSettings.BlockGambling) blockers |= 1 << 4;
            if (AppSettings.BlockSocialMedia) blockers |= 1 << 5;
            if (blockers != 0)
            {
                servers.Add("100.64.0." + blockers);
                return servers;
            }

            servers.Add(relays.Ipv4Gateway);
            if (AppSettings.DeviceIpv6.Length > 0) servers.Add(relays.Ipv6Gateway);
            return servers;
        }
    }
}
