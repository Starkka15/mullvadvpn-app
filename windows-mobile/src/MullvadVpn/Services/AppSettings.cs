using System;
using Windows.Foundation.Collections;
using Windows.Security.Credentials;
using Windows.Storage;

namespace MullvadVpn.Services
{
    /// <summary>The app's saved state: the account, this device, and the user's settings.</summary>
    internal static class AppSettings
    {
        private const string AccountResource = "MullvadVpn.Account";
        private const string AccountUserName = "account-number";

        private static IPropertySet Values => ApplicationData.Current.LocalSettings.Values;

        private static string GetString(string name, string fallback = "") =>
            Values[name] is string value ? value : fallback;

        private static bool GetBool(string name, bool fallback = false) =>
            Values[name] is bool value ? value : fallback;

        private static int GetInt(string name, int fallback = 0) =>
            Values[name] is int value ? value : fallback;

        private static long GetLong(string name, long fallback = 0) =>
            Values[name] is long value ? value : fallback;

        // The account number is the account's only secret, so it goes in the credential locker.

        public static string AccountNumber
        {
            get
            {
                try
                {
                    PasswordCredential credential = new PasswordVault().Retrieve(AccountResource, AccountUserName);
                    credential.RetrievePassword();
                    return credential.Password;
                }
                catch (Exception)
                {
                    // Retrieve throws when there is no such credential.
                    return "";
                }
            }
            set
            {
                var vault = new PasswordVault();
                if (string.IsNullOrEmpty(value))
                {
                    try { vault.Remove(vault.Retrieve(AccountResource, AccountUserName)); }
                    catch (Exception) { /* nothing saved */ }
                }
                else
                {
                    vault.Add(new PasswordCredential(AccountResource, AccountUserName, value));
                }
            }
        }

        /// <summary>When the account's paid time ends (Unix seconds), 0 if not known yet.</summary>
        public static long AccountExpiry
        {
            get => GetLong("AccountExpiry");
            set => Values["AccountExpiry"] = value;
        }

        // This device, as registered with Mullvad.

        public static string DeviceId
        {
            get => GetString("DeviceId");
            set => Values["DeviceId"] = value;
        }

        public static string DeviceName
        {
            get => GetString("DeviceName");
            set => Values["DeviceName"] = value;
        }

        /// <summary>The device's addresses in the tunnel, without prefix length.</summary>
        public static string DeviceIpv4
        {
            get => GetString("DeviceIpv4");
            set => Values["DeviceIpv4"] = value;
        }

        public static string DeviceIpv6
        {
            get => GetString("DeviceIpv6");
            set => Values["DeviceIpv6"] = value;
        }

        /// <summary>When the device's WireGuard key was made (Unix seconds).</summary>
        public static long KeyCreated
        {
            get => GetLong("KeyCreated");
            set => Values["KeyCreated"] = value;
        }

        // Location. A location is "any", a country ("se"), a city ("se-got") or a relay's
        // hostname ("se-got-wg-001").

        public static string Location
        {
            get => GetString("Location", "se");
            set => Values["Location"] = value;
        }

        public static bool Multihop
        {
            get => GetBool("Multihop");
            set => Values["Multihop"] = value;
        }

        public static string EntryLocation
        {
            get => GetString("EntryLocation", "se");
            set => Values["EntryLocation"] = value;
        }

        // VPN settings.

        /// <summary>
        /// The W10M kill switch: the VPN profile is made always-on, so Windows brings the
        /// tunnel up by itself at startup and after a network change.
        /// </summary>
        public static bool KillSwitch
        {
            get => GetBool("KillSwitch");
            set => Values["KillSwitch"] = value;
        }

        public static bool AllowLan
        {
            get => GetBool("AllowLan");
            set => Values["AllowLan"] = value;
        }

        public static bool BlockAds
        {
            get => GetBool("BlockAds");
            set => Values["BlockAds"] = value;
        }

        public static bool BlockTrackers
        {
            get => GetBool("BlockTrackers");
            set => Values["BlockTrackers"] = value;
        }

        public static bool BlockMalware
        {
            get => GetBool("BlockMalware");
            set => Values["BlockMalware"] = value;
        }

        public static bool BlockAdultContent
        {
            get => GetBool("BlockAdultContent");
            set => Values["BlockAdultContent"] = value;
        }

        public static bool BlockGambling
        {
            get => GetBool("BlockGambling");
            set => Values["BlockGambling"] = value;
        }

        public static bool BlockSocialMedia
        {
            get => GetBool("BlockSocialMedia");
            set => Values["BlockSocialMedia"] = value;
        }

        public static bool UseCustomDns
        {
            get => GetBool("UseCustomDns");
            set => Values["UseCustomDns"] = value;
        }

        /// <summary>The custom DNS servers, separated by commas.</summary>
        public static string CustomDnsServers
        {
            get => GetString("CustomDnsServers");
            set => Values["CustomDnsServers"] = value;
        }

        /// <summary>The relay port to use, 0 for automatic.</summary>
        public static int Port
        {
            get => GetInt("Port");
            set => Values["Port"] = value;
        }

        /// <summary>The tunnel's MTU, 0 for the default.</summary>
        public static int Mtu
        {
            get => GetInt("Mtu");
            set => Values["Mtu"] = value;
        }

        /// <summary>Forgets the account and the device; the user's settings stay.</summary>
        public static void ClearAccount()
        {
            AccountNumber = "";
            foreach (string name in new[] { "AccountExpiry", "DeviceId", "DeviceName", "DeviceIpv4", "DeviceIpv6", "KeyCreated" })
            {
                Values.Remove(name);
            }
        }
    }
}
