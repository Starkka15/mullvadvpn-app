using System;
using System.Threading.Tasks;
using MullvadVpn.Shared;
using MullvadVpn.Tunnel;

namespace MullvadVpn.Services
{
    /// <summary>
    /// Logging in and out. Logging in registers this phone as a device on the account, with
    /// a WireGuard key made here; the relays accept the device by that key.
    /// </summary>
    internal static class Session
    {
        /// <summary>Mullvad's apps replace the device's key this often.</summary>
        private static readonly TimeSpan KeyRotationInterval = TimeSpan.FromDays(30);

        public static bool IsLoggedIn => AppSettings.DeviceId.Length > 0 && AppSettings.DeviceIpv4.Length > 0;

        /// <summary>"1234 5678 9012 3456" as typed becomes "1234567890123456".</summary>
        public static string NormalizeAccountNumber(string text)
        {
            var digits = new System.Text.StringBuilder();
            foreach (char c in text)
            {
                if (c >= '0' && c <= '9') digits.Append(c);
            }
            return digits.ToString();
        }

        /// <summary>"1234 5678 9012 3456" for showing.</summary>
        public static string FormatAccountNumber(string account)
        {
            var text = new System.Text.StringBuilder();
            for (int i = 0; i < account.Length; i++)
            {
                if (i > 0 && i % 4 == 0) text.Append(' ');
                text.Append(account[i]);
            }
            return text.ToString();
        }

        /// <summary>
        /// Logs in. Throws <see cref="ApiException"/>: INVALID_ACCOUNT for a wrong number,
        /// MAX_DEVICES_REACHED when a device has to be removed from the account first.
        /// </summary>
        public static async Task LoginAsync(string account)
        {
            DateTimeOffset expiry = await MullvadApi.GetAccountExpiryAsync(account);

            string privateKey = Keys.GeneratePrivateKey();
            Device device = await MullvadApi.CreateDeviceAsync(account, Keys.GetPublicKey(privateKey));

            DeviceKey.Save(Convert.FromBase64String(privateKey));
            AppSettings.AccountNumber = account;
            AppSettings.AccountExpiry = expiry.ToUnixTimeSeconds();
            AppSettings.KeyCreated = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
            SaveDevice(device);
        }

        /// <summary>Removes this device from the account and forgets the account.</summary>
        public static async Task LogoutAsync()
        {
            try
            {
                await VpnController.RemoveProfileAsync();
            }
            catch (Exception)
            {
                // Logging out goes on without the profile.
            }

            string account = AppSettings.AccountNumber;
            string device = AppSettings.DeviceId;
            if (account.Length > 0 && device.Length > 0)
            {
                try
                {
                    await MullvadApi.RemoveDeviceAsync(account, device);
                }
                catch (ApiException)
                {
                    // Offline, or already removed: the account's device list shows it and it
                    // can be removed from another device.
                }
            }
            Forget();
        }

        /// <summary>Forgets the account without telling Mullvad (the device is gone there already).</summary>
        public static void Forget()
        {
            MullvadApi.ForgetToken();
            DeviceKey.Clear();
            TunnelConfig.Clear();
            AppSettings.ClearAccount();
        }

        /// <summary>
        /// Checks with Mullvad that the device still exists, updates the account's expiry and
        /// replaces the device's key when it is due. Returns false when the device was removed
        /// from the account (from another device or the website), which logs this one out.
        /// Network failures change nothing.
        /// </summary>
        public static async Task<bool> RefreshAsync()
        {
            string account = AppSettings.AccountNumber;
            string deviceId = AppSettings.DeviceId;
            if (account.Length == 0 || deviceId.Length == 0) return true;

            try
            {
                Device device = await MullvadApi.GetDeviceAsync(account, deviceId);
                AppSettings.DeviceName = device.Name;
                AppSettings.AccountExpiry = (await MullvadApi.GetAccountExpiryAsync(account)).ToUnixTimeSeconds();
                await RotateKeyIfDueAsync(account, deviceId);
                return true;
            }
            catch (ApiException error) when (error.Code == ApiException.DeviceNotFound || error.Code == ApiException.InvalidAccount)
            {
                try { await VpnController.RemoveProfileAsync(); } catch (Exception) { /* as in LogoutAsync */ }
                Forget();
                return false;
            }
            catch (ApiException)
            {
                return true;
            }
        }

        private static async Task RotateKeyIfDueAsync(string account, string deviceId)
        {
            long age = DateTimeOffset.UtcNow.ToUnixTimeSeconds() - AppSettings.KeyCreated;
            if (age < (long)KeyRotationInterval.TotalSeconds) return;
            // A running tunnel uses the old key; the next start of the app gets to it.
            if (await VpnController.GetStateAsync() != TunnelState.Disconnected) return;

            string privateKey = Keys.GeneratePrivateKey();
            Device device = await MullvadApi.RotateDeviceKeyAsync(account, deviceId, Keys.GetPublicKey(privateKey));
            DeviceKey.Save(Convert.FromBase64String(privateKey));
            AppSettings.KeyCreated = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
            SaveDevice(device);
        }

        private static void SaveDevice(Device device)
        {
            AppSettings.DeviceId = device.Id;
            AppSettings.DeviceName = device.Name;
            if (device.Ipv4Address.Length > 0) AppSettings.DeviceIpv4 = device.Ipv4Address;
            if (device.Ipv6Address.Length > 0) AppSettings.DeviceIpv6 = device.Ipv6Address;
        }
    }
}
