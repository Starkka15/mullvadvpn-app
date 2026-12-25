using System;
using System.Collections.Generic;
using MullvadVpn.Services;
using Windows.Networking;
using Windows.UI.Xaml;
using Windows.UI.Xaml.Controls;
using Windows.UI.Xaml.Navigation;

namespace MullvadVpn.Views
{
    /// <summary>
    /// The settings that shape the tunnel. They are saved when the page is left, and a
    /// connected tunnel is then restarted with them.
    /// </summary>
    public sealed partial class VpnSettingsPage : Page
    {
        /// <summary>The saved settings as one string, to see on leaving whether anything changed.</summary>
        private string before = "";

        public VpnSettingsPage()
        {
            InitializeComponent();
        }

        protected override void OnNavigatedTo(NavigationEventArgs e)
        {
            // Coming back from the entry location list keeps what was typed here.
            if (e.NavigationMode != NavigationMode.Back)
            {
                before = Snapshot();
                KillSwitchSwitch.IsOn = AppSettings.KillSwitch;
                AllowLanSwitch.IsOn = AppSettings.AllowLan;
                BlockAdsSwitch.IsOn = AppSettings.BlockAds;
                BlockTrackersSwitch.IsOn = AppSettings.BlockTrackers;
                BlockMalwareSwitch.IsOn = AppSettings.BlockMalware;
                BlockGamblingSwitch.IsOn = AppSettings.BlockGambling;
                BlockAdultSwitch.IsOn = AppSettings.BlockAdultContent;
                BlockSocialSwitch.IsOn = AppSettings.BlockSocialMedia;
                CustomDnsSwitch.IsOn = AppSettings.UseCustomDns;
                CustomDnsBox.Text = AppSettings.CustomDnsServers;
                MultihopSwitch.IsOn = AppSettings.Multihop;
                PortBox.Text = AppSettings.Port == 0 ? "" : AppSettings.Port.ToString();
                MtuBox.Text = AppSettings.Mtu == 0 ? "" : AppSettings.Mtu.ToString();
            }

            RelayList relays = RelayList.Current;
            EntryText.Text = "Entry location: " + (relays?.DescribeLocation(AppSettings.EntryLocation) ?? AppSettings.EntryLocation);
            if (relays != null && relays.PortRanges.Count > 0)
            {
                var ranges = new List<string>();
                foreach (PortRange range in relays.PortRanges)
                {
                    ranges.Add(range.First == range.Last ? range.First.ToString() : range.First + "-" + range.Last);
                }
                PortHint.Text = "Valid ports: " + string.Join(", ", ranges) + ". Leave empty to let the app choose.";
            }
            else
            {
                PortHint.Text = "Leave empty to let the app choose.";
            }
            CustomDnsBox.IsEnabled = CustomDnsSwitch.IsOn;
            EntryButton.IsEnabled = MultihopSwitch.IsOn;
        }

        protected override void OnNavigatingFrom(NavigatingCancelEventArgs e)
        {
            // Going on to the entry location list isn't leaving.
            if (e.SourcePageType == typeof(SelectLocationPage))
            {
                Save();
                return;
            }
            if (!Save())
            {
                // Something typed here can't be used; stay so that the message is seen.
                e.Cancel = true;
                return;
            }
            if (Snapshot() != before)
            {
                App.RunInBackground(VpnController.ReconnectIfConnectedAsync);
            }
        }

        /// <summary>Saves what is on the page. False when a field's value can't be used.</summary>
        private bool Save()
        {
            bool valid = true;

            var servers = new List<string>();
            foreach (string part in CustomDnsBox.Text.Split(new[] { ',', ' ', ';' }, StringSplitOptions.RemoveEmptyEntries))
            {
                if (IsIpAddress(part)) servers.Add(part);
                else valid = false;
            }
            CustomDnsError.Text = valid ? "" : "Enter IP addresses, separated by commas.";
            CustomDnsError.Visibility = valid ? Visibility.Collapsed : Visibility.Visible;
            if (CustomDnsSwitch.IsOn && !valid) return false;

            int port = 0;
            if (PortBox.Text.Trim().Length > 0)
            {
                RelayList relays = RelayList.Current;
                if (!int.TryParse(PortBox.Text.Trim(), out port) || port < 1 || port > 65535 ||
                    (relays != null && !relays.IsValidPort(port)))
                {
                    PortBox.Header = "Port (not one of the valid ports)";
                    PortBox.Focus(FocusState.Programmatic);
                    return false;
                }
            }
            PortBox.Header = "Port";

            int mtu = 0;
            if (MtuBox.Text.Trim().Length > 0)
            {
                if (!int.TryParse(MtuBox.Text.Trim(), out mtu) || mtu < VpnController.MinMtu || mtu > VpnController.MaxMtu)
                {
                    MtuBox.Header = "MTU (outside the valid range)";
                    MtuBox.Focus(FocusState.Programmatic);
                    return false;
                }
            }
            MtuBox.Header = "MTU";

            AppSettings.KillSwitch = KillSwitchSwitch.IsOn;
            AppSettings.AllowLan = AllowLanSwitch.IsOn;
            AppSettings.BlockAds = BlockAdsSwitch.IsOn;
            AppSettings.BlockTrackers = BlockTrackersSwitch.IsOn;
            AppSettings.BlockMalware = BlockMalwareSwitch.IsOn;
            AppSettings.BlockGambling = BlockGamblingSwitch.IsOn;
            AppSettings.BlockAdultContent = BlockAdultSwitch.IsOn;
            AppSettings.BlockSocialMedia = BlockSocialSwitch.IsOn;
            AppSettings.UseCustomDns = CustomDnsSwitch.IsOn && servers.Count > 0;
            if (valid) AppSettings.CustomDnsServers = string.Join(", ", servers);
            AppSettings.Multihop = MultihopSwitch.IsOn;
            AppSettings.Port = port;
            AppSettings.Mtu = mtu;
            return true;
        }

        private static bool IsIpAddress(string text)
        {
            try
            {
                HostNameType type = new HostName(text).Type;
                return type == HostNameType.Ipv4 || type == HostNameType.Ipv6;
            }
            catch (Exception)
            {
                // HostName throws for text that can't be a host name at all.
                return false;
            }
        }

        private static string Snapshot()
        {
            return string.Join("|", AppSettings.KillSwitch, AppSettings.AllowLan, AppSettings.BlockAds, AppSettings.BlockTrackers,
                AppSettings.BlockMalware, AppSettings.BlockGambling, AppSettings.BlockAdultContent,
                AppSettings.BlockSocialMedia, AppSettings.UseCustomDns, AppSettings.CustomDnsServers,
                AppSettings.Multihop, AppSettings.EntryLocation, AppSettings.Port, AppSettings.Mtu);
        }

        private void OnCustomDnsToggled(object sender, RoutedEventArgs e)
        {
            CustomDnsBox.IsEnabled = CustomDnsSwitch.IsOn;
        }

        private void OnMultihopToggled(object sender, RoutedEventArgs e)
        {
            EntryButton.IsEnabled = MultihopSwitch.IsOn;
        }

        private void OnEntryClick(object sender, RoutedEventArgs e)
        {
            Frame.Navigate(typeof(SelectLocationPage), "entry");
        }

        private void OnBackClick(object sender, RoutedEventArgs e) => Frame.GoBack();
    }
}
