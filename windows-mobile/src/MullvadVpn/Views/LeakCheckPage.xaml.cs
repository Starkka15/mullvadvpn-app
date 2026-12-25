using System;
using System.Threading.Tasks;
using MullvadVpn.Services;
using MullvadVpn.Tunnel;
using Windows.System;
using Windows.UI.Xaml;
using Windows.UI.Xaml.Controls;
using Windows.UI.Xaml.Navigation;

namespace MullvadVpn.Views
{
    /// <summary>
    /// Opens Mullvad's connection checks (am.i.mullvad.net) in the browser. They can't run
    /// inside the app: Windows routes the VPN app's own connections differently from other
    /// apps', so the app would be checking something else than what the phone sends.
    /// </summary>
    public sealed partial class LeakCheckPage : Page
    {
        public LeakCheckPage()
        {
            InitializeComponent();
        }

        protected override async void OnNavigatedTo(NavigationEventArgs e)
        {
            // For the log only: how the app's own connections are routed.
            try
            {
                bool connected = await VpnController.GetStateAsync() == TunnelState.Connected;
                Diagnostics.Log("Leak check page, " + (connected ? "connected" : "not connected"));
                Diagnostics.Log("Probe " + await LeakCheck.ProbeAsync("ipv4.am.i.mullvad.net", "443"));
                Diagnostics.Log("Probe " + await LeakCheck.ProbeAsync("10.64.0.1", "53"));
                Diagnostics.Log("Own path: " + await LeakCheck.OwnPathAsync());
            }
            catch (Exception error)
            {
                Diagnostics.Log("Probe failed: " + error.Message);
            }
        }

        private void OnBackClick(object sender, RoutedEventArgs e)
        {
            if (Frame.CanGoBack) Frame.GoBack();
        }

        private async void OnIpv4Click(object sender, RoutedEventArgs e)
        {
            await OpenAsync("https://ipv4.am.i.mullvad.net/connected");
        }

        private async void OnIpv6Click(object sender, RoutedEventArgs e)
        {
            await OpenAsync("https://ipv6.am.i.mullvad.net/connected");
        }

        private async void OnDnsClick(object sender, RoutedEventArgs e)
        {
            // A name nobody has looked up before, so that no cache can answer.
            await OpenAsync("https://" + Guid.NewGuid().ToString("N") + ".dnsleak.am.i.mullvad.net/");
        }

        private static async Task OpenAsync(string url)
        {
            Diagnostics.Log("Leak check opened in the browser: " + new Uri(url).Host);
            await Launcher.LaunchUriAsync(new Uri(url));
        }
    }
}
