using System;
using System.Threading.Tasks;
using MullvadVpn.Services;
using MullvadVpn.Shared;
using Windows.UI.Xaml;
using Windows.UI.Xaml.Controls;
using Windows.UI.Xaml.Media;
using Windows.UI.Xaml.Navigation;

namespace MullvadVpn.Views
{
    /// <summary>The connect screen: whether the connection is secure, through where, and the button.</summary>
    public sealed partial class MainPage : Page
    {
        private static readonly TimeSpan PollInterval = TimeSpan.FromSeconds(1);
        /// <summary>A handshake normally takes well under a second; say so after this long.</summary>
        private static readonly TimeSpan SlowConnect = TimeSpan.FromSeconds(15);
        /// <summary>The account check is repeated this often while the page is open.</summary>
        private static readonly TimeSpan AccountInterval = TimeSpan.FromHours(1);

        private readonly DispatcherTimer timer = new DispatcherTimer { Interval = PollInterval };
        private TunnelState state = TunnelState.Disconnected;
        private bool stateKnown;
        private bool polling;
        /// <summary>True between the user's tap and Windows' answer.</summary>
        private bool working;
        private string failure = "";
        private DateTimeOffset connectingSince;
        private DateTimeOffset accountChecked;
        private GeoLocation location;
        /// <summary>Counts location lookups, so that a late answer for an old state is dropped.</summary>
        private int lookup;

        public MainPage()
        {
            InitializeComponent();
            timer.Tick += async (sender, args) => await PollAsync();
        }

        protected override async void OnNavigatedTo(NavigationEventArgs e)
        {
            RelayList.Updated += OnRelaysUpdated;
            timer.Start();
            await RelayList.LoadAsync();
            ShowLocationName();
            await PollAsync();

            if (App.ConnectRequested)
            {
                App.ConnectRequested = false;
                await RunAsync(VpnController.ReconnectOrConnectAsync);
            }
            App.RunInBackground(() => RelayList.RefreshAsync());
            CheckAccount();
        }

        protected override void OnNavigatedFrom(NavigationEventArgs e)
        {
            timer.Stop();
            RelayList.Updated -= OnRelaysUpdated;
        }

        private void OnRelaysUpdated(object sender, EventArgs e)
        {
            var ignored = Dispatcher.RunAsync(Windows.UI.Core.CoreDispatcherPriority.Normal, ShowLocationName);
        }

        /// <summary>
        /// Asks Mullvad whether this device is still on the account; if it was removed, the
        /// app goes back to the login page.
        /// </summary>
        private void CheckAccount()
        {
            if (DateTimeOffset.UtcNow - accountChecked < AccountInterval) return;
            accountChecked = DateTimeOffset.UtcNow;
            App.RunInBackground(async () =>
            {
                if (!await Session.RefreshAsync())
                {
                    App.LoginNotice = "This device was removed from the account. Log in again to use it.";
                    App.ShowLogin();
                    return;
                }
                Render();
            });
        }

        private async Task PollAsync()
        {
            if (polling) return;
            polling = true;
            try
            {
                TunnelState now = await VpnController.GetStateAsync();
                if (!stateKnown || now != state)
                {
                    bool secureChanged = !stateKnown || (now == TunnelState.Connected) != (state == TunnelState.Connected);
                    if (now == TunnelState.Connecting && state != TunnelState.Connecting) connectingSince = DateTimeOffset.UtcNow;
                    state = now;
                    stateKnown = true;
                    if (now == TunnelState.Connected) failure = "";
                    if (secureChanged && (now == TunnelState.Connected || now == TunnelState.Disconnected))
                    {
                        LookUpLocation();
                    }
                }
                Render();
                CheckAccount();
            }
            catch (Exception)
            {
                // Windows' VPN service didn't answer; the next tick asks again.
            }
            finally
            {
                polling = false;
            }
        }

        /// <summary>Asks Mullvad's connection check where the internet sees us now.</summary>
        private async void LookUpLocation()
        {
            int mine = ++lookup;
            location = null;
            // Right after a change of route the first request often still fails.
            for (int attempt = 0; attempt < 3 && mine == lookup; attempt++)
            {
                GeoLocation found = await GeoIp.GetAsync();
                if (mine != lookup) return;
                if (found != null)
                {
                    location = found;
                    Render();
                    return;
                }
                await Task.Delay(TimeSpan.FromSeconds(2));
            }
        }

        private void Render()
        {
            TunnelConfig config = TunnelConfig.Load();
            bool connecting = state == TunnelState.Connecting;
            bool connected = state == TunnelState.Connected;
            bool up = connecting || connected;

            Header.Background = Brush(up ? "GreenBrush" : "RedBrush");
            Busy.IsActive = connecting || state == TunnelState.Disconnecting || working;

            if (connected)
            {
                StatusText.Text = "SECURE CONNECTION";
                StatusText.Foreground = Brush("GreenBrush");
            }
            else if (connecting)
            {
                StatusText.Text = "CREATING SECURE CONNECTION";
                StatusText.Foreground = Brush("WhiteBrush");
            }
            else if (state == TunnelState.Disconnecting)
            {
                StatusText.Text = "DISCONNECTING";
                StatusText.Foreground = Brush("WhiteBrush");
            }
            else
            {
                StatusText.Text = "UNSECURED CONNECTION";
                StatusText.Foreground = Brush("RedBrush");
            }

            // Connected or connecting: the relay we are going through. Otherwise: where the
            // internet sees this phone, once the lookup has answered.
            RelayList relays = RelayList.Current;
            if (up && config != null)
            {
                string exitHostname = config.IsMultihop ? config.ExitHostname : config.EntryHostname;
                City city = relays?.FindRelay(exitHostname) is Relay relay ? relays.FindCity(relay.Location) : null;
                CountryText.Text = city?.Country.Name ?? "";
                CityText.Text = city?.Name ?? "";
                RelayText.Text = config.IsMultihop ? exitHostname + " via " + config.EntryHostname : exitHostname;
                InText.Text = "In  " + config.EntryAddress + ":" + config.EntryPort + " UDP";
                OutText.Text = connected && location != null && location.IsMullvadExit ? "Out  " + location.Ip : "";
            }
            else
            {
                CountryText.Text = location?.Country ?? "";
                CityText.Text = location?.City ?? "";
                RelayText.Text = "";
                InText.Text = "";
                OutText.Text = location != null && state == TunnelState.Disconnected ? "Your IP  " + location.Ip : "";
            }

            if (connected)
            {
                TunnelStatus status = TunnelStatus.Load();
                TrafficText.Text = "Sent " + FormatBytes(status.BytesSent) + ", received " + FormatBytes(status.BytesReceived);
            }
            else
            {
                TrafficText.Text = "";
            }

            if (up || state == TunnelState.Disconnecting)
            {
                ConnectButton.Content = connected ? "Disconnect" : "Cancel";
                ConnectButton.Style = (Style)Application.Current.Resources["RedButton"];
                ReconnectButton.Visibility = connected ? Visibility.Visible : Visibility.Collapsed;
            }
            else
            {
                ConnectButton.Content = "Secure my connection";
                ConnectButton.Style = (Style)Application.Current.Resources["GreenButton"];
                ReconnectButton.Visibility = Visibility.Collapsed;
            }
            ConnectButton.IsEnabled = !working && state != TunnelState.Disconnecting;
            ReconnectButton.IsEnabled = !working;
            LocationButton.IsEnabled = !working;

            RenderBanner(connecting);
        }

        private void RenderBanner(bool connecting)
        {
            long expiry = AppSettings.AccountExpiry;
            long now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
            string title = "";
            string text = "";
            if (failure.Length > 0)
            {
                title = "COULD NOT CONNECT";
                text = failure;
            }
            else if (expiry != 0 && expiry <= now)
            {
                title = "OUT OF TIME";
                text = "The account has no time left. Add time on Mullvad's website or redeem a voucher on the account page to connect.";
            }
            else if (connecting && DateTimeOffset.UtcNow - connectingSince > SlowConnect)
            {
                title = "STILL CONNECTING";
                text = "The server hasn't answered yet. The network may be blocking the connection; another location or port may get through.";
            }
            else if (expiry != 0 && expiry - now < 3 * 24 * 3600)
            {
                title = "ACCOUNT CREDIT EXPIRES SOON";
                long hours = (expiry - now) / 3600;
                text = hours >= 24 ? (hours / 24) + " days left." : hours + " hours left.";
            }

            BannerTitle.Text = title;
            BannerText.Text = text;
            Banner.Visibility = title.Length > 0 ? Visibility.Visible : Visibility.Collapsed;
        }

        private void ShowLocationName()
        {
            RelayList relays = RelayList.Current;
            string name = relays?.DescribeLocation(AppSettings.Location) ?? AppSettings.Location;
            if (AppSettings.Multihop)
            {
                string entry = relays?.DescribeLocation(AppSettings.EntryLocation) ?? AppSettings.EntryLocation;
                name += " via " + entry;
            }
            LocationText.Text = name;
        }

        private static Brush Brush(string name) => (Brush)Application.Current.Resources[name];

        private static string FormatBytes(ulong bytes)
        {
            if (bytes < 1024) return bytes + " B";
            if (bytes < 1024 * 1024) return (bytes / 1024.0).ToString("0.0") + " kB";
            if (bytes < 1024UL * 1024 * 1024) return (bytes / (1024.0 * 1024)).ToString("0.0") + " MB";
            return (bytes / (1024.0 * 1024 * 1024)).ToString("0.00") + " GB";
        }

        /// <summary>Runs a connect or disconnect and shows why it failed, if it did.</summary>
        private async Task RunAsync(Func<Task> action)
        {
            if (working) return;
            working = true;
            failure = "";
            Render();
            try
            {
                await action();
            }
            catch (VpnException error)
            {
                failure = error.Message;
            }
            catch (Exception error)
            {
                failure = "Windows' VPN service failed (0x" + error.HResult.ToString("X8") + ").";
            }
            working = false;
            await PollAsync();
            Render();
        }

        private async void OnConnectClick(object sender, RoutedEventArgs e)
        {
            if (state == TunnelState.Disconnected)
            {
                // The download only happens here when there is no list at all yet.
                await RunAsync(async () =>
                {
                    if (RelayList.Current == null)
                    {
                        try { await RelayList.RefreshAsync(); }
                        catch (ApiException error) { throw new VpnException(error.Message); }
                    }
                    await VpnController.ConnectAsync();
                });
            }
            else
            {
                await RunAsync(VpnController.DisconnectAsync);
            }
        }

        private async void OnReconnectClick(object sender, RoutedEventArgs e)
        {
            await RunAsync(VpnController.ReconnectOrConnectAsync);
        }

        private void OnLocationClick(object sender, RoutedEventArgs e)
        {
            Frame.Navigate(typeof(SelectLocationPage), "exit");
        }

        private void OnAccountClick(object sender, RoutedEventArgs e)
        {
            Frame.Navigate(typeof(AccountPage));
        }

        private void OnSettingsClick(object sender, RoutedEventArgs e)
        {
            Frame.Navigate(typeof(SettingsPage));
        }
    }
}
