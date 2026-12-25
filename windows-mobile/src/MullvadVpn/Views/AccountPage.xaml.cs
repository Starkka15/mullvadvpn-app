using System;
using MullvadVpn.Services;
using Windows.ApplicationModel.DataTransfer;
using Windows.UI.Xaml;
using Windows.UI.Xaml.Controls;
using Windows.UI.Xaml.Navigation;

namespace MullvadVpn.Views
{
    public sealed partial class AccountPage : Page
    {
        private string account = "";
        private bool shown;

        public AccountPage()
        {
            InitializeComponent();
        }

        protected override async void OnNavigatedTo(NavigationEventArgs e)
        {
            account = AppSettings.AccountNumber;
            Render();
            try
            {
                AppSettings.AccountExpiry = (await MullvadApi.GetAccountExpiryAsync(account)).ToUnixTimeSeconds();
                Render();
            }
            catch (ApiException)
            {
                // The saved expiry stays on screen.
            }
        }

        private void Render()
        {
            DeviceText.Text = new Device { Name = AppSettings.DeviceName }.PrettyName;
            AccountText.Text = shown ? Session.FormatAccountNumber(account) : "●●●● ●●●● ●●●● ●●●●";
            ShowButton.Content = shown ? "\uED1A" : "\uE7B3";

            long expiry = AppSettings.AccountExpiry;
            if (expiry == 0)
            {
                ExpiryText.Text = "";
            }
            else if (expiry <= DateTimeOffset.UtcNow.ToUnixTimeSeconds())
            {
                ExpiryText.Text = "Out of time";
                ExpiryText.Foreground = (Windows.UI.Xaml.Media.Brush)Application.Current.Resources["RedBrush"];
            }
            else
            {
                ExpiryText.Text = DateTimeOffset.FromUnixTimeSeconds(expiry).ToLocalTime().ToString("f");
                ExpiryText.Foreground = (Windows.UI.Xaml.Media.Brush)Application.Current.Resources["WhiteBrush"];
            }
        }

        private void OnShowClick(object sender, RoutedEventArgs e)
        {
            shown = !shown;
            Render();
        }

        private void OnCopyClick(object sender, RoutedEventArgs e)
        {
            var data = new DataPackage();
            data.SetText(account);
            Clipboard.SetContent(data);
        }

        private void OnVoucherChanged(object sender, TextChangedEventArgs e)
        {
            RedeemButton.IsEnabled = VoucherBox.Text.Trim().Length >= 16;
        }

        private async void OnRedeemClick(object sender, RoutedEventArgs e)
        {
            RedeemButton.IsEnabled = false;
            VoucherText.Text = "";
            try
            {
                DateTimeOffset expiry = await MullvadApi.SubmitVoucherAsync(account, VoucherBox.Text.Trim().ToUpperInvariant());
                AppSettings.AccountExpiry = expiry.ToUnixTimeSeconds();
                VoucherBox.Text = "";
                VoucherText.Text = "Voucher redeemed.";
                Render();
            }
            catch (ApiException error)
            {
                VoucherText.Text = error.Message;
                RedeemButton.IsEnabled = true;
            }
        }

        private void OnDevicesClick(object sender, RoutedEventArgs e)
        {
            Frame.Navigate(typeof(DevicesPage));
        }

        private async void OnLogoutClick(object sender, RoutedEventArgs e)
        {
            LogoutButton.IsEnabled = false;
            Busy.IsActive = true;
            await Session.LogoutAsync();
            App.ShowLogin();
        }

        private void OnBackClick(object sender, RoutedEventArgs e) => Frame.GoBack();
    }
}
