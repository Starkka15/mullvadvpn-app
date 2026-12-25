using System;
using System.Threading.Tasks;
using MullvadVpn.Services;
using Windows.System;
using Windows.UI.Xaml;
using Windows.UI.Xaml.Controls;
using Windows.UI.Xaml.Input;
using Windows.UI.Xaml.Navigation;

namespace MullvadVpn.Views
{
    public sealed partial class LoginPage : Page
    {
        private const int AccountNumberLength = 16;
        private bool formatting;

        public LoginPage()
        {
            InitializeComponent();
        }

        protected override void OnNavigatedTo(NavigationEventArgs e)
        {
            if (App.LoginNotice.Length > 0)
            {
                NoticeText.Text = App.LoginNotice;
                NoticeText.Visibility = Visibility.Visible;
                App.LoginNotice = "";
            }
        }

        /// <summary>Keeps the number in groups of four while it is typed.</summary>
        private void OnAccountChanged(object sender, TextChangedEventArgs e)
        {
            if (formatting) return;
            string digits = Session.NormalizeAccountNumber(AccountBox.Text);
            if (digits.Length > AccountNumberLength) digits = digits.Substring(0, AccountNumberLength);
            string formatted = Session.FormatAccountNumber(digits);
            if (formatted != AccountBox.Text)
            {
                formatting = true;
                AccountBox.Text = formatted;
                AccountBox.SelectionStart = formatted.Length;
                formatting = false;
            }
            LoginButton.IsEnabled = digits.Length >= 10;
            ErrorText.Text = "";
        }

        private void OnAccountKeyDown(object sender, KeyRoutedEventArgs e)
        {
            if (e.Key == VirtualKey.Enter && LoginButton.IsEnabled)
            {
                e.Handled = true;
                OnLoginClick(sender, null);
            }
        }

        private async void OnLoginClick(object sender, RoutedEventArgs e)
        {
            await LoginAsync(Session.NormalizeAccountNumber(AccountBox.Text));
        }

        private async void OnCreateClick(object sender, RoutedEventArgs e)
        {
            SetBusy(true);
            try
            {
                string account = await MullvadApi.CreateAccountAsync();
                AccountBox.Text = Session.FormatAccountNumber(account);
                await LoginAsync(account);
            }
            catch (ApiException error)
            {
                ErrorText.Text = error.Message;
                SetBusy(false);
            }
        }

        private async Task LoginAsync(string account)
        {
            SetBusy(true);
            try
            {
                await Session.LoginAsync(account);
                await RefreshRelaysAsync();
                App.ShowMain();
            }
            catch (ApiException error) when (error.Code == ApiException.MaxDevicesReached)
            {
                // A device has to go before this one fits; that page logs in afterwards.
                SetBusy(false);
                Frame.Navigate(typeof(DevicesPage), account);
            }
            catch (ApiException error)
            {
                ErrorText.Text = error.Message;
                SetBusy(false);
            }
            catch (Exception error)
            {
                ErrorText.Text = "Could not log in: " + error.Message;
                SetBusy(false);
            }
        }

        /// <summary>Logged in is logged in; the main page fetches the list again if this fails.</summary>
        internal static async Task RefreshRelaysAsync()
        {
            try
            {
                await RelayList.RefreshAsync();
            }
            catch (ApiException)
            {
            }
        }

        private void SetBusy(bool busy)
        {
            Busy.IsActive = busy;
            AccountBox.IsEnabled = !busy;
            CreateButton.IsEnabled = !busy;
            LoginButton.IsEnabled = !busy && Session.NormalizeAccountNumber(AccountBox.Text).Length >= 10;
            if (busy) ErrorText.Text = "";
        }
    }
}
