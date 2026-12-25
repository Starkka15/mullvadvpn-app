using System;
using System.Collections.Generic;
using System.Threading.Tasks;
using MullvadVpn.Services;
using Windows.UI.Popups;
using Windows.UI.Xaml;
using Windows.UI.Xaml.Controls;
using Windows.UI.Xaml.Media;
using Windows.UI.Xaml.Navigation;

namespace MullvadVpn.Views
{
    /// <summary>
    /// The account's devices, each with a button to remove it. Reached from the account page,
    /// or from logging in when the account is full: then it is navigated to with the account
    /// number, and logs in once a device has been removed.
    /// </summary>
    public sealed partial class DevicesPage : Page
    {
        /// <summary>How many devices a Mullvad account can have.</summary>
        private const int MaxDevices = 5;

        private string account = "";
        /// <summary>True when logging in waits on this page.</summary>
        private bool loggingIn;

        public DevicesPage()
        {
            InitializeComponent();
        }

        protected override async void OnNavigatedTo(NavigationEventArgs e)
        {
            loggingIn = e.Parameter is string;
            account = e.Parameter as string ?? AppSettings.AccountNumber;
            IntroText.Text = loggingIn
                ? "This account already has the most devices it can have. Remove one to log in on this phone."
                : "The devices that are logged in to this account. Removing one logs it out.";
            await LoadAsync();
        }

        private async Task LoadAsync()
        {
            Busy.IsActive = true;
            ErrorText.Text = "";
            try
            {
                Show(await MullvadApi.ListDevicesAsync(account));
            }
            catch (ApiException error)
            {
                ErrorText.Text = error.Message;
            }
            Busy.IsActive = false;
        }

        private void Show(List<Device> devices)
        {
            DeviceList.Children.Clear();
            string current = AppSettings.DeviceId;
            foreach (Device device in devices)
            {
                bool isCurrent = !loggingIn && device.Id == current;
                var row = new Grid
                {
                    Background = (Brush)Application.Current.Resources["BlueBrush"],
                    Margin = new Thickness(0, 0, 0, 1),
                    Padding = new Thickness(16, 8, 4, 8),
                };
                row.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
                row.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

                var text = new StackPanel { VerticalAlignment = VerticalAlignment.Center };
                text.Children.Add(new TextBlock
                {
                    Text = device.PrettyName + (isCurrent ? " (this phone)" : ""),
                    FontSize = 18,
                });
                text.Children.Add(new TextBlock
                {
                    Text = "Created " + device.Created.ToLocalTime().ToString("d"),
                    FontSize = 14,
                    Foreground = (Brush)Application.Current.Resources["White60Brush"],
                });
                row.Children.Add(text);

                if (!isCurrent)
                {
                    var remove = new Button
                    {
                        Content = "\uE74D",
                        Style = (Style)Application.Current.Resources["HeaderButton"],
                        Tag = device,
                    };
                    Windows.UI.Xaml.Automation.AutomationProperties.SetName(remove, "Remove " + device.PrettyName);
                    remove.Click += OnRemoveClick;
                    Grid.SetColumn(remove, 1);
                    row.Children.Add(remove);
                }
                DeviceList.Children.Add(row);
            }
            ContinueButton.Visibility = loggingIn && devices.Count < MaxDevices ? Visibility.Visible : Visibility.Collapsed;
        }

        private async void OnRemoveClick(object sender, RoutedEventArgs e)
        {
            var device = (Device)((Button)sender).Tag;
            var dialog = new MessageDialog(
                "Remove " + device.PrettyName + "? It will be logged out and can't connect until it logs in again.",
                "Remove device");
            var remove = new UICommand("Remove");
            dialog.Commands.Add(remove);
            dialog.Commands.Add(new UICommand("Cancel"));
            dialog.CancelCommandIndex = 1;
            if (await dialog.ShowAsync() != remove) return;

            Busy.IsActive = true;
            ErrorText.Text = "";
            try
            {
                await MullvadApi.RemoveDeviceAsync(account, device.Id);
            }
            catch (ApiException error)
            {
                ErrorText.Text = error.Message;
            }
            await LoadAsync();
        }

        private async void OnContinueClick(object sender, RoutedEventArgs e)
        {
            ContinueButton.IsEnabled = false;
            Busy.IsActive = true;
            ErrorText.Text = "";
            try
            {
                await Session.LoginAsync(account);
                await LoginPage.RefreshRelaysAsync();
                App.ShowMain();
                return;
            }
            catch (ApiException error)
            {
                ErrorText.Text = error.Message;
            }
            Busy.IsActive = false;
            ContinueButton.IsEnabled = true;
        }

        private void OnBackClick(object sender, RoutedEventArgs e) => Frame.GoBack();
    }
}
