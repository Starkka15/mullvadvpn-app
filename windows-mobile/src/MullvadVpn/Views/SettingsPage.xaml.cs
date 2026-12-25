using Windows.UI.Xaml;
using Windows.UI.Xaml.Controls;

namespace MullvadVpn.Views
{
    public sealed partial class SettingsPage : Page
    {
        public SettingsPage()
        {
            InitializeComponent();
            VersionText.Text = "Version " + App.Version;
        }

        private void OnAccountClick(object sender, RoutedEventArgs e) => Frame.Navigate(typeof(AccountPage));

        private void OnVpnSettingsClick(object sender, RoutedEventArgs e) => Frame.Navigate(typeof(VpnSettingsPage));

        private void OnLeakCheckClick(object sender, RoutedEventArgs e) => Frame.Navigate(typeof(LeakCheckPage));

        private void OnLogClick(object sender, RoutedEventArgs e) => Frame.Navigate(typeof(LogPage));

        private void OnBackClick(object sender, RoutedEventArgs e) => Frame.GoBack();
    }
}
