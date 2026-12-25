using System;
using System.IO;
using System.Threading.Tasks;
using Windows.Storage;
using Windows.UI.Xaml;
using Windows.UI.Xaml.Controls;
using Windows.UI.Xaml.Navigation;

namespace MullvadVpn.Views
{
    /// <summary>Shows what the VPN plug-in logged (LocalState\tunnel.log), newest last.</summary>
    public sealed partial class LogPage : Page
    {
        /// <summary>The end of the log is what matters; a TextBlock gets slow with much more.</summary>
        private const int MaxCharacters = 20000;

        public LogPage()
        {
            InitializeComponent();
        }

        protected override async void OnNavigatedTo(NavigationEventArgs e)
        {
            string path = Path.Combine(ApplicationData.Current.LocalFolder.Path, "tunnel.log");
            string text = await Task.Run(() =>
            {
                try
                {
                    return File.Exists(path) ? File.ReadAllText(path) : "";
                }
                catch (IOException)
                {
                    // The plug-in is writing to it right now.
                    return "";
                }
            });
            if (text.Length > MaxCharacters) text = text.Substring(text.Length - MaxCharacters);
            LogText.Text = text.Length > 0 ? text : "The tunnel hasn't logged anything yet.";
            Scroller.UpdateLayout();
            Scroller.ChangeView(null, Scroller.ScrollableHeight, null, true);
        }

        private void OnBackClick(object sender, RoutedEventArgs e) => Frame.GoBack();
    }
}
