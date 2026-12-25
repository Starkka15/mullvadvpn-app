using System;
using System.Threading.Tasks;
using MullvadVpn.Services;
using MullvadVpn.Views;
using Windows.ApplicationModel;
using Windows.ApplicationModel.Activation;
using Windows.Foundation.Metadata;
using Windows.UI;
using Windows.UI.Core;
using Windows.UI.ViewManagement;
using Windows.UI.Xaml;
using Windows.UI.Xaml.Controls;

namespace MullvadVpn
{
    public sealed partial class App : Application
    {
        /// <summary>The package's version, like "0.1.0".</summary>
        internal static string Version
        {
            get
            {
                PackageVersion version = Package.Current.Id.Version;
                return version.Major + "." + version.Minor + "." + version.Build;
            }
        }

        /// <summary>
        /// Set by a page that changed what to connect to (a new location); the main page
        /// connects when it sees it.
        /// </summary>
        internal static bool ConnectRequested;

        /// <summary>Shown once on the login page, after this device was logged out from elsewhere.</summary>
        internal static string LoginNotice = "";

        public App()
        {
            InitializeComponent();
        }

        internal static Frame RootFrame => Window.Current.Content as Frame;

        protected override void OnLaunched(LaunchActivatedEventArgs args)
        {
            var frame = Window.Current.Content as Frame;
            if (frame == null)
            {
                frame = new Frame();
                Window.Current.Content = frame;
                SystemNavigationManager.GetForCurrentView().BackRequested += OnBackRequested;
                StyleSystemBars();
            }

            if (frame.Content == null)
            {
                frame.Navigate(Session.IsLoggedIn ? typeof(MainPage) : typeof(LoginPage));
            }
            Window.Current.Activate();
        }

        private void OnBackRequested(object sender, BackRequestedEventArgs args)
        {
            Frame frame = RootFrame;
            if (frame != null && frame.CanGoBack)
            {
                args.Handled = true;
                frame.GoBack();
            }
        }

        private static void StyleSystemBars()
        {
            Color darkBlue = Color.FromArgb(0xFF, 0x19, 0x2E, 0x45);
            if (ApiInformation.IsTypePresent("Windows.UI.ViewManagement.StatusBar"))
            {
                StatusBar bar = StatusBar.GetForCurrentView();
                bar.BackgroundColor = darkBlue;
                bar.BackgroundOpacity = 1;
                bar.ForegroundColor = Colors.White;
            }
        }

        /// <summary>Shows the main page as the only page (after logging in).</summary>
        internal static void ShowMain()
        {
            RootFrame.Navigate(typeof(MainPage));
            RootFrame.BackStack.Clear();
        }

        /// <summary>Shows the login page as the only page (after logging out).</summary>
        internal static void ShowLogin()
        {
            RootFrame.Navigate(typeof(LoginPage));
            RootFrame.BackStack.Clear();
        }

        /// <summary>
        /// Runs work nobody waits for, such as a refresh in the background. What it throws
        /// is dropped: these are things that are simply tried again later.
        /// </summary>
        internal static async void RunInBackground(Func<Task> work)
        {
            try
            {
                await work();
            }
            catch (Exception)
            {
            }
        }
    }
}
