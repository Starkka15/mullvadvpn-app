using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using MullvadVpn.Services;
using Windows.UI.Xaml;
using Windows.UI.Xaml.Controls;
using Windows.UI.Xaml.Navigation;

namespace MullvadVpn.Views
{
    /// <summary>
    /// The list of countries, cities and relays to pick a location from. Navigated to with
    /// "exit" for the location to connect to, or "entry" for multihop's entry location.
    /// </summary>
    public sealed partial class SelectLocationPage : Page
    {
        private readonly ObservableCollection<LocationRow> rows = new ObservableCollection<LocationRow>();
        private bool entry;
        private string selected = "";

        public SelectLocationPage()
        {
            InitializeComponent();
            List.ItemsSource = rows;
        }

        protected override async void OnNavigatedTo(NavigationEventArgs e)
        {
            entry = e.Parameter as string == "entry";
            TitleText.Text = entry ? "Select entry location" : "Select location";
            selected = entry ? AppSettings.EntryLocation : AppSettings.Location;

            await RelayList.LoadAsync();
            if (RelayList.Current == null)
            {
                EmptyText.Text = "Downloading the list of servers...";
                EmptyText.Visibility = Visibility.Visible;
                try
                {
                    await RelayList.RefreshAsync();
                }
                catch (ApiException error)
                {
                    EmptyText.Text = error.Message;
                    return;
                }
            }
            ShowTree();
        }

        /// <summary>The whole tree, opened down to the selected location.</summary>
        private void ShowTree()
        {
            RelayList relays = RelayList.Current;
            rows.Clear();
            if (relays == null) return;
            EmptyText.Visibility = Visibility.Collapsed;

            string[] parts = selected.Split('-');
            string selectedCountry = parts[0];
            string selectedCity = parts.Length >= 2 ? parts[0] + "-" + parts[1] : "";

            rows.Add(new LocationRow { Location = "any", Name = "Automatic", Selected = selected == "any" });
            LocationRow scrollTo = null;
            foreach (Country country in relays.Countries)
            {
                LocationRow countryRow = CountryRow(country);
                rows.Add(countryRow);
                if (country.Code != selectedCountry) continue;
                if (countryRow.Selected) scrollTo = countryRow;
                if (parts.Length < 2) continue;

                countryRow.Expanded = true;
                foreach (City city in country.Cities)
                {
                    LocationRow cityRow = CityRow(city);
                    rows.Add(cityRow);
                    if (cityRow.Selected) scrollTo = cityRow;
                    if (city.Code != selectedCity || parts.Length < 3) continue;

                    cityRow.Expanded = true;
                    foreach (Relay relay in city.Relays)
                    {
                        LocationRow relayRow = RelayRow(relay);
                        rows.Add(relayRow);
                        if (relayRow.Selected) scrollTo = relayRow;
                    }
                }
            }
            if (scrollTo != null) List.ScrollIntoView(scrollTo, ScrollIntoViewAlignment.Leading);
        }

        /// <summary>Everything whose name has the search text in it, as a flat list.</summary>
        private void ShowMatches(string text)
        {
            RelayList relays = RelayList.Current;
            rows.Clear();
            if (relays == null) return;

            foreach (Country country in relays.Countries)
            {
                if (Matches(country.Name, text)) rows.Add(CountryRow(country, false));
                foreach (City city in country.Cities)
                {
                    if (Matches(city.Name, text))
                    {
                        LocationRow row = CityRow(city, false);
                        row.Name = city.Name + ", " + country.Name;
                        rows.Add(row);
                    }
                    foreach (Relay relay in city.Relays)
                    {
                        if (Matches(relay.Hostname, text)) rows.Add(RelayRow(relay));
                    }
                }
            }
            EmptyText.Text = "Nothing matches \"" + text + "\".";
            EmptyText.Visibility = rows.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
        }

        private static bool Matches(string name, string text) =>
            name.IndexOf(text, StringComparison.CurrentCultureIgnoreCase) >= 0;

        private LocationRow CountryRow(Country country, bool expandable = true)
        {
            return new LocationRow
            {
                Location = country.Code,
                Name = country.Name,
                Level = 0,
                Active = RelayList.Current.RelaysFor(country.Code).Count > 0,
                Selected = selected == country.Code,
                HasChildren = expandable,
            };
        }

        private LocationRow CityRow(City city, bool expandable = true)
        {
            return new LocationRow
            {
                Location = city.Code,
                Name = city.Name,
                Level = expandable ? 1 : 0,
                Active = city.Relays.Exists(relay => relay.Active),
                Selected = selected == city.Code,
                HasChildren = expandable,
            };
        }

        private LocationRow RelayRow(Relay relay)
        {
            return new LocationRow
            {
                Location = relay.Hostname,
                Name = relay.Hostname,
                Level = SearchBox.Text.Trim().Length > 0 ? 0 : 2,
                Active = relay.Active,
                Selected = selected == relay.Hostname,
            };
        }

        private void OnSearchChanged(object sender, TextChangedEventArgs e)
        {
            string text = SearchBox.Text.Trim();
            if (text.Length == 0) ShowTree();
            else ShowMatches(text);
        }

        /// <summary>Opens or closes a country or city in place.</summary>
        private void OnExpandClick(object sender, RoutedEventArgs e)
        {
            if (!((sender as FrameworkElement)?.DataContext is LocationRow row)) return;
            RelayList relays = RelayList.Current;
            int index = rows.IndexOf(row);
            if (index < 0 || relays == null) return;

            if (row.Expanded)
            {
                // Everything below it that is deeper belongs to it.
                while (index + 1 < rows.Count && rows[index + 1].Level > row.Level) rows.RemoveAt(index + 1);
                row.Expanded = false;
                return;
            }

            var children = new List<LocationRow>();
            if (row.Level == 0)
            {
                Country country = relays.FindCountry(row.Location);
                if (country != null) country.Cities.ForEach(city => children.Add(CityRow(city)));
            }
            else
            {
                City city = relays.FindCity(row.Location);
                if (city != null) city.Relays.ForEach(relay => children.Add(RelayRow(relay)));
            }
            for (int i = 0; i < children.Count; i++) rows.Insert(index + 1 + i, children[i]);
            row.Expanded = true;
        }

        private void OnItemClick(object sender, ItemClickEventArgs e)
        {
            if (!(e.ClickedItem is LocationRow row) || !row.Active) return;
            if (entry)
            {
                AppSettings.EntryLocation = row.Location;
            }
            else
            {
                AppSettings.Location = row.Location;
                // As in Mullvad's apps, picking a location connects to it.
                App.ConnectRequested = true;
            }
            Frame.GoBack();
        }

        private void OnBackClick(object sender, RoutedEventArgs e)
        {
            Frame.GoBack();
        }
    }
}
