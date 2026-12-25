using System;
using System.Collections.Generic;
using System.IO;
using System.Threading.Tasks;
using Windows.Data.Json;
using Windows.Storage;

namespace MullvadVpn.Services
{
    internal sealed class Relay
    {
        public string Hostname = "";
        /// <summary>The city's code, like "se-got".</summary>
        public string Location = "";
        public string Ipv4Address = "";
        public string PublicKey = "";
        public string Provider = "";
        public bool Active;
        public bool Owned;
        /// <summary>False for relays that are only used when their city or they themselves are picked.</summary>
        public bool IncludeInCountry = true;
        public ulong Weight;
    }

    internal sealed class City
    {
        public string Code = "";
        public string Name = "";
        public Country Country;
        public readonly List<Relay> Relays = new List<Relay>();
    }

    internal sealed class Country
    {
        public string Code = "";
        public string Name = "";
        public readonly List<City> Cities = new List<City>();
    }

    internal sealed class PortRange
    {
        public int First;
        public int Last;
    }

    /// <summary>
    /// Mullvad's list of WireGuard relays, as countries with cities with relays. A copy is kept
    /// in the app's data and refreshed from the API when it is older than an hour.
    /// </summary>
    internal sealed class RelayList
    {
        private const string CacheFile = "relays.json";
        private const string ETagSetting = "RelaysETag";
        private const string UpdatedSetting = "RelaysUpdated";
        private static readonly TimeSpan UpdateInterval = TimeSpan.FromHours(1);

        public readonly List<Country> Countries = new List<Country>();
        public string Ipv4Gateway = "10.64.0.1";
        public string Ipv6Gateway = "fc00:bbbb:bbbb:bb01::1";
        public readonly List<PortRange> PortRanges = new List<PortRange>();

        /// <summary>The list in use, null until <see cref="LoadAsync"/> found one.</summary>
        public static RelayList Current { get; private set; }

        /// <summary>Raised (on any thread) when <see cref="Current"/> was replaced.</summary>
        public static event EventHandler Updated;

        /// <summary>Reads the saved copy, if there is one.</summary>
        public static async Task LoadAsync()
        {
            if (Current != null) return;
            try
            {
                string path = Path.Combine(ApplicationData.Current.LocalFolder.Path, CacheFile);
                RelayList list = await Task.Run(() => File.Exists(path) ? Parse(File.ReadAllText(path)) : null);
                if (list != null && Current == null) Current = list;
            }
            catch (Exception)
            {
                // A damaged copy is replaced by the next download.
            }
        }

        /// <summary>
        /// Downloads the list when there is none or the copy is old. Failing is fine while
        /// there is a copy to go on with; without one the error is the caller's to show.
        /// </summary>
        public static async Task RefreshAsync(bool force = false)
        {
            var settings = ApplicationData.Current.LocalSettings.Values;
            long updated = settings[UpdatedSetting] is long value ? value : 0;
            bool fresh = DateTimeOffset.UtcNow.ToUnixTimeSeconds() - updated < (long)UpdateInterval.TotalSeconds;
            if (Current != null && fresh && !force) return;

            try
            {
                string etag = Current != null && settings[ETagSetting] is string saved ? saved : "";
                RelayDownload download = await MullvadApi.GetRelaysAsync(etag);
                if (download != null)
                {
                    RelayList list = await Task.Run(() =>
                    {
                        RelayList parsed = Parse(download.Json);
                        if (parsed == null) return null;
                        File.WriteAllText(Path.Combine(ApplicationData.Current.LocalFolder.Path, CacheFile), download.Json);
                        return parsed;
                    });
                    if (list == null) throw new ApiException(0, "", "Mullvad's relay list could not be read.");
                    settings[ETagSetting] = download.ETag;
                    Current = list;
                    Updated?.Invoke(null, EventArgs.Empty);
                }
                settings[UpdatedSetting] = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
            }
            catch (ApiException) when (Current != null)
            {
                // Keep using the copy we have.
            }
        }

        /// <summary>Builds the list from the API's JSON; null if it has no usable relays.</summary>
        private static RelayList Parse(string text)
        {
            if (!JsonObject.TryParse(text, out JsonObject root)) return null;
            JsonObject locations = root.GetNamedObject("locations", new JsonObject());
            JsonObject wireguard = root.GetNamedObject("wireguard", new JsonObject());

            var list = new RelayList
            {
                Ipv4Gateway = wireguard.GetNamedString("ipv4_gateway", "10.64.0.1"),
                Ipv6Gateway = wireguard.GetNamedString("ipv6_gateway", "fc00:bbbb:bbbb:bb01::1"),
            };
            foreach (IJsonValue range in wireguard.GetNamedArray("port_ranges", new JsonArray()))
            {
                JsonArray pair = range.GetArray();
                if (pair.Count == 2)
                {
                    list.PortRanges.Add(new PortRange { First = (int)pair.GetNumberAt(0), Last = (int)pair.GetNumberAt(1) });
                }
            }

            var countries = new Dictionary<string, Country>();
            var cities = new Dictionary<string, City>();
            foreach (IJsonValue item in wireguard.GetNamedArray("relays", new JsonArray()))
            {
                JsonObject json = item.GetObject();
                var relay = new Relay
                {
                    Hostname = json.GetNamedString("hostname", ""),
                    Location = json.GetNamedString("location", ""),
                    Ipv4Address = json.GetNamedString("ipv4_addr_in", ""),
                    PublicKey = json.GetNamedString("public_key", ""),
                    Provider = json.GetNamedString("provider", ""),
                    Active = json.GetNamedBoolean("active", false),
                    Owned = json.GetNamedBoolean("owned", false),
                    IncludeInCountry = json.GetNamedBoolean("include_in_country", true),
                    Weight = (ulong)json.GetNamedNumber("weight", 0),
                };
                int dash = relay.Location.IndexOf('-');
                if (dash <= 0 || relay.Hostname.Length == 0 || relay.Ipv4Address.Length == 0 || relay.PublicKey.Length == 0)
                {
                    continue;
                }

                if (!cities.TryGetValue(relay.Location, out City city))
                {
                    JsonObject location = locations.GetNamedObject(relay.Location, new JsonObject());
                    string countryCode = relay.Location.Substring(0, dash);
                    if (!countries.TryGetValue(countryCode, out Country country))
                    {
                        country = new Country { Code = countryCode, Name = location.GetNamedString("country", countryCode.ToUpperInvariant()) };
                        countries.Add(countryCode, country);
                        list.Countries.Add(country);
                    }
                    city = new City { Code = relay.Location, Name = location.GetNamedString("city", relay.Location), Country = country };
                    cities.Add(relay.Location, city);
                    country.Cities.Add(city);
                }
                city.Relays.Add(relay);
            }
            if (list.Countries.Count == 0) return null;

            list.Countries.Sort((a, b) => string.Compare(a.Name, b.Name, StringComparison.CurrentCultureIgnoreCase));
            foreach (Country country in list.Countries)
            {
                country.Cities.Sort((a, b) => string.Compare(a.Name, b.Name, StringComparison.CurrentCultureIgnoreCase));
                foreach (City city in country.Cities)
                {
                    city.Relays.Sort((a, b) => string.CompareOrdinal(a.Hostname, b.Hostname));
                }
            }
            return list;
        }

        // Locations. A location is "any", a country ("se"), a city ("se-got") or a relay's
        // hostname ("se-got-wg-001").

        public Country FindCountry(string code) => Countries.Find(country => country.Code == code);

        public City FindCity(string code)
        {
            int dash = code.IndexOf('-');
            if (dash <= 0) return null;
            return FindCountry(code.Substring(0, dash))?.Cities.Find(city => city.Code == code);
        }

        public Relay FindRelay(string hostname)
        {
            string[] parts = hostname.Split('-');
            if (parts.Length < 3) return null;
            return FindCity(parts[0] + "-" + parts[1])?.Relays.Find(relay => relay.Hostname == hostname);
        }

        /// <summary>What to call a location on screen: "Sweden", "Gothenburg", "se-got-wg-001".</summary>
        public string DescribeLocation(string location)
        {
            if (location == "any") return "Automatic";
            string[] parts = location.Split('-');
            if (parts.Length == 1) return FindCountry(location)?.Name ?? location;
            if (parts.Length == 2) return FindCity(location)?.Name ?? location;
            return location;
        }

        /// <summary>The relays a location stands for that can be connected to right now.</summary>
        public List<Relay> RelaysFor(string location)
        {
            var relays = new List<Relay>();
            string[] parts = location.Split('-');
            if (parts.Length >= 3)
            {
                Relay relay = FindRelay(location);
                if (relay != null && relay.Active) relays.Add(relay);
                return relays;
            }
            if (parts.Length == 2)
            {
                City city = FindCity(location);
                if (city != null) relays.AddRange(city.Relays.FindAll(relay => relay.Active));
                return relays;
            }
            foreach (Country country in Countries)
            {
                if (location != "any" && country.Code != location) continue;
                foreach (City city in country.Cities)
                {
                    relays.AddRange(city.Relays.FindAll(relay => relay.Active && relay.IncludeInCountry));
                }
            }
            return relays;
        }

        /// <summary>
        /// Picks a relay for a location at random, by the relays' weights
        /// (pick_random_relay_weighted in the original). Null when the location has none.
        /// </summary>
        public Relay PickRelay(string location, Random random, Relay exclude = null)
        {
            List<Relay> relays = RelaysFor(location);
            if (exclude != null) relays.RemoveAll(relay => relay.Hostname == exclude.Hostname);
            if (relays.Count == 0) return null;

            ulong total = 0;
            foreach (Relay relay in relays) total += relay.Weight;
            if (total == 0) return relays[random.Next(relays.Count)];

            // Each relay owns a stretch of 1..total as long as its weight; see where a random
            // point lands.
            ulong point = (ulong)(random.NextDouble() * total) + 1;
            foreach (Relay relay in relays)
            {
                if (point <= relay.Weight) return relay;
                point -= relay.Weight;
            }
            return relays[relays.Count - 1];
        }

        /// <summary>A random port out of the ranges the relays listen on.</summary>
        public int PickPort(Random random)
        {
            int count = 0;
            foreach (PortRange range in PortRanges) count += range.Last - range.First + 1;
            if (count <= 0) return 51820;
            int index = random.Next(count);
            foreach (PortRange range in PortRanges)
            {
                int size = range.Last - range.First + 1;
                if (index < size) return range.First + index;
                index -= size;
            }
            return 51820;
        }

        public bool IsValidPort(int port) => PortRanges.Exists(range => port >= range.First && port <= range.Last);
    }
}
