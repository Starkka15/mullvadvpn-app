using System;
using System.Threading.Tasks;
using Windows.Data.Json;
using Windows.Web.Http;
using Windows.Web.Http.Filters;

namespace MullvadVpn.Services
{
    /// <summary>Where the internet sees this phone, according to Mullvad's connection check.</summary>
    internal sealed class GeoLocation
    {
        public string Ip = "";
        public string Country = "";
        public string City = "";
        /// <summary>True when the address belongs to a Mullvad relay.</summary>
        public bool IsMullvadExit;
        public string ExitHostname = "";
    }

    /// <summary>am.i.mullvad.net, which the original app asks for its "Out" address too.</summary>
    internal static class GeoIp
    {
        private const string Url = "https://ipv4.am.i.mullvad.net/json";

        /// <summary>Null when the check can't be reached.</summary>
        public static Task<GeoLocation> GetAsync()
        {
            return GetAsync(Url);
        }

        public static async Task<GeoLocation> GetAsync(string url)
        {
            try
            {
                var filter = new HttpBaseProtocolFilter { AllowUI = false };
                filter.CacheControl.ReadBehavior = HttpCacheReadBehavior.MostRecent;
                filter.CacheControl.WriteBehavior = HttpCacheWriteBehavior.NoCache;
                using (var client = new HttpClient(filter))
                {
                    string text = await client.GetStringAsync(new Uri(url));
                    if (!JsonObject.TryParse(text, out JsonObject json)) return null;
                    return new GeoLocation
                    {
                        Ip = json.GetNamedString("ip", ""),
                        Country = Text(json, "country"),
                        City = Text(json, "city"),
                        IsMullvadExit = json.GetNamedBoolean("mullvad_exit_ip", false),
                        ExitHostname = Text(json, "mullvad_exit_ip_hostname"),
                    };
                }
            }
            catch (Exception error)
            {
                LastError = "0x" + error.HResult.ToString("X8") + " " + error.Message.Trim();
                return null;
            }
        }

        /// <summary>Why the last failed request failed, for the log.</summary>
        public static string LastError = "";

        /// <summary>A string field that may be missing or null.</summary>
        private static string Text(JsonObject json, string name)
        {
            return json.TryGetValue(name, out IJsonValue value) && value.ValueType == JsonValueType.String
                ? value.GetString()
                : "";
        }
    }
}
