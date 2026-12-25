using System;
using System.Collections.Generic;
using System.Threading.Tasks;
using Windows.Data.Json;
using Windows.Web.Http;
using Windows.Web.Http.Filters;

namespace MullvadVpn.Services
{
    /// <summary>A DNS server that looked up a name for this phone, as Mullvad's check saw it.</summary>
    internal sealed class DnsResolver
    {
        public string Ip = "";
        public string Organization = "";
        public string Country = "";
        public bool IsMullvad;
    }

    /// <summary>
    /// Mullvad's own leak checks, the ones behind mullvad.net/check: the address the phone
    /// comes from per IP version, and the DNS servers that resolve names for it.
    /// </summary>
    internal static class LeakCheck
    {
        /// <summary>How many names to look up; each can go through a different DNS server.</summary>
        private const int DnsRounds = 4;

        /// <summary>Null when the check can't be reached over that IP version.</summary>
        public static Task<GeoLocation> AddressAsync(bool ipv6)
        {
            return GeoIp.GetAsync("https://" + (ipv6 ? "ipv6" : "ipv4") + ".am.i.mullvad.net/json");
        }

        /// <summary>
        /// Looks up names nobody has asked for before, so that no cache can answer, and
        /// returns the DNS servers Mullvad saw asking. Empty when the check can't be reached.
        /// </summary>
        public static async Task<List<DnsResolver>> DnsAsync()
        {
            var found = new Dictionary<string, DnsResolver>();
            var rounds = new List<Task<List<DnsResolver>>>();
            for (int i = 0; i < DnsRounds; i++) rounds.Add(DnsRoundAsync());
            foreach (Task<List<DnsResolver>> round in rounds)
            {
                foreach (DnsResolver resolver in await round) found[resolver.Ip] = resolver;
            }
            return new List<DnsResolver>(found.Values);
        }

        private static async Task<List<DnsResolver>> DnsRoundAsync()
        {
            var resolvers = new List<DnsResolver>();
            try
            {
                var filter = new HttpBaseProtocolFilter { AllowUI = false };
                filter.CacheControl.ReadBehavior = HttpCacheReadBehavior.MostRecent;
                filter.CacheControl.WriteBehavior = HttpCacheWriteBehavior.NoCache;
                using (var client = new HttpClient(filter))
                {
                    var request = new HttpRequestMessage(HttpMethod.Get,
                        new Uri("https://" + Guid.NewGuid().ToString("N") + ".dnsleak.am.i.mullvad.net/"));
                    request.Headers.TryAppendWithoutValidation("Accept", "application/json");
                    HttpResponseMessage response = await client.SendRequestAsync(request);
                    string text = await response.Content.ReadAsStringAsync();
                    if (!JsonArray.TryParse(text, out JsonArray list)) return resolvers;
                    foreach (IJsonValue item in list)
                    {
                        if (item.ValueType != JsonValueType.Object) continue;
                        JsonObject json = item.GetObject();
                        resolvers.Add(new DnsResolver
                        {
                            Ip = Text(json, "ip"),
                            Organization = Text(json, "organization"),
                            Country = Text(json, "country"),
                            IsMullvad = json.TryGetValue("mullvad_dns", out IJsonValue flag) &&
                                flag.ValueType == JsonValueType.Boolean && flag.GetBoolean(),
                        });
                    }
                }
            }
            catch (Exception error)
            {
                // Unreachable: the caller reports an empty result.
                GeoIp.LastError = "0x" + error.HResult.ToString("X8") + " " + error.Message.Trim();
            }
            return resolvers;
        }

        /// <summary>
        /// For the log: what a name resolves to and which of the phone's addresses a plain
        /// TCP connection to it leaves from (the tunnel's or the network's own).
        /// </summary>
        public static async Task<string> ProbeAsync(string host, string port)
        {
            string result = host + ":" + port;
            try
            {
                var pairs = await Windows.Networking.Sockets.DatagramSocket.GetEndpointPairsAsync(
                    new Windows.Networking.HostName(host), port);
                var addresses = new List<string>();
                foreach (Windows.Networking.EndpointPair pair in pairs)
                {
                    addresses.Add(pair.RemoteHostName.DisplayName +
                        (pair.LocalHostName != null ? " from " + pair.LocalHostName.DisplayName : ""));
                }
                result += " resolves to [" + string.Join(", ", addresses) + "]";
            }
            catch (Exception error)
            {
                return result + " doesn't resolve: 0x" + error.HResult.ToString("X8");
            }
            try
            {
                using (var socket = new Windows.Networking.Sockets.StreamSocket())
                {
                    var cancel = new System.Threading.CancellationTokenSource(TimeSpan.FromSeconds(8));
                    await socket.ConnectAsync(new Windows.Networking.HostName(host), port).AsTask(cancel.Token);
                    result += "; TCP connected from " + socket.Information.LocalAddress.DisplayName + " to " +
                        socket.Information.RemoteAddress.DisplayName;
                }
            }
            catch (Exception error)
            {
                result += "; TCP connect failed: 0x" + error.HResult.ToString("X8");
            }
            return result;
        }

        /// <summary>
        /// For the log: Mullvad's check asked over a plain socket, which does connect from
        /// inside the app, to see whether the app's own traffic leaves through the tunnel.
        /// The address itself is left out of the log.
        /// </summary>
        public static async Task<string> OwnPathAsync()
        {
            const string host = "ipv4.am.i.mullvad.net";
            try
            {
                using (var socket = new Windows.Networking.Sockets.StreamSocket())
                {
                    var cancel = new System.Threading.CancellationTokenSource(TimeSpan.FromSeconds(10));
                    await socket.ConnectAsync(new Windows.Networking.HostName(host), "443",
                        Windows.Networking.Sockets.SocketProtectionLevel.Tls12).AsTask(cancel.Token);
                    using (var writer = new Windows.Storage.Streams.DataWriter(socket.OutputStream))
                    using (var reader = new Windows.Storage.Streams.DataReader(socket.InputStream))
                    {
                        writer.WriteString("GET /json HTTP/1.1\r\nHost: " + host +
                            "\r\nAccept: application/json\r\nConnection: close\r\n\r\n");
                        await writer.StoreAsync().AsTask(cancel.Token);
                        reader.InputStreamOptions = Windows.Storage.Streams.InputStreamOptions.Partial;
                        string text = "";
                        while (text.Length < 8192)
                        {
                            uint read = await reader.LoadAsync(4096).AsTask(cancel.Token);
                            if (read == 0) break;
                            text += reader.ReadString(read);
                            if (text.Contains("mullvad_exit_ip") && text.TrimEnd().EndsWith("}")) break;
                        }
                        int start = text.IndexOf('{');
                        if (start < 0 || !JsonObject.TryParse(text.Substring(start), out JsonObject json))
                        {
                            return "no usable answer (" + text.Length + " characters)";
                        }
                        return (json.GetNamedBoolean("mullvad_exit_ip", false) ? "through Mullvad, " : "NOT through Mullvad, ") +
                            Text(json, "country") + ", from local address " + socket.Information.LocalAddress.DisplayName;
                    }
                }
            }
            catch (Exception error)
            {
                return "failed: 0x" + error.HResult.ToString("X8");
            }
        }

        private static string Text(JsonObject json, string name)
        {
            return json.TryGetValue(name, out IJsonValue value) && value.ValueType == JsonValueType.String
                ? value.GetString()
                : "";
        }
    }
}
