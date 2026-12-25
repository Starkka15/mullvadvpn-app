using System;
using System.Collections.Generic;
using System.Threading.Tasks;
using Windows.Data.Json;
using Windows.Web.Http;
using Windows.Web.Http.Filters;
using Windows.Web.Http.Headers;

namespace MullvadVpn.Services
{
    /// <summary>A failed API call: the HTTP status and Mullvad's error code, if it sent one.</summary>
    internal sealed class ApiException : Exception
    {
        public const string InvalidAccount = "INVALID_ACCOUNT";
        public const string InvalidAccessToken = "INVALID_ACCESS_TOKEN";
        public const string MaxDevicesReached = "MAX_DEVICES_REACHED";
        public const string DeviceNotFound = "DEVICE_NOT_FOUND";
        public const string PubkeyInUse = "PUBKEY_IN_USE";
        public const string VoucherUsed = "VOUCHER_USED";
        public const string InvalidVoucher = "INVALID_VOUCHER";

        public int Status { get; }
        public string Code { get; }

        public ApiException(int status, string code, string message) : base(message)
        {
            Status = status;
            Code = code;
        }

        /// <summary>True when the request never got an answer (no network, DNS, TLS).</summary>
        public bool IsNetworkError => Status == 0;
    }

    internal sealed class Device
    {
        public string Id = "";
        public string Name = "";
        public string PublicKey = "";
        /// <summary>The addresses in the tunnel, without prefix length; empty in device lists.</summary>
        public string Ipv4Address = "";
        public string Ipv6Address = "";
        public DateTimeOffset Created;

        /// <summary>"Happy Seagull" for "happy seagull", as Mullvad's apps show it.</summary>
        public string PrettyName
        {
            get
            {
                string[] words = Name.Split(new[] { ' ' }, StringSplitOptions.RemoveEmptyEntries);
                for (int i = 0; i < words.Length; i++)
                {
                    words[i] = char.ToUpperInvariant(words[i][0]) + words[i].Substring(1);
                }
                return string.Join(" ", words);
            }
        }
    }

    internal sealed class RelayDownload
    {
        public string Json = "";
        public string ETag = "";
    }

    /// <summary>
    /// Mullvad's REST API, the parts the app uses: accounts, devices and the relay list
    /// (mullvad-api in the original). Every call that concerns an account sends an access
    /// token, which is fetched with the account number and kept until it is about to expire.
    /// </summary>
    internal static class MullvadApi
    {
        private const string BaseUrl = "https://api.mullvad.net/";
        private const string AccountsPrefix = "accounts/v1";
        private const string AppPrefix = "app/v1";
        /// <summary>Ask for a new token this long before the old one runs out.</summary>
        private static readonly TimeSpan TokenMargin = TimeSpan.FromMinutes(1);

        private static readonly HttpClient Client = CreateClient();
        private static readonly object TokenGate = new object();
        private static string tokenAccount = "";
        private static string token = "";
        private static DateTimeOffset tokenExpiry;

        private static HttpClient CreateClient()
        {
            var filter = new HttpBaseProtocolFilter { AllowUI = false };
            filter.CacheControl.ReadBehavior = HttpCacheReadBehavior.MostRecent;
            filter.CacheControl.WriteBehavior = HttpCacheWriteBehavior.NoCache;
            var client = new HttpClient(filter);
            // Not "mullvad-app": this isn't one of Mullvad's own clients.
            client.DefaultRequestHeaders.UserAgent.ParseAdd("mullvad-w10m/" + App.Version);
            return client;
        }

        // Accounts.

        /// <summary>Makes a new account and returns its number.</summary>
        public static async Task<string> CreateAccountAsync()
        {
            JsonObject answer = await SendAsync(HttpMethod.Post, AccountsPrefix + "/accounts", null, null);
            return answer.GetNamedString("number");
        }

        /// <summary>When the account's paid time ends. Throws INVALID_ACCOUNT for a bad number.</summary>
        public static async Task<DateTimeOffset> GetAccountExpiryAsync(string account)
        {
            JsonObject answer = await SendAsync(HttpMethod.Get, AccountsPrefix + "/accounts/me", null, account);
            return ParseTime(answer.GetNamedString("expiry"));
        }

        /// <summary>Redeems a voucher and returns the account's new expiry.</summary>
        public static async Task<DateTimeOffset> SubmitVoucherAsync(string account, string voucher)
        {
            var body = new JsonObject { ["voucher_code"] = JsonValue.CreateStringValue(voucher) };
            JsonObject answer = await SendAsync(HttpMethod.Post, AppPrefix + "/submit-voucher", body, account);
            return ParseTime(answer.GetNamedString("new_expiry"));
        }

        // Devices.

        /// <summary>Registers a device with this WireGuard key. Throws MAX_DEVICES_REACHED.</summary>
        public static async Task<Device> CreateDeviceAsync(string account, string publicKey)
        {
            var body = new JsonObject
            {
                ["pubkey"] = JsonValue.CreateStringValue(publicKey),
                ["hijack_dns"] = JsonValue.CreateBooleanValue(false),
            };
            return ParseDevice(await SendAsync(HttpMethod.Post, AccountsPrefix + "/devices", body, account));
        }

        /// <summary>Throws DEVICE_NOT_FOUND when the device was removed from the account.</summary>
        public static async Task<Device> GetDeviceAsync(string account, string id)
        {
            return ParseDevice(await SendAsync(HttpMethod.Get, AccountsPrefix + "/devices/" + id, null, account));
        }

        public static async Task<List<Device>> ListDevicesAsync(string account)
        {
            string text = await SendTextAsync(HttpMethod.Get, AccountsPrefix + "/devices", null, account);
            var devices = new List<Device>();
            if (JsonArray.TryParse(text, out JsonArray array))
            {
                foreach (IJsonValue item in array) devices.Add(ParseDevice(item.GetObject()));
            }
            devices.Sort((a, b) => a.Created.CompareTo(b.Created));
            return devices;
        }

        public static Task RemoveDeviceAsync(string account, string id)
        {
            return SendTextAsync(HttpMethod.Delete, AccountsPrefix + "/devices/" + id, null, account);
        }

        /// <summary>Replaces the device's WireGuard key; the answer has its (new) addresses.</summary>
        public static async Task<Device> RotateDeviceKeyAsync(string account, string id, string publicKey)
        {
            var body = new JsonObject { ["pubkey"] = JsonValue.CreateStringValue(publicKey) };
            return ParseDevice(await SendAsync(HttpMethod.Put, AccountsPrefix + "/devices/" + id + "/pubkey", body, account));
        }

        // Relays.

        /// <summary>
        /// Downloads the relay list. With the ETag of the copy we have, the answer is null
        /// when that copy is still current.
        /// </summary>
        public static async Task<RelayDownload> GetRelaysAsync(string etag)
        {
            var request = new HttpRequestMessage(HttpMethod.Get, new Uri(BaseUrl + AppPrefix + "/relays"));
            if (!string.IsNullOrEmpty(etag)) request.Headers.TryAppendWithoutValidation("If-None-Match", etag);
            HttpResponseMessage response = await SendRequestAsync(request);
            if (response.StatusCode == HttpStatusCode.NotModified) return null;
            string text = await response.Content.ReadAsStringAsync();
            if (!response.IsSuccessStatusCode) throw ErrorFrom(response, text);
            response.Headers.TryGetValue("ETag", out string newETag);
            return new RelayDownload { Json = text, ETag = newETag ?? "" };
        }

        /// <summary>Forgets the access token, for logging out.</summary>
        public static void ForgetToken()
        {
            lock (TokenGate)
            {
                tokenAccount = "";
                token = "";
            }
        }

        // Plumbing.

        private static async Task<JsonObject> SendAsync(HttpMethod method, string path, JsonObject body, string account)
        {
            string text = await SendTextAsync(method, path, body, account);
            return JsonObject.TryParse(text, out JsonObject json) ? json : new JsonObject();
        }

        private static async Task<string> SendTextAsync(HttpMethod method, string path, JsonObject body, string account)
        {
            for (int attempt = 0; ; attempt++)
            {
                var request = new HttpRequestMessage(method, new Uri(BaseUrl + path));
                if (body != null)
                {
                    request.Content = new HttpStringContent(body.Stringify(),
                        Windows.Storage.Streams.UnicodeEncoding.Utf8, "application/json");
                }
                if (account != null)
                {
                    request.Headers.Authorization =
                        new HttpCredentialsHeaderValue("Bearer", await GetAccessTokenAsync(account));
                }

                HttpResponseMessage response = await SendRequestAsync(request);
                string text = await response.Content.ReadAsStringAsync();
                if (response.IsSuccessStatusCode) return text;

                ApiException error = ErrorFrom(response, text);
                if (account != null && attempt == 0 && error.Code == ApiException.InvalidAccessToken)
                {
                    // The server no longer accepts the token we kept; get a new one, once.
                    ForgetToken();
                    continue;
                }
                throw error;
            }
        }

        private static async Task<string> GetAccessTokenAsync(string account)
        {
            lock (TokenGate)
            {
                if (tokenAccount == account && token.Length > 0 && DateTimeOffset.UtcNow < tokenExpiry - TokenMargin)
                {
                    return token;
                }
            }

            var request = new HttpRequestMessage(HttpMethod.Post, new Uri(BaseUrl + "auth/v1/token"))
            {
                Content = new HttpStringContent(
                    new JsonObject { ["account_number"] = JsonValue.CreateStringValue(account) }.Stringify(),
                    Windows.Storage.Streams.UnicodeEncoding.Utf8, "application/json"),
            };
            HttpResponseMessage response = await SendRequestAsync(request);
            string text = await response.Content.ReadAsStringAsync();
            if (!response.IsSuccessStatusCode) throw ErrorFrom(response, text);

            JsonObject answer = JsonObject.Parse(text);
            string newToken = answer.GetNamedString("access_token");
            lock (TokenGate)
            {
                tokenAccount = account;
                token = newToken;
                tokenExpiry = ParseTime(answer.GetNamedString("expiry"));
            }
            return newToken;
        }

        private static async Task<HttpResponseMessage> SendRequestAsync(HttpRequestMessage request)
        {
            try
            {
                return await Client.SendRequestAsync(request);
            }
            catch (Exception error)
            {
                // Windows.Web.Http reports every transport failure as a COMException.
                throw new ApiException(0, "", "Could not reach Mullvad's servers (0x" + error.HResult.ToString("X8") + ").");
            }
        }

        private static ApiException ErrorFrom(HttpResponseMessage response, string text)
        {
            string code = "";
            if (JsonObject.TryParse(text, out JsonObject json)) code = json.GetNamedString("code", "");
            return new ApiException((int)response.StatusCode, code, MessageFor(code, (int)response.StatusCode));
        }

        private static string MessageFor(string code, int status)
        {
            switch (code)
            {
                case ApiException.InvalidAccount: return "Invalid account number.";
                case ApiException.MaxDevicesReached: return "This account has too many devices.";
                case ApiException.DeviceNotFound: return "This device was removed from the account.";
                case ApiException.VoucherUsed: return "This voucher was already used.";
                case ApiException.InvalidVoucher: return "This voucher code isn't valid.";
                case ApiException.PubkeyInUse: return "This device's key is already in use.";
            }
            if (status == 429) return "Too many attempts. Wait a while and try again.";
            return "Mullvad's servers answered with an error (" + status + (code.Length > 0 ? ", " + code : "") + ").";
        }

        private static Device ParseDevice(JsonObject json)
        {
            return new Device
            {
                Id = json.GetNamedString("id", ""),
                Name = json.GetNamedString("name", ""),
                PublicKey = json.GetNamedString("pubkey", ""),
                Ipv4Address = WithoutPrefix(json.GetNamedString("ipv4_address", "")),
                Ipv6Address = WithoutPrefix(json.GetNamedString("ipv6_address", "")),
                Created = ParseTime(json.GetNamedString("created", "")),
            };
        }

        /// <summary>"10.64.1.2" from "10.64.1.2/32".</summary>
        private static string WithoutPrefix(string network)
        {
            int slash = network.IndexOf('/');
            return slash < 0 ? network : network.Substring(0, slash);
        }

        private static DateTimeOffset ParseTime(string text)
        {
            return DateTimeOffset.TryParse(text, System.Globalization.CultureInfo.InvariantCulture,
                System.Globalization.DateTimeStyles.AssumeUniversal, out DateTimeOffset time)
                ? time
                : DateTimeOffset.MinValue;
        }
    }
}
