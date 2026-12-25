using System;
using System.IO;
using Windows.Storage;

namespace MullvadVpn.Tunnel
{
    /// <summary>
    /// The plug-in's log, LocalState\tunnel.log. The plug-in runs in a background process with
    /// no debugger on the phone, so this is how a failed connection gets explained. It never
    /// holds keys or packet contents.
    /// </summary>
    internal static class TunnelLog
    {
        private const long MaxLength = 256 * 1024;
        private static readonly object Gate = new object();
        private static readonly string FilePath =
            Path.Combine(ApplicationData.Current.LocalFolder.Path, "tunnel.log");

        public static void Write(string message)
        {
            string line = DateTime.UtcNow.ToString("yyyy-MM-dd HH:mm:ss") + "Z " + message + "\r\n";
            lock (Gate)
            {
                // The app and the plug-in are separate processes writing the same file, so
                // one may find it open by the other for a moment.
                for (int attempt = 0; attempt < 3; attempt++)
                {
                    try
                    {
                        var file = new FileInfo(FilePath);
                        if (file.Exists && file.Length > MaxLength) file.Delete();
                        File.AppendAllText(FilePath, line);
                        return;
                    }
                    catch (IOException)
                    {
                        System.Threading.Tasks.Task.Delay(20).Wait();
                    }
                    catch (Exception)
                    {
                        // A log that can't be written must not take the tunnel down.
                        return;
                    }
                }
            }
        }
    }
}
