using Windows.ApplicationModel.Background;
using Windows.Networking.Vpn;

namespace MullvadVpn.Tunnel
{
    /// <summary>
    /// The background task Windows starts for the VPN profile (the vpnClient task in the
    /// manifest). Windows calls it for every connection event and expects the same plug-in
    /// object each time, for as long as the process lives.
    /// </summary>
    public sealed class VpnTask : IBackgroundTask
    {
        private static readonly object Gate = new object();
        private static WireGuardPlugIn plugIn;
        /// <summary>
        /// The one task kept running while a tunnel is up. Windows suspends a process with
        /// no running task when the screen goes off, and the tunnel goes dark with it. Only
        /// the first task of a connection is kept: Windows cancels a later one (a keepalive
        /// event, say) after about 25 seconds if it is still running.
        /// </summary>
        private static BackgroundTaskDeferral held;
        private static int events;

        public void Run(IBackgroundTaskInstance taskInstance)
        {
            BackgroundTaskDeferral deferral = taskInstance.GetDeferral();
            WireGuardPlugIn current;
            int number;
            bool holding;
            lock (Gate)
            {
                if (plugIn == null)
                {
                    plugIn = new WireGuardPlugIn();
                    TunnelLog.Write("Plug-in created in process " +
                        Windows.System.Diagnostics.ProcessDiagnosticInfo.GetForCurrentProcess().ProcessId);
                }
                current = plugIn;
                number = ++events;
                holding = held != null;
            }
            TunnelLog.Write("VPN event " + number + " delivered" + (holding ? " (a task is held)" : ""));
            taskInstance.Canceled += (sender, reason) =>
            {
                bool wasHeld;
                lock (Gate)
                {
                    wasHeld = held == deferral;
                    if (wasHeld) held = null;
                }
                TunnelLog.Write("VPN task " + number + " canceled: " + reason + (wasHeld ? " (it was the held one)" : ""));
                if (wasHeld) Complete(deferral);
            };
            try
            {
                VpnChannel.ProcessEventAsync(current, taskInstance.TriggerDetails);
            }
            catch (System.Exception error)
            {
                TunnelLog.Write("VPN event failed: " + error);
            }

            bool keep = false;
            lock (Gate)
            {
                // Only a tunnel that is up is worth keeping the process awake for.
                if (current.IsUp && held == null)
                {
                    held = deferral;
                    keep = true;
                }
            }
            if (keep)
            {
                TunnelLog.Write("Task " + number + " is held to keep the plug-in running");
            }
            else
            {
                Complete(deferral);
                if (!current.IsUp) ReleaseAll(null);
            }
        }

        /// <summary>Ends the held task, so the process may idle and the next event can arrive.</summary>
        internal static void ReleaseAll(string reason)
        {
            BackgroundTaskDeferral deferral;
            lock (Gate)
            {
                deferral = held;
                held = null;
            }
            if (deferral == null) return;
            if (reason != null) TunnelLog.Write("Held task released (" + reason + ")");
            Complete(deferral);
        }

        private static void Complete(BackgroundTaskDeferral deferral)
        {
            try { deferral.Complete(); } catch (System.Exception) { }
        }
    }
}
