using System;
using System.Collections.Generic;
using System.Runtime.InteropServices.WindowsRuntime;
using MullvadVpn.Shared;
using Windows.Networking;
using Windows.Networking.Sockets;
using Windows.Networking.Vpn;
using Windows.Storage.Streams;
using Windows.System.Threading;

namespace MullvadVpn.Tunnel
{
    /// <summary>
    /// The WireGuard tunnel as a Windows VPN plug-in. Windows owns the tunnel interface and
    /// hands us packets: IP packets to wrap for the relay (Encapsulate) and what arrived from
    /// the relay to unwrap (Decapsulate). The WireGuard work itself is done by the native
    /// library; this class feeds it and keeps its timers running.
    /// </summary>
    internal sealed class WireGuardPlugIn : IVpnPlugIn
    {
        /// <summary>Room for the largest packet either way.</summary>
        private const int ScratchSize = 4096;
        /// <summary>What WireGuard, and with multihop the second tunnel, add to a packet.</summary>
        private const uint FrameOverhead = 160;
        private static readonly TimeSpan TickInterval = TimeSpan.FromMilliseconds(250);
        /// <summary>Report to the app every this many ticks (2 seconds).</summary>
        private const int TicksPerReport = 8;
        private const int TicksPerCollection = 4;

        /// <summary>Guards the native tunnel and the scratch buffers below.</summary>
        private readonly object gate = new object();
        private readonly byte[] input = new byte[ScratchSize];
        private readonly byte[] output = new byte[ScratchSize];

        private IntPtr tun = IntPtr.Zero;
        private DatagramSocket socket;
        private IOutputStream socketOutput;
        /// <summary>
        /// True once Windows has taken the socket over (StartWithMainTransport). From then on
        /// writing to it ourselves fails, and everything goes out through Windows.
        /// </summary>
        private bool started;
        /// <summary>
        /// What WireGuard's timers want sent (a handshake or a keepalive), waiting for the
        /// next time Windows asks the plug-in for packets.
        /// </summary>
        private byte[] pending;
        private int pendingSent;
        private bool capacitiesLogged;
        private int returned;
        private int control;
        private int silent;
        private int collections;
        private ThreadPoolTimer timer;
        private int ticks;
        private DateTime lastTick;
        private long releaseSeen;
        private int keepAliveCalls;

        // Counters for the log: what went through each way since the tunnel started.
        private int encapsulateCalls;
        /// <summary>Our own packets to the relay that Windows routed back into the tunnel.</summary>
        private int looped;
        private int largestIn;
        private byte[] relayAddress = new byte[4];

        /// <summary>True while a tunnel exists (between a successful Connect and Disconnect).</summary>
        public bool IsUp => tun != IntPtr.Zero;
        private int packetsOut;
        private int decapsulateCalls;
        private int packetsIn;
        private int dropped;
        private int timerSends;
        private int failures;
        private TunnelStatus reported = new TunnelStatus();

        public void Connect(VpnChannel channel)
        {
            // Nothing here may throw outside the try block: Windows turns an exception from
            // Connect into a failed connection without a reason. (Reading channel.Id did,
            // before the channel is started.)
            TunnelLog.Write("Connect" + (tun != IntPtr.Zero ? " (tunnel was up)" : ""));
            try
            {
                // Windows also calls Connect to reconnect, with the old tunnel still here.
                Teardown();
                Start(channel);
            }
            catch (Exception error)
            {
                TunnelLog.Write("Connect failed: " + error);
                Teardown();
                Report(false, "Could not start the tunnel: " + error.Message);
                channel.TerminateConnection("Could not start the tunnel: " + error.Message);
            }
        }

        private void Start(VpnChannel channel)
        {
            TunnelConfig config = TunnelConfig.Load();
            if (config == null) throw new InvalidOperationException("Open Mullvad VPN and pick a location first.");
            byte[] privateKey = DeviceKey.Load();
            if (privateKey == null) throw new InvalidOperationException("This device isn't logged in to Mullvad.");

            if (config.ExitAddress.Length > 0)
            {
                TunnelLog.Write("Multihop: exit " + config.ExitHostname + " " + config.ExitAddress + ":" + config.ExitPort);
            }
            TunnelLog.Write("Relay " + config.EntryHostname + " " + config.EntryAddress + ":" + config.EntryPort +
                (config.IsMultihop ? ", exit " + config.ExitHostname : "") + ", MTU " + config.Mtu);

            var newSocket = new DatagramSocket();
            channel.AssociateTransport(newSocket, null);
            newSocket.ConnectAsync(new HostName(config.EntryAddress), config.EntryPort.ToString()).AsTask().Wait();

            IntPtr newTun;
            byte[] entryKey = Convert.FromBase64String(config.EntryPublicKey);
            if (config.IsMultihop)
            {
                newTun = Native.mtun_new_multihop(privateKey, entryKey, null,
                    Convert.FromBase64String(config.ExitPublicKey), null,
                    Ipv4Bytes(config.Ipv4Address), Ipv4Bytes(config.ExitAddress),
                    (ushort)config.ExitPort, 0, (ushort)config.Mtu);
            }
            else
            {
                newTun = Native.mtun_new(privateKey, entryKey, null, 0, (ushort)config.Mtu);
            }
            if (newTun == IntPtr.Zero) throw new InvalidOperationException("The tunnel's keys are not valid.");

            lock (gate)
            {
                socket = newSocket;
                socketOutput = newSocket.OutputStream;
                tun = newTun;

                // Start the handshake now instead of with the first packet Windows sends.
                int length = Native.mtun_handshake(tun, 1, output, (UIntPtr)output.Length);
                if (length > 0) SendToRelay(length);
            }

            var ipv4 = new List<HostName> { new HostName(config.Ipv4Address) };
            List<HostName> ipv6 = null;
            var routes = new VpnRouteAssignment();
            // Two halves rather than one default route: a default route of the tunnel's only
            // ties with the Wi-Fi or cellular one and can lose to it, while these are more
            // specific and always win.
            routes.Ipv4InclusionRoutes.Add(new VpnRoute(new HostName("0.0.0.0"), 1));
            routes.Ipv4InclusionRoutes.Add(new VpnRoute(new HostName("128.0.0.0"), 1));
            if (config.Ipv6Address.Length > 0)
            {
                // Always routed into the tunnel, so that IPv6 can't go around it.
                ipv6 = new List<HostName> { new HostName(config.Ipv6Address) };
                routes.Ipv6InclusionRoutes.Add(new VpnRoute(new HostName("::"), 1));
                routes.Ipv6InclusionRoutes.Add(new VpnRoute(new HostName("8000::"), 1));
            }
            relayAddress = Ipv4Bytes(config.EntryAddress);
            routes.ExcludeLocalSubnets = config.AllowLan;

            var dnsServers = new List<HostName>();
            foreach (string server in config.DnsServers) dnsServers.Add(new HostName(server));
            var names = new VpnDomainNameAssignment();
            names.DomainNameList.Add(new VpnDomainNameInfo(".", VpnDomainNameType.Suffix, dnsServers,
                new List<HostName>()));

            // Before the interface comes up, so that the app never pairs "connected" with
            // what an earlier connection reported.
            ticks = 0;
            encapsulateCalls = packetsOut = decapsulateCalls = packetsIn = dropped = timerSends = failures = 0;
            looped = largestIn = pendingSent = 0;
            capacitiesLogged = false;
            returned = control = silent = collections = keepAliveCalls = 0;
            lastTick = DateTime.UtcNow;
            releaseSeen = ReleaseRequest();
            reported = new TunnelStatus();
            Report(true, "");

            uint mtu = (uint)config.Mtu;
            channel.StartWithMainTransport(ipv4, ipv6, null, routes, names, mtu, mtu + FrameOverhead, false,
                newSocket);
            lock (gate) started = true;
            timer = ThreadPoolTimer.CreatePeriodicTimer(OnTick, TickInterval);
            TunnelLog.Write("Tunnel started");
        }

        public void Disconnect(VpnChannel channel)
        {
            TunnelLog.Write("Disconnect");
            try
            {
                channel.Stop();
            }
            catch (Exception error)
            {
                TunnelLog.Write("Stop failed: " + error.Message);
            }
            Teardown();
            Report(false, "");
        }

        public void GetKeepAlivePayload(VpnChannel channel, out VpnPacketBuffer keepAlivePacket)
        {
            // Windows asks for something to keep the connection's path open; if WireGuard's
            // timers have a packet waiting, this is a chance to send it.
            keepAlivePacket = null;
            try
            {
                lock (gate)
                {
                    if (keepAliveCalls++ < 20) TunnelLog.Write("Windows asked for a keepalive" + (pending != null ? " and got a waiting packet" : ""));
                    if (pending != null) keepAlivePacket = TakePending(channel);
                }
            }
            catch (Exception error)
            {
                LogFailure("GetKeepAlivePayload", error);
            }
        }

        /// <summary>
        /// The waiting timer packet in a buffer for sending, or null if there is none (or it
        /// doesn't fit). Call with the gate held.
        /// </summary>
        private VpnPacketBuffer TakePending(VpnChannel channel)
        {
            byte[] packet = pending;
            pending = null;
            if (packet == null) return null;
            VpnPacketBuffer buffer = channel.GetVpnSendPacketBuffer();
            if (packet.Length > buffer.Buffer.Capacity) return null;
            buffer.Buffer.Length = (uint)packet.Length;
            packet.CopyTo(0, buffer.Buffer, 0, packet.Length);
            pendingSent++;
            return buffer;
        }

        public void Encapsulate(VpnChannel channel, VpnPacketBufferList packets,
            VpnPacketBufferList encapulatedPackets)
        {
            // Nothing may escape to Windows from here: it answers an exception by
            // restarting the connection.
            try
            {
                lock (gate)
                {
                    encapsulateCalls++;
                    VpnPacketBuffer waiting = TakePending(channel);
                    if (waiting != null) encapulatedPackets.Append(waiting);
                    // Every buffer taken from the list has to go back to Windows, in one list
                    // or the other. Windows has a limited number of them, and one that is
                    // simply dropped is never returned: after a few dozen it stops calling.
                    var unused = new System.Collections.Generic.List<VpnPacketBuffer>();
                    try
                    {
                        while (packets.Size > 0)
                        {
                            VpnPacketBuffer packet = packets.RemoveAtBegin();
                            VpnPacketBuffer sent = EncapsulateOne(channel, packet);
                            if (sent != null) encapulatedPackets.Append(sent);
                            if (sent != packet) unused.Add(packet);
                        }
                    }
                    finally
                    {
                        foreach (VpnPacketBuffer packet in unused) packets.Append(packet);
                        returned += unused.Count;
                    }
                }
            }
            catch (Exception error)
            {
                LogFailure("Encapsulate", error);
            }
        }

        public void Decapsulate(VpnChannel channel, VpnPacketBuffer encapBuffer,
            VpnPacketBufferList decapsulatedPackets, VpnPacketBufferList controlPacketsToSend)
        {
            try
            {
                lock (gate)
                {
                    decapsulateCalls++;
                    if (tun == IntPtr.Zero) return;
                    VpnPacketBuffer waiting = TakePending(channel);
                    if (waiting != null) controlPacketsToSend.Append(waiting);

                    Windows.Storage.Streams.Buffer buffer = encapBuffer.Buffer;
                    int length = (int)buffer.Length;
                    if (length == 0 || length > input.Length) { dropped++; return; }
                    if (length > largestIn) largestIn = length;
                    buffer.CopyTo(0, input, 0, length);

                    int result = Native.mtun_decapsulate(tun, input, (UIntPtr)length, output,
                        (UIntPtr)output.Length, out uint written);
                    if (result == Native.ToTunnel)
                    {
                        // The buffer we were given stays Windows'; results go in buffers of
                        // the direction they travel.
                        VpnPacketBuffer packet = channel.GetVpnReceivePacketBuffer();
                        if (!Fill(packet, (int)written)) return;
                        decapsulatedPackets.Append(packet);
                        packetsIn++;
                    }
                    else if (result == Native.ToNetwork)
                    {
                        // A handshake just finished: answer the relay, then send what waited
                        // for the session.
                        control++;
                        VpnPacketBuffer answer = channel.GetVpnSendPacketBuffer();
                        if (Fill(answer, (int)written)) controlPacketsToSend.Append(answer);
                        while (true)
                        {
                            int queued = Native.mtun_next_queued(tun, output, (UIntPtr)output.Length);
                            if (queued <= 0) break;
                            VpnPacketBuffer next = channel.GetVpnSendPacketBuffer();
                            if (Fill(next, queued))
                            {
                                controlPacketsToSend.Append(next);
                                packetsOut++;
                            }
                        }
                    }
                    else if (result < 0)
                    {
                        dropped++;
                    }
                    else
                    {
                        silent++;
                    }
                }
            }
            catch (Exception error)
            {
                LogFailure("Decapsulate", error);
            }
        }

        /// <summary>
        /// Wraps one packet from Windows. Returns the buffer to send (the packet's own, or a
        /// larger send buffer), or null when there is nothing to send for it. Call with the
        /// gate held.
        /// </summary>
        private VpnPacketBuffer EncapsulateOne(VpnChannel channel, VpnPacketBuffer packet)
        {
            if (tun == IntPtr.Zero) return null;

            Windows.Storage.Streams.Buffer buffer = packet.Buffer;
            int length = (int)buffer.Length;
            if (length == 0 || length > input.Length) { dropped++; return null; }
            buffer.CopyTo(0, input, 0, length);

            int version = input[0] >> 4;
            if (version != 4 && version != 6) { dropped++; return null; }

            // A packet to the relay must never be tunneled: it would be one of our own,
            // sent around in a circle.
            if (version == 4 && length >= 20 && input[16] == relayAddress[0] && input[17] == relayAddress[1] &&
                input[18] == relayAddress[2] && input[19] == relayAddress[3])
            {
                looped++;
                return null;
            }

            // Without a session yet this gives a handshake instead (or nothing) and the
            // packet waits inside the tunnel until the relay answers.
            int written = Native.mtun_encapsulate(tun, input, (UIntPtr)length, output, (UIntPtr)output.Length);
            if (written <= 0) return null;

            // The packet's own buffer carries the result back when it has the room. It is
            // only as large as the tunnel's MTU, so a full-size packet, which grows by
            // WireGuard's header, needs a send buffer.
            VpnPacketBuffer target = packet;
            if (written > buffer.Capacity)
            {
                target = channel.GetVpnSendPacketBuffer();
                if (!capacitiesLogged)
                {
                    capacitiesLogged = true;
                    TunnelLog.Write("Buffer capacities: packet " + buffer.Capacity + ", send " +
                        target.Buffer.Capacity);
                }
            }
            if (!Fill(target, written)) return null;
            packetsOut++;
            return target;
        }

        /// <summary>The app's latest request to let the held tasks go (a time stamp), or 0.</summary>
        private static long ReleaseRequest()
        {
            try
            {
                return Windows.Storage.ApplicationData.Current.LocalSettings.Values["ReleaseTasks"] is long value ? value : 0;
            }
            catch (Exception)
            {
                return 0;
            }
        }

        /// <summary>Copies output[0..length] into a packet buffer; false if it doesn't fit.</summary>
        private bool Fill(VpnPacketBuffer packet, int length)
        {
            Windows.Storage.Streams.Buffer buffer = packet.Buffer;
            if (length > buffer.Capacity)
            {
                if (dropped++ == 0)
                {
                    TunnelLog.Write("Packet of " + length + " bytes doesn't fit a buffer of " + buffer.Capacity);
                }
                return false;
            }
            buffer.Length = (uint)length;
            output.CopyTo(0, buffer, 0, length);
            return true;
        }

        /// <summary>Logs the first few failures of a kind; a broken data path would flood the log.</summary>
        private void LogFailure(string where, Exception error)
        {
            if (failures++ < 5) TunnelLog.Write(where + " failed: " + error);
        }

        /// <summary>
        /// Runs WireGuard's timers: handshake retries, rekeying and keepalives. Once the
        /// tunnel is started only Windows can send on the socket, so what the timers want
        /// sent waits in <see cref="pending"/> for Windows' next call into the plug-in.
        /// </summary>
        private void OnTick(ThreadPoolTimer sender)
        {
            bool collect = false;
            bool release = false;
            try
            {
                lock (gate)
                {
                    if (tun == IntPtr.Zero) return;

                    // A gap between ticks means the process was suspended.
                    DateTime now = DateTime.UtcNow;
                    double gap = (now - lastTick).TotalSeconds;
                    if (gap > 5) TunnelLog.Write("The plug-in was paused for " + (int)gap + " s");
                    lastTick = now;

                    int length = Native.mtun_tick(tun, output, (UIntPtr)output.Length);
                    if (length == Native.ErrorExpired)
                    {
                        // The relay has been silent for minutes; start over.
                        length = Native.mtun_handshake(tun, 1, output, (UIntPtr)output.Length);
                    }
                    if (length > 0)
                    {
                        timerSends++;
                        if (started)
                        {
                            // Windows owns the socket now and this Windows version has no
                            // call for sending on it at will (AppendVpnSendPacketBuffer came
                            // later), so the packet waits for Windows' next call.
                            pending = new byte[length];
                            System.Buffer.BlockCopy(output, 0, pending, 0, length);
                        }
                        else
                        {
                            SendToRelay(length);
                        }
                    }

                    if (++ticks % TicksPerReport == 0) ReportStats();
                    if (ticks % TicksPerCollection == 0)
                    {
                        collect = true;
                        // The app asks for the held tasks to be let go before it disconnects.
                        long request = ReleaseRequest();
                        if (request != releaseSeen)
                        {
                            releaseSeen = request;
                            release = true;
                        }
                    }
                    if (ticks % 120 == 0)
                    {
                        TunnelLog.Write("Alive: " + ticks + " ticks, " + encapsulateCalls + " + " + decapsulateCalls +
                            " calls, " + keepAliveCalls + " keepalive calls");
                    }
                }
            }
            catch (Exception error)
            {
                TunnelLog.Write("Timer failed: " + error.Message);
            }

            // Windows lends the plug-in a limited number of packet buffers and gets one back
            // only when .NET lets go of its reference to it, which happens at a garbage
            // collection. A quiet tunnel allocates too little to cause one, so the buffers
            // run out and Windows stops calling; collecting on a schedule returns them.
            if (release) VpnTask.ReleaseAll("the app asked");
            if (collect)
            {
                GC.Collect();
                GC.WaitForPendingFinalizers();
                collections++;
            }
        }

        /// <summary>Sends output[0..length] to the relay. Call with the gate held.</summary>
        private void SendToRelay(int length)
        {
            if (socketOutput == null) return;
            try
            {
                // A copy, since the write finishes after the scratch buffer is reused.
                var copy = new byte[length];
                System.Buffer.BlockCopy(output, 0, copy, 0, length);
                var ignored = socketOutput.WriteAsync(copy.AsBuffer());
            }
            catch (Exception error)
            {
                TunnelLog.Write("Send failed: " + error.Message);
            }
        }

        /// <summary>Tells the app how the tunnel is doing. Call with the gate held.</summary>
        private void ReportStats()
        {
            if (Native.mtun_stats(tun, out Native.Stats stats) != 0) return;
            long handshake = stats.HandshakeAgeSeconds < 0
                ? 0
                : DateTimeOffset.UtcNow.ToUnixTimeSeconds() - stats.HandshakeAgeSeconds;

            // The handshake time is derived from an age in whole seconds, so it wobbles by one.
            bool sameHandshake = Math.Abs(handshake - reported.LastHandshake) <= 2;
            if (sameHandshake && stats.BytesSent == reported.BytesSent &&
                stats.BytesReceived == reported.BytesReceived)
            {
                return;
            }
            if (reported.LastHandshake == 0 && handshake != 0) TunnelLog.Write("The relay answered");
            // Every 2 seconds for the first minute, then once a minute.
            int reports = ticks / TicksPerReport;
            if (reports <= 30 || reports % 5 == 0) TunnelLog.Write("Encapsulate " + encapsulateCalls + " calls, " + packetsOut + " packets out; Decapsulate " +
                decapsulateCalls + " calls, " + packetsIn + " packets in (largest " + largestIn + "); dropped " +
                dropped + ", looped " + looped + ", returned " + returned + ", control " + control + ", silent " + silent + ", collections " + collections + ", timer packets " + pendingSent + " sent of " +
                timerSends + ", handshake age " + stats.HandshakeAgeSeconds + " s, sent " + stats.BytesSent +
                ", received " + stats.BytesReceived);

            reported.Running = true;
            if (!sameHandshake) reported.LastHandshake = handshake;
            reported.BytesSent = stats.BytesSent;
            reported.BytesReceived = stats.BytesReceived;
            reported.Error = "";
            reported.Save();
        }

        private void Report(bool running, string error)
        {
            try
            {
                new TunnelStatus { Running = running, Error = error }.Save();
            }
            catch (Exception)
            {
                // The app only loses a status line.
            }
        }

        private void Teardown()
        {
            ThreadPoolTimer oldTimer = timer;
            timer = null;
            oldTimer?.Cancel();

            lock (gate)
            {
                if (tun != IntPtr.Zero)
                {
                    Native.mtun_free(tun);
                    tun = IntPtr.Zero;
                }
                started = false;
                pending = null;
                socketOutput = null;
                socket?.Dispose();
                socket = null;
            }
        }

        private static byte[] Ipv4Bytes(string address)
        {
            string[] parts = address.Split('.');
            if (parts.Length != 4) throw new FormatException("Not an IPv4 address: " + address);
            var bytes = new byte[4];
            for (int i = 0; i < 4; i++) bytes[i] = byte.Parse(parts[i]);
            return bytes;
        }
    }
}
