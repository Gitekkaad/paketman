using PacketDotNet;
using SharpPcap;
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Text;
using System.Threading;

class TrafficDetector
{
    static List<string> logBuffer = new List<string>();
    static List<string> dnsAlertList = new List<string>();
    static Dictionary<int, string> portProcessMap = new Dictionary<int, string>();
    static ManualResetEvent quitEvent = new ManualResetEvent(false);
    static bool isRunning = true;

    // --- KOMPAKTE LAYOUT-EINSTELLUNGEN ---
    static string fileName = "network_traffic_log.txt";
    static int colWidth = 45;      // Kompakter für IPv6
    static int procColWidth = 18;  // Fokus auf den Prozessnamen
    static int dataLength = 80;    // Daten-Vorschau reduziert für Stabilität
    // -------------------------------------

    static void Main(string[] args)
    {
        // Wir setzen den Puffer massiv hoch, um Zeilenumbrüche technisch zu verhindern
        try
        {
            if (Console.WindowWidth < 200) Console.WindowWidth = 200;
            Console.BufferWidth = 500;
        }
        catch { }

        var devices = CaptureDeviceList.Instance;
        if (devices.Count < 4) return;

        StartProcessMappingThread();

        var device = devices[3];
        device.OnPacketArrival += new PacketArrivalEventHandler(device_OnPacketArrival);
        device.Open(DeviceModes.Promiscuous, 80);

        Console.CancelKeyPress += (sender, e) => {
            e.Cancel = true;
            isRunning = false;
            quitEvent.Set();
        };

        Console.WriteLine($"[START] Überwachung auf: {device.Description}");
        device.StartCapture();
        quitEvent.WaitOne();

        device.StopCapture();
        device.Close();
        SaveLogToFile();
        RunMenu();
    }

    static void StartProcessMappingThread()
    {
        Thread t = new Thread(() =>
        {
            while (isRunning)
            {
                var freshMap = new Dictionary<int, string>();
                try
                {
                    Process netstat = new Process();
                    netstat.StartInfo.FileName = "netstat.exe";
                    netstat.StartInfo.Arguments = "-ano";
                    netstat.StartInfo.RedirectStandardOutput = true;
                    netstat.StartInfo.UseShellExecute = false;
                    netstat.StartInfo.CreateNoWindow = true;
                    netstat.Start();
                    string output = netstat.StandardOutput.ReadToEnd();
                    foreach (string line in output.Split('\n'))
                    {
                        var parts = line.Split(new[] { ' ' }, StringSplitOptions.RemoveEmptyEntries);
                        if (parts.Length >= 5)
                        {
                            string localAddr = parts[1];
                            int portIdx = localAddr.LastIndexOf(':');
                            if (portIdx != -1 && int.TryParse(localAddr.Substring(portIdx + 1), out int port))
                            {
                                string pidStr = parts[parts.Length - 1].Trim();
                                if (int.TryParse(pidStr, out int pid) && pid > 0)
                                {
                                    if (!freshMap.ContainsKey(port))
                                    {
                                        try { freshMap[port] = Process.GetProcessById(pid).ProcessName; }
                                        catch { freshMap[port] = "System"; }
                                    }
                                }
                            }
                        }
                    }
                }
                catch { }
                lock (portProcessMap) { portProcessMap = freshMap; }
                Thread.Sleep(3000);
            }
        });
        t.IsBackground = true;
        t.Start();
    }

    private static void device_OnPacketArrival(object sender, PacketCapture e)
    {
        var rawPacket = e.GetPacket();
        var packet = Packet.ParsePacket(rawPacket.LinkLayerType, rawPacket.Data);
        var ipPacket = packet.Extract<IPPacket>();

        if (ipPacket != null)
        {
            if (IsInternal(ipPacket.SourceAddress) && IsInternal(ipPacket.DestinationAddress)) return;

            var udp = packet.Extract<UdpPacket>();
            var tcp = packet.Extract<TcpPacket>();
            int srcP = tcp?.SourcePort ?? udp?.SourcePort ?? 0;
            int dstP = tcp?.DestinationPort ?? udp?.DestinationPort ?? 0;

            string pName = "N/A";
            lock (portProcessMap)
            {
                if (portProcessMap.ContainsKey(srcP)) pName = portProcessMap[srcP];
                else if (portProcessMap.ContainsKey(dstP)) pName = portProcessMap[dstP];
            }

            string pNameDisp = $"| Proc: {pName}".PadRight(procColWidth);
            string srcFull = FormatFullAddress(ipPacket.SourceAddress) + (srcP != 0 ? ":" + srcP : "");
            string dstFull = FormatFullAddress(ipPacket.DestinationAddress) + (dstP != 0 ? ":" + dstP : "");

            StringBuilder sb = new StringBuilder();
            foreach (byte b in rawPacket.Data) sb.Append((b >= 31 && b <= 127) ? (char)b : '_');
            string clean = sb.ToString().Replace("\r", "").Replace("\n", "").Replace("\t", "");
            string preview = clean.Length > dataLength ? clean.Substring(0, dataLength) : clean;

            string time = DateTime.Now.ToString("HH:mm:ss.fff");
            string proto = ipPacket.Protocol.ToString().PadRight(5);
            bool isDns = (srcP == 53 || dstP == 53);

            // Kompakte Zeile
            string logLine = $"[{time}] [{proto}] {srcFull.PadRight(colWidth)} -> {dstFull.PadRight(colWidth)} {pNameDisp} | {preview}";

            if (isDns)
            {
                Console.ForegroundColor = ConsoleColor.Red;
                lock (dnsAlertList) { dnsAlertList.Add(clean); }
            }
            else if (ipPacket.Protocol.ToString().Contains("Igmp") || ipPacket.Protocol.ToString().Contains("IcmpV6"))
            {
                Console.ForegroundColor = ConsoleColor.Green;
            }
            else Console.ResetColor();

            Console.WriteLine(logLine);
            Console.ResetColor();
            lock (logBuffer) { logBuffer.Add(logLine); }
        }
    }

    static string FormatFullAddress(IPAddress addr)
    {
        if (addr.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6)
        {
            byte[] bytes = addr.GetAddressBytes();
            var segments = new string[8];
            for (int i = 0; i < 8; i++) segments[i] = ((bytes[i * 2] << 8) | bytes[i * 2 + 1]).ToString("x4");
            return string.Join(":", segments);
        }
        return addr.ToString();
    }

    static bool IsInternal(IPAddress a)
    {
        byte[] b = a.GetAddressBytes();
        if (a.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork)
            return (b[0] == 192 && b[1] == 168) || b[0] == 10 || b[0] == 127;
        return a.IsIPv6LinkLocal || IPAddress.IsLoopback(a);
    }

    static void SaveLogToFile() { try { File.WriteAllLines(fileName, logBuffer); } catch { } }

    static void RunMenu()
    {
        while (true)
        {
            Console.WriteLine("\n[1] Statistik [2] Beenden");
            string input = Console.ReadLine();
            if (input == "1") { Console.WriteLine($"Leaks: {dnsAlertList.Count}"); Console.ReadKey(); }
            else if (input == "2") break;
        }
    }
}