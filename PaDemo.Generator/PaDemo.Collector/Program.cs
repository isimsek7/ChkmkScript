using System.Net;
using System.Text.Json;

namespace PaDemo.Collector;

internal class Program
{
    static int Main()
    {
        try
        {
            var configPath = Environment.GetEnvironmentVariable("PA_CLIENT_MAP")
                            ?? "client-map.json";

            // For local demo on Mac:
            // export CHECKMK_PIGGYBACK_DIR=./_piggyback_test
            var piggyDir = Environment.GetEnvironmentVariable("CHECKMK_PIGGYBACK_DIR")
                          ?? "./_piggyback_test";

            if (!File.Exists(configPath))
                throw new FileNotFoundException($"client-map.json not found: {configPath}");

            var cfg = JsonSerializer.Deserialize<ClientMapConfig>(File.ReadAllText(configPath),
                new JsonSerializerOptions { PropertyNameCaseInsensitive = true })
                ?? throw new Exception("Invalid client-map.json");

            Directory.CreateDirectory(Path.GetDirectoryName(cfg.LogPath) ?? ".");
            Directory.CreateDirectory(piggyDir);

            if (!File.Exists(cfg.LogPath))
            {
                Console.Error.WriteLine($"[COLLECTOR] Log not found: {cfg.LogPath}");
                return 2;
            }

            var now = DateTimeOffset.UtcNow;
            var cutoff = now.AddSeconds(-cfg.WindowSeconds);

            // Demo approach: tail last N lines.
            // Production: use a cursor file position and handle rotation.
            var lines = Tail(cfg.LogPath, 8000);

            // Ensure all configured clients exist in dictionary
            var perClient = cfg.Clients.ToDictionary(c => c.Name, _ => new Agg(), StringComparer.OrdinalIgnoreCase);

            foreach (var line in lines)
            {
                if (string.IsNullOrWhiteSpace(line)) continue;

                Event? ev;
                try { ev = JsonSerializer.Deserialize<Event>(line, new JsonSerializerOptions { PropertyNameCaseInsensitive = true }); }
                catch { continue; }

                if (ev is null || string.IsNullOrWhiteSpace(ev.ts)) continue;

                if (!DateTimeOffset.TryParse(ev.ts.Replace("Z", "+00:00"), out var ts)) continue;
                if (ts < cutoff) continue;

                var client = ResolveClient(cfg, ev);

                if (!perClient.TryGetValue(client, out var agg))
                    perClient[client] = agg = new Agg();

                agg.Total++;
                agg.Bytes += ev.bytes;

                switch (ev.action)
                {
                    case "allow":
                        agg.Allows++;
                        agg.BytesAllowed += ev.bytes;
                        break;

                    case "deny":
                        agg.Denies++;
                        agg.BytesDenied += ev.bytes;
                        agg.TopRule.Add(ev.rule);
                        agg.TopSrc.Add(ev.src_ip);

                        if (ev.src_zone.Contains("TRUST", StringComparison.OrdinalIgnoreCase)
                            && ev.dst_zone.Contains("UNTRUST", StringComparison.OrdinalIgnoreCase))
                            agg.TrustToUntrustDenies++;
                        break;

                    case "drop":
                        agg.Drops++;
                        break;

                    default:
                        agg.Other++;
                        break;
                }
            }

            // Write piggyback for each client that had activity
            foreach (var kv in perClient)
            {
                var clientName = kv.Key;
                var agg = kv.Value;

                if (agg.Total == 0) continue;

                var (status, headline) = agg.Denies switch
                {
                    >= 80 => (2, "major deny spike"),
                    >= 30 => (1, "deny spike"),
                    _ => (0, "normal")
                };

                var riskScore = Math.Min(100, agg.Denies * 2 + agg.Drops * 5 + agg.TopSrc.TopCount * 3);

                var topRule = agg.TopRule.TopKey ?? "-";
                var topSrc = agg.TopSrc.TopKey ?? "-";

                // Checkmk local check output inside piggyback
                var bytesPerSec = cfg.WindowSeconds > 0 ? (double)agg.Bytes / cfg.WindowSeconds : agg.Bytes;
                var deniesPerMin = (double)agg.Denies * (60.0 / cfg.WindowSeconds);

                var trafficStatus = 0;
                var trafficHeadline = "traffic normal";
                if (bytesPerSec > 2_000_000) { trafficStatus = 1; trafficHeadline = "high traffic"; }
                if (bytesPerSec > 5_000_000) { trafficStatus = 2; trafficHeadline = "very high traffic"; }

                var denyStatus = 0;
                var denyHeadline = "deny normal";
                if (agg.Denies >= 30) { denyStatus = 1; denyHeadline = "deny spike"; }
                if (agg.Denies >= 80) { denyStatus = 2; denyHeadline = "major deny spike"; }

                var content =
                $@"<<<local>>>
{trafficStatus} traffic_volume bytes_per_sec={bytesPerSec:0};;;; allows={agg.Allows};;;; denies={agg.Denies};;;; - {trafficHeadline}: bytes/s={bytesPerSec:0}, allows={agg.Allows}, denies={agg.Denies}
{denyStatus} deny_spike_detector denies={agg.Denies};;;; denies_per_min={deniesPerMin:0.##};;;; top_offender_denies={agg.TopSrc.TopCount};;;; - {denyHeadline}: denies={agg.Denies}, denies/min={deniesPerMin:0.##}, top_src={topSrc}({agg.TopSrc.TopCount})
{status} firewall_insight allows={agg.Allows};;;; denies={agg.Denies};;;; drops={agg.Drops};;;; bytes_allowed={agg.BytesAllowed};;;; bytes_denied={agg.BytesDenied};;;; trust_to_untrust_denies={agg.TrustToUntrustDenies};;;; risk_score={riskScore};;;; top_offender_denies={agg.TopSrc.TopCount};;;; - {headline}: denies={agg.Denies}, top_src={topSrc}({agg.TopSrc.TopCount}), top_rule={topRule}
";


                File.WriteAllText(Path.Combine(piggyDir, clientName), content);
            }

            Console.WriteLine("[COLLECTOR] Piggyback updated.");
            return 0;
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"[COLLECTOR] ERROR: {ex.Message}");
            return 2;
        }
    }

    static string ResolveClient(ClientMapConfig cfg, Event ev)
    {
        // Prefer zones first (most stable)
        foreach (var c in cfg.Clients)
        {
            if (c.Zones is { Count: > 0 }
                && (c.Zones.Contains(ev.src_zone) || c.Zones.Contains(ev.dst_zone)))
                return c.Name;
        }

        // Then subnet matching (src_ip)
        foreach (var c in cfg.Clients)
        {
            if (c.Subnets is { Count: > 0 } && c.Subnets.Any(s => IpInCidr(ev.src_ip, s)))
                return c.Name;
        }

        return cfg.FallbackClient ?? "UNKNOWN_CLIENT";
    }

    static bool IpInCidr(string ipStr, string cidr)
    {
        if (!IPAddress.TryParse(ipStr, out var ip)) return false;

        var parts = cidr.Split('/');
        if (parts.Length != 2) return false;

        if (!IPAddress.TryParse(parts[0], out var net)) return false;
        if (!int.TryParse(parts[1], out var prefix)) return false;

        var ipBytes = ip.GetAddressBytes();
        var netBytes = net.GetAddressBytes();
        if (ipBytes.Length != netBytes.Length) return false;

        int fullBytes = prefix / 8;
        int remBits = prefix % 8;

        for (int i = 0; i < fullBytes; i++)
            if (ipBytes[i] != netBytes[i]) return false;

        if (remBits > 0)
        {
            int mask = 0xFF << (8 - remBits);
            if ((ipBytes[fullBytes] & mask) != (netBytes[fullBytes] & mask)) return false;
        }

        return true;
    }

    static List<string> Tail(string path, int maxLines)
    {
        var all = File.ReadAllLines(path);
        return all.Length <= maxLines ? all.ToList() : all[^maxLines..].ToList();
    }

    // Config models (match JSON keys)
    record ClientMapConfig(string LogPath, int WindowSeconds, List<ClientDef> Clients, string? FallbackClient);
    record ClientDef(string Name, List<string>? Subnets, List<string>? Zones);

    // Event model (matches generator JSON)
    record Event(string ts, string action, string src_ip, string dst_ip, string src_zone, string dst_zone, string app, string rule, int bytes);

    sealed class Agg
    {
        public int Total, Allows, Denies, Drops, Other;
        public long Bytes, BytesAllowed, BytesDenied;
        public int TrustToUntrustDenies;
        public TopCounter TopRule { get; } = new();
        public TopCounter TopSrc { get; } = new();
    }

    sealed class TopCounter
    {
        private readonly Dictionary<string, int> _counts = new(StringComparer.OrdinalIgnoreCase);
        public string? TopKey { get; private set; }
        public int TopCount { get; private set; }

        public void Add(string key)
        {
            if (string.IsNullOrWhiteSpace(key)) return;
            var v = _counts.TryGetValue(key, out var c) ? c + 1 : 1;
            _counts[key] = v;

            if (v > TopCount)
            {
                TopCount = v;
                TopKey = key;
            }
        }
    }
}
