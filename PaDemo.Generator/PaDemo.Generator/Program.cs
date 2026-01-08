
using System.Text.Json;

namespace PaDemo.Generator;

internal class Program
{
    static async Task Main()
    {
        // For local demo on Mac:
        // export PA_DEMO_LOG=./_data/traffic.log
        var outPath = Environment.GetEnvironmentVariable("PA_DEMO_LOG")
                     ?? "./_data/traffic.log";

        Directory.CreateDirectory(Path.GetDirectoryName(outPath)!);

        Console.WriteLine($"[GEN] Writing dummy PA traffic logs to: {outPath}");
        Console.WriteLine("[GEN] Spike window: minute 2 to 4 (Client A denies).");

        var start = DateTimeOffset.UtcNow;

        var clientASrc = new[] { "10.10.0.10", "10.10.5.55", "10.10.9.9" };
        var clientBSrc = new[] { "10.20.0.20", "10.20.8.88", "10.20.9.99" };
        var internetDst = new[] { "1.1.1.1", "8.8.8.8", "93.184.216.34" };
        var apps = new[] { "ssl", "web-browsing", "dns", "ssh", "quic" };

        while (true)
        {
            var elapsed = (DateTimeOffset.UtcNow - start).TotalSeconds;
            var inSpike = elapsed is >= 120 and <= 240;

            using var stream = new FileStream(outPath, FileMode.Append, FileAccess.Write, FileShare.ReadWrite);
            using var writer = new StreamWriter(stream);

            // Baseline vs spike
            var perSecond = inSpike ? 25 : 8;

            for (int i = 0; i < perSecond; i++)
            {
                var isA = Random.Shared.NextDouble() < 0.5;

                var srcIp = isA ? clientASrc[Random.Shared.Next(clientASrc.Length)]
                                : clientBSrc[Random.Shared.Next(clientBSrc.Length)];
                var dstIp = internetDst[Random.Shared.Next(internetDst.Length)];

                var srcZone = isA ? "CLIENT_A_TRUST" : "CLIENT_B_TRUST";
                var dstZone = isA ? "CLIENT_A_UNTRUST" : "CLIENT_B_UNTRUST";

                var action = (inSpike && isA)
                    ? WeightedPick(("deny", 75), ("allow", 25))
                    : WeightedPick(("allow", 88), ("deny", 10), ("drop", 2));

                var rule = action == "deny"
                    ? (inSpike && isA ? "A-Block-Geo-CN" : (isA ? "A-Block-Bad" : "B-Block-Bad"))
                    : (isA ? "A-Allow-Internet" : "B-Allow-Internet");

                var bytes = action == "allow"
                    ? Random.Shared.Next(2_000, 200_000)
                    : Random.Shared.Next(200, 5_000);

                var ev = new
                {
                    ts = DateTimeOffset.UtcNow.ToString("O").Replace("+00:00", "Z"),
                    action,
                    src_ip = srcIp,
                    dst_ip = dstIp,
                    src_zone = srcZone,
                    dst_zone = dstZone,
                    app = apps[Random.Shared.Next(apps.Length)],
                    rule,
                    bytes
                };

                writer.WriteLine(JsonSerializer.Serialize(ev));
            }

            await writer.FlushAsync();
            await Task.Delay(1000);
        }
    }

    static string WeightedPick(params (string label, int weight)[] items)
    {
        var sum = items.Sum(x => x.weight);
        var roll = Random.Shared.Next(1, sum + 1);
        var acc = 0;
        foreach (var it in items)
        {
            acc += it.weight;
            if (roll <= acc) return it.label;
        }
        return items[^1].label;
    }
}
