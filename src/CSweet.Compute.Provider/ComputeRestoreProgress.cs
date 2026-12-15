namespace CSweet.Compute.Runtime;

/// <summary>Renew locally on each verified advance. Coalesce enrolled-node reports within the gateway lease grace period.</summary>
public sealed class ComputeRestoreProgress(Action<long> record, Func<int, CancellationToken, Task<bool>> report, TimeProvider clock)
{
    private long highWater, sent;
    public async Task<bool> FlushAsync(CancellationToken token)
    {
        if (highWater == sent) return true;
        if (!await report(checked((int)highWater), token)) return false;
        sent = highWater;
        lastReportedAt = clock.GetTimestamp();
        return true;
    }
    private long? lastReportedAt;

    public async Task<bool> AdvanceAsync(long bytes, CancellationToken token)
    {
        if (bytes <= highWater) return true;
        if (bytes > CSweet.Compute.Contracts.ComputeNodeDependencies.MaximumTotalBytes) return false;
        record(bytes);
        var now = clock.GetTimestamp();
        if (lastReportedAt is { } previous && clock.GetElapsedTime(previous, now) < TimeSpan.FromSeconds(3))
        {
            highWater = bytes;
            return true;
        }
        if (!await report(checked((int)bytes), token)) return false;
        highWater = sent = bytes;
        lastReportedAt = now;
        return true;
    }
}
