namespace CSweet.Compute.Runtime;

/// <summary>Renew locally on each verified advance. Coalesce enrolled-node reports within the gateway lease grace period.</summary>
public sealed class ComputeRestoreProgress(Action<long> record, Func<int, CancellationToken, Task<bool>> report, TimeProvider clock)
{
    private long highWater;
    private long? lastReportedAt;

    public async Task<bool> AdvanceAsync(long bytes, CancellationToken token)
    {
        if (bytes <= highWater) return true;
        if (bytes > CSweet.Compute.Contracts.ComputeNodeDependencies.MaximumTotalBytes) return false;
        record(bytes);
        var now = clock.GetTimestamp();
        if (lastReportedAt is { } previous && clock.GetElapsedTime(previous, now) < TimeSpan.FromSeconds(20))
        {
            highWater = bytes;
            return true;
        }
        if (!await report(checked((int)bytes), token)) return false;
        highWater = bytes;
        lastReportedAt = now;
        return true;
    }
}
