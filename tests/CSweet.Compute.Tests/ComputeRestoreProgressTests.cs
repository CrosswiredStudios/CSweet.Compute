using CSweet.Compute.Contracts;
using CSweet.Compute.Runtime;

namespace CSweet.Compute.Tests;

public sealed class ComputeRestoreProgressTests
{
    [Fact]
    public async Task Only_new_verified_bytes_renew_the_local_deadline_or_report_to_the_gateway()
    {
        var clock = new TestClock();
        List<long> local = [];
        List<int> remote = [];
        var progress = new ComputeRestoreProgress(local.Add, (bytes, _) => { remote.Add(bytes); return Task.FromResult(true); }, clock);
        Assert.True(await progress.AdvanceAsync(18000, default));
        clock.Seconds += 2;
        Assert.True(await progress.AdvanceAsync(36000, default));
        Assert.True(await progress.FlushAsync(default));
        Assert.True(await progress.FlushAsync(default));
        clock.Seconds += 35;
        Assert.True(await progress.AdvanceAsync(36000, default));
        Assert.True(await progress.AdvanceAsync(18000, default));
        Assert.False(await progress.AdvanceAsync(ComputeNodeDependencies.MaximumTotalBytes + 1, default));
        Assert.True(await progress.AdvanceAsync(54000, default));
        Assert.Equal(new long[] {18000, 36000, 54000}, local);
        Assert.Equal(new[] {18000, 36000, 54000}, remote);
    }

    private sealed class TestClock : TimeProvider
    {
        public long Seconds { get; set; }
        public override long TimestampFrequency => 1;
        public override long GetTimestamp() => Seconds;
    }
}
