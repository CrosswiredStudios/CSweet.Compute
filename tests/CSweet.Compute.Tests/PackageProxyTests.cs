using System.Security.Cryptography;
using CSweet.Compute.Contracts;
using CSweet.Compute.Runtime;

namespace CSweet.Compute.Tests;

public class PackageProxyTests
{
    [Fact]
    public async Task Proxy_binds_exact_path_and_integrity_rechecks_authority_and_reuses_verified_bytes()
    {
        var bytes = RandomNumberGenerator.GetBytes(1100000);
        var pin = new ComputeNodePackage("https://registry.npmjs.org/fixture/-/fixture-1.0.0.tgz",
            "sha512-" + Convert.ToBase64String(SHA512.HashData(bytes)));
        var pins = new ComputeNodeDependencies(new string('a',64), [pin]).Validate();
        var path = new Uri(pin.Url).AbsolutePath;
        var requests = 0;
        var checks = 0;
        var progress = new List<long>();
        ComputePackageProxy Create(int allowed) => new(pins, (url, _) => {
            Assert.Equal(pin.Url, url.AbsoluteUri); requests++; return Task.FromResult(bytes);
        }, _ => Task.FromResult(++checks <= allowed), (n, _) => { progress.Add(n); return Task.FromResult(true); });
        using var output = new MemoryStream();
        await Assert.ThrowsAsync<UnauthorizedAccessException>(() => Create(20).ServeAsync(path + "?private", output, default));
        Assert.Equal(0, requests);
        await Create(20).ServeAsync(path, output, default);
        Assert.Equal(bytes, output.ToArray()[4..]);
        Assert.Equal(new long[] {524288,1048576,1100000}, progress);
        checks = 0;
        output.SetLength(0);
        await Assert.ThrowsAsync<UnauthorizedAccessException>(() => Create(2).ServeAsync(path, output, default));
        Assert.Equal(524288 + 4, output.Length);
        Assert.Equal(1, requests);
        var bad = new ComputePackageProxy(pins with { Packages = [pin with { Integrity = "sha512-" + Convert.ToBase64String(new byte[64]) }] },
            (_, _) => Task.FromResult(bytes), _ => Task.FromResult(true), (_,_) => Task.FromResult(true));
        await Assert.ThrowsAsync<InvalidDataException>(() => bad.ServeAsync(path, Stream.Null, default));
    }

    [Fact]
    public async Task Large_packages_resume_on_bounded_connections_only_at_the_verified_offset()
    {
        var bytes = RandomNumberGenerator.GetBytes(9 * 1024 * 1024);
        var pin = new ComputeNodePackage("https://registry.npmjs.org/large/-/large-1.0.0.tgz",
            "sha512-" + Convert.ToBase64String(SHA512.HashData(bytes)));
        var path = new Uri(pin.Url).AbsolutePath;
        int downloads = 0;
        var proxy = new ComputePackageProxy(new(new string('a',64), [pin]),
            (_, _) => { downloads++; return Task.FromResult(bytes); }, _ => Task.FromResult(true), (_,_) => Task.FromResult(true));
        using var output = new MemoryStream();
        for (int offset = 0; offset < bytes.Length; offset += 4194304)
        {
            using var segment = new MemoryStream();
            if (offset > 0)
            {
                await Assert.ThrowsAsync<UnauthorizedAccessException>(() => proxy.ServeAsync(path, segment, default, offset-1));
                await Assert.ThrowsAsync<UnauthorizedAccessException>(() => proxy.ServeAsync(path+"x", segment, default, offset));
            }
            await proxy.ServeAsync(path, segment, default, offset);
            Assert.InRange(segment.Length, 1, 4194308);
            segment.Position = offset == 0 ? 4 : 0;
            segment.CopyTo(output);
        }
        Assert.Equal(1, downloads);
        Assert.True(bytes.AsSpan().SequenceEqual(output.ToArray()));
    }

    [Fact]
    public void Managed_review_selects_the_proxy_without_rewriting_the_final_command()
    {
        var root = "/var/lib/csweet-compute/work/review-" + new string('b',32) + "-" + new string('d',16);
        var command = new ComputeGuestCommand(Guid.NewGuid(), "/bin/sh", "/var/lib/csweet-compute/work",
            ["-c", $"set -eu\ncd {root}\ninstall"], 30, 8192);
        Assert.Equal(root, ComputePackageProxy.IdentifyReview(command)?.Root);
        Assert.Null(ComputePackageProxy.IdentifyReview(command with { Arguments = ["-c", $"set -eu\ncd {root}/other\ninstall"] }));
        var digest = "sha256:" + new string('e', 64);
        var prefix = ComputeReviewTools.Preflight(digest, false);
        ComputeGuestCommand Wrapped(string text) => command with { Arguments = ["-c", text + command.Arguments[1]] };
        Assert.Equal(new ComputePackageProxy.Review(root, prefix), ComputePackageProxy.IdentifyReview(Wrapped(prefix)));
        Assert.Null(ComputePackageProxy.IdentifyReview(Wrapped(prefix.Replace("is_symlink()", "is_dir()"))));
        Assert.Null(ComputePackageProxy.IdentifyReview(Wrapped(prefix + "echo extra\n")));
        Assert.Null(ComputePackageProxy.IdentifyReview(Wrapped(ComputeReviewTools.Preflight(digest, true))));
        Assert.Null(ComputePackageProxy.IdentifyReview(Wrapped(prefix) with { WorkingDirectory = "/tmp" }));
        Assert.Throws<ArgumentException>(() => ComputeReviewTools.Preflight("sha256:" + new string('z',64), false));
        var script = ComputePackageProxy.GuestScript(root, new string('a',64), 34000, "nonce");
        Assert.Contains("--network=none", script);
        Assert.Contains("--ignore-scripts", script);
        Assert.DoesNotContain("base64 -d", script);
        Assert.True(script.Length < ComputeGuestCommand.MaximumTextBytes);
    }
}
