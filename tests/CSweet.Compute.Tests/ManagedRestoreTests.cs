using System.Buffers.Binary;
using System.IO.Pipes;
using System.Security.Cryptography;
using System.Text.RegularExpressions;
using CSweet.Compute.Contracts;
using CSweet.Compute.Runtime;

namespace CSweet.Compute.Tests;

public sealed class ManagedRestoreTests
{
    [Theory]
    [InlineData("success")]
    [InlineData("final-report-denied")]
    [InlineData("revoked")]
    public async Task Signed_gateway_restore_checks_each_block_and_flushes_before_running_the_original_command(string scenario)
    {
        const int block = 512 * 1024;
        var bytes = new byte[block * 3 + 13];
        var pin = new ComputeNodePackage($"https://registry.npmjs.org/demo/-/{scenario}.tgz",
            "sha512-" + Convert.ToBase64String(SHA512.HashData(bytes)));
        var pins = new ComputeNodeDependencies(new string('a', 64), [pin]);
        var preflight = ComputeReviewTools.Preflight("sha256:" + new string('b', 64), false);
        var work = "/var/lib/csweet-compute/work";
        var root = $"{work}/review-{new string('c', 32)}-{new string('d', 16)}";
        var command = new ComputeGuestCommand(Guid.NewGuid(), "/bin/sh", work,
            ["-c", preflight + $"set -eu\ncd {root}\ninstall"], 30, 8192);
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        var token = deadline.Token;
        var secret = new TaskCompletionSource<string>(TaskCreationOptions.RunContinuationsAsynchronously);
        var warmed = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        List<Task> servers = [];
        List<long> local = [];
        List<int> remote = [];
        var reporter = new ComputeRestoreProgress(local.Add, (n, _) =>
        {
            remote.Add(n);
            return Task.FromResult(scenario != "final-report-denied" || n != bytes.Length);
        }, new FrozenClock());
        int checks = 0, pulls = 0, downloads = 0, installs = 0;

        async Task Respond(NamedPipeServerStream server)
        {
            await using var pipe = server;
            await pipe.WaitForConnectionAsync(token);
            var request = await ComputeGuestWire.ReadAsync<ComputeGuestWireRequest>(pipe, ComputeGuestWire.MaximumRequestBytes, token);
            if (request.Command is { } guest)
            {
                if (guest.RequestId == command.RequestId)
                {
                    Assert.Equal(command.Arguments, guest.Arguments);
                    Assert.Equal(bytes.Length, remote.Last());
                    installs++;
                }
                else
                {
                    var script = guest.Arguments[1];
                    Assert.StartsWith("set -eu\n" + preflight, script);
                    Assert.Contains("--network=none", script);
                    Assert.DoesNotContain("base64 -d", script);
                    secret.SetResult(Regex.Match(script, "dict\\(secret='([0-9A-F]{64})'").Groups[1].Value);
                    await warmed.Task.WaitAsync(token);
                    if (scenario == "revoked") return;
                }
                await ComputeGuestWire.WriteAsync(pipe, new ComputeGuestWireResult(1, request.Challenge,
                    guest.RequestId, 0, false, [], [], false), ComputeGuestWire.MaximumResultBytes, token);
                return;
            }
            await ComputeGuestWire.WriteAsync(pipe, new ComputeGuestForwardReady(1, request.Challenge, true), 1024, token);
            var path = ++pulls == 1 ? new Uri(pin.Url).AbsolutePath : "";
            await ComputeGuestWire.WriteAsync(pipe, new { secret = await secret.Task.WaitAsync(token), path, offset = 0 }, 2048, token);
            if (path == "") { warmed.SetResult(); return; }
            var header = new byte[4];
            await pipe.ReadExactlyAsync(header, token);
            Assert.Equal(bytes.Length, BinaryPrimitives.ReadInt32BigEndian(header));
            using var received = new MemoryStream();
            await pipe.CopyToAsync(received, token);
            Assert.Equal(scenario == "revoked" ? block : bytes.Length, received.Length);
            Assert.True(bytes.AsSpan(0, (int)received.Length).SequenceEqual(received.ToArray()));
            if (scenario == "revoked") warmed.SetResult();
        }
        async Task<Stream> Connect(CancellationToken ct)
        {
            var name = "npm-" + Guid.NewGuid().ToString("N");
            servers.Add(Respond(new(name, PipeDirection.InOut, 1, PipeTransmissionMode.Byte,
                PipeOptions.Asynchronous | PipeOptions.CurrentUserOnly)));
            var client = new NamedPipeClientStream(".", name, PipeDirection.InOut, PipeOptions.Asynchronous);
            await client.ConnectAsync(ct);
            return client;
        }

        var result = await ComputeNodeDependencyInstaller.ExecuteWithProgressAsync(pins, command, Guid.NewGuid(),
            Connect, _ => { checks++; return Task.FromResult(scenario != "revoked" || local.Count == 0); },
            reporter, token, (uri, _) => { Assert.Equal(pin.Url, uri.AbsoluteUri); downloads++; return Task.FromResult(bytes); });
        await Task.WhenAll(servers);
        Assert.Equal(1, downloads);
        Assert.Equal(scenario == "success" ? 1 : 0, installs);
        Assert.Equal(scenario == "success" ? null : "dependency-authority-denied", result.ErrorCode);
        Assert.Equal(scenario == "revoked" ? [block] : new[] { block, bytes.Length }, remote);
        Assert.Equal(scenario == "revoked" ? [block] : new long[] { block, 2 * block, 3 * block, bytes.Length }, local);
        Assert.Equal(scenario switch { "success" => 7, "revoked" => 4, _ => 6 }, checks);
    }

    private sealed class FrozenClock : TimeProvider
    {
        public override long GetTimestamp() => 0;
    }
}
