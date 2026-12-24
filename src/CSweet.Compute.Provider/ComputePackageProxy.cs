using System.Buffers.Binary;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text.RegularExpressions;
using CSweet.Compute.Contracts;

namespace CSweet.Compute.Runtime;

// Reverse package proxy over an existing, authorized VM channel. The guest has no
// network adapter. Only an exact approved path can select a host-side download.
internal sealed class ComputePackageProxy(ComputeNodeDependencies pins,
    Func<Uri, CancellationToken, Task<byte[]>> download, Func<CancellationToken, Task<bool>> authorize,
    Func<long, CancellationToken, Task<bool>> progress)
{
    private static readonly Dictionary<ComputeNodePackage, byte[]> Cache = [];
    private static readonly Queue<ComputeNodePackage> InsertionOrder = [];
    private static long cached;
    private const int CacheLimit = 256 * 1024 * 1024;
    private readonly Dictionary<string, ComputeNodePackage> approved = pins.Packages.ToDictionary(
        p => new Uri(p.Url).AbsolutePath, StringComparer.Ordinal);
    private long transferred;
    private int requests;
    // ComputeStreamRelay limits each direction to 8 MiB including framing.
    private const int Segment = 4 * 1024 * 1024;
    private (string Path, int Offset, byte[] Bytes)? continuation;

    internal sealed record Review(string Root, string Preflight);

    internal static Review? IdentifyReview(ComputeGuestCommand command)
    {
        if (command is not { Executable: "/bin/sh", Arguments: ["-c", var script] }) return null;
        var preflight = "";
        if (!script.StartsWith("set -eu\ncd ", StringComparison.Ordinal))
        {
            // The preceding source assembly already pinned the tools. Only accept the complete
            // canonical recheck, never search arbitrary shell text for a later directory change.
            var digest = Regex.Match(script, @"\.csweet-tools-([a-f0-9]{64})'");
            if (!digest.Success || command.WorkingDirectory != "/var/lib/csweet-compute/work") return null;
            preflight = ComputeReviewTools.Preflight("sha256:" + digest.Groups[1].Value, first: false);
            if (!script.StartsWith(preflight, StringComparison.Ordinal)) return null;
            script = script[preflight.Length..];
        }
        var match = Regex.Match(script, @"\Aset -eu\ncd (/var/lib/csweet-compute/work/review-[0-9a-f]{32}-[0-9a-f]{16})\n");
        return match.Success ? new(match.Groups[1].Value, preflight) : null;
    }

    private static void Remember(ComputeNodePackage pin, byte[] bytes)
    {
        lock (Cache)
        {
            if (Cache.ContainsKey(pin)) return;
            while (cached + bytes.Length > CacheLimit || Cache.Count >= 1024)
            {
                Cache.Remove(InsertionOrder.Dequeue(), out var oldest);
                cached -= oldest!.Length;
            }
            Cache.Add(pin, bytes);
            InsertionOrder.Enqueue(pin);
            cached += bytes.Length;
        }
    }

    private async Task<byte[]> FetchAsync(string path, CancellationToken token)
    {
        if (++requests > pins.Packages.Count * 3 || !approved.TryGetValue(path, out var pin) ||
            !await authorize(token)) throw new UnauthorizedAccessException();
        byte[]? bytes;
        lock (Cache) Cache.TryGetValue(pin, out bytes);
        if (bytes is null)
        {
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(token);
            timeout.CancelAfter(TimeSpan.FromSeconds(30));
            bytes = await download(new Uri(pin.Url), timeout.Token);
        }
        if (bytes.Length == 0 || bytes.Length > ComputeNodeDependencies.MaximumPackageBytes ||
            transferred + bytes.Length > ComputeNodeDependencies.MaximumTotalBytes)
            throw new InvalidDataException("dependency-size-limit");
        if (!CryptographicOperations.FixedTimeEquals(SHA512.HashData(bytes), Convert.FromBase64String(pin.Integrity[7..])))
            throw new InvalidDataException("dependency-integrity-failed");
        Remember(pin, bytes);
        return bytes;
    }

    internal async Task ServeAsync(string path, Stream stream, CancellationToken token, int start = 0)
    {
        byte[] bytes;
        if (continuation is { } next)
        {
            if (start != next.Offset || path != next.Path) throw new UnauthorizedAccessException();
            bytes = next.Bytes;
        }
        else
        {
            if (start != 0) throw new UnauthorizedAccessException();
            bytes = await FetchAsync(path, token);
        }
        int end = Math.Min(start + Segment, bytes.Length);
        var header = new byte[4];
        BinaryPrimitives.WriteInt32BigEndian(header, bytes.Length);
        const int block = 512 * 1024;
        for (int offset = start; offset < end; offset += block)
        {
            if (!await authorize(token)) throw new UnauthorizedAccessException();
            if (offset == 0) await stream.WriteAsync(header, token);
            var count = Math.Min(block, end - offset);
            await stream.WriteAsync(bytes.AsMemory(offset, count), token);
            await stream.FlushAsync(token);
            transferred += count;
            if (!await progress(transferred, token)) throw new UnauthorizedAccessException();
        }
        continuation = end < bytes.Length ? (path, end, bytes) : null;
    }

    internal async Task<bool> WarmAsync(Review review, Func<CancellationToken, Task<Stream>> connect,
        Func<string, int, Task<ComputeGuestWireResult>> run, CancellationToken token)
    {
        if (!await authorize(token)) throw new UnauthorizedAccessException();
        var secret = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
        int port = RandomNumberGenerator.GetInt32(20000, 60000);
        var job = run(review.Preflight + GuestScript(review.Root, pins.LockfileSha256, port, secret), 390);
        try
        {
            // Each connection carries one bounded segment. A continuation is bound
            // to the same verified bytes, exact path, secret and next offset.
            var started = false;
            for (var retry = 0; !job.IsCompleted; )
            {
                using var timeout = CancellationTokenSource.CreateLinkedTokenSource(token);
                timeout.CancelAfter(TimeSpan.FromSeconds(43));
                var ct = timeout.Token;
                try
                {
                    await using var stream = await connect(ct);
                    var challenge = Guid.NewGuid();
                    await ComputeGuestWire.WriteAsync(stream, new ComputeGuestWireRequest(1, challenge, ForwardPort: port),
                        ComputeGuestWire.MaximumRequestBytes, ct);
                    var ready = await ComputeGuestWire.ReadAsync<ComputeGuestForwardReady>(stream, 1024, ct);
                    if (!ready.Connected || ready.Version != 1 || ready.Challenge != challenge)
                        throw new InvalidDataException("guest-unavailable");
                    var message = await ComputeGuestWire.ReadAsync<Pull>(stream, 2048, ct);
                    if (message.Secret != secret || message.Path is null) throw new UnauthorizedAccessException();
                    started = true;
                    if (message.Path == "")
                    {
                        if (continuation != null || message.Offset != 0) throw new InvalidDataException("Incomplete transfer.");
                        break;
                    }
                    await ServeAsync(message.Path, stream, ct, message.Offset);
                }
                catch (Exception ex) when (!started && retry++ < 40 && ex is IOException or SocketException)
                {
                    await Task.Delay(150, token);
                }
            }
            return started && continuation == null && await job is { ExitCode: 0, TimedOut: false, ErrorCode: null };
        }
        finally
        {
            // No installation can follow a failed or unconfirmed cache fill.
            if (!job.IsCompleted) _ = job.ContinueWith(t => _ = t.Exception, TaskContinuationOptions.OnlyOnFaulted);
        }
    }

    private sealed record Pull(string Secret, string Path, int Offset);

    // npm selects compatible optional dependencies using the actual target platform.
    // No repository npmrc, credentials or scripts are available to the prefetch.
    // Only the original signed command can subsequently install into the project.
    internal static string GuestScript(string root, string digest, int port, string secret) => $$$"""
/usr/bin/python3 -I - <<'PY'
import hashlib,json,pathlib,socket,struct,subprocess,tempfile,zipfile
from contextlib import closing
source=pathlib.Path('{{{root}}}')/'source.zip'
cache=pathlib.Path('/var/lib/csweet-compute/work/npm-{{{digest}}}/cache')
cache.mkdir(parents=True,exist_ok=True)
with tempfile.TemporaryDirectory() as temp, socket.socket() as listener:
    with zipfile.ZipFile(source) as z:
        for name in ('package.json','package-lock.json'):
            with z.open(name) as f: data=f.read(1048577)
            if len(data)>1048576: raise ValueError('manifest limit')
            if name=='package-lock.json' and hashlib.sha256(data).hexdigest()!='{{{digest}}}': raise ValueError('lockfile')
            (pathlib.Path(temp)/name).write_bytes(data)
    listener.bind(('127.0.0.1',{{{port}}}))
    listener.listen(1)
    listener.settimeout(12)
    node=r'''
const {spawn}=require('node:child_process');
const http=require('node:http');
const input=process.stdin[Symbol.asyncIterator]();
let buffer=Buffer.alloc(0);
let pending=Promise.resolve();
async function serve(req,res) {
  if(req.method!=='GET'||req.url.length>1024) {res.writeHead(403);res.end();return}
  process.stdout.write(JSON.stringify(req.url)+'\n');
  const read=async n=>{
    while(buffer.length<n){
      const {done,value}=await input.next();
      if(done)throw Error('disconnected');
      buffer=Buffer.concat([buffer,value]);
    }
    const part=buffer.subarray(0,n);
    buffer=buffer.subarray(n);
    return part;
  };
  let n=(await read(4)).readUInt32BE();
  if(!n||n>33554432)throw Error('length');
  res.writeHead(200,{'Content-Type':'application/octet-stream','Content-Length':n});
  while(n){const size=Math.min(n,65536);res.write(await read(size));n-=size}
  res.end();
}
const server=http.createServer((req,res)=>{pending=pending.then(()=>serve(req,res)).catch(()=>process.exit(2))});
server.listen(0,'127.0.0.1',()=>{
  const registry='http://127.0.0.1:'+server.address().port+'/';
  const child=spawn('npm',['ci','--no-update-notifier','--ignore-scripts','--no-audit','--no-fund','--prefer-offline',
    '--cache=/cache','--registry='+registry,'--replace-registry-host=npmjs','--fetch-retries=0'],
    {stdio:['ignore','ignore','inherit']});
  child.on('exit',code=>process.exit(code===0?0:1));
});
'''
    with subprocess.Popen(['docker','run','--rm','--network=none','--pull=never','-i','-v',temp+':/app','-w','/app','-v',str(cache)+':/cache','csweet/node:22','node','-e',node],stdin=subprocess.PIPE,stdout=subprocess.PIPE) as child:
        try:
            while True:
                line=child.stdout.readline(2048)
                offset=0
                total=None
                while total is None or offset<total:
                    with closing(listener.accept()[0]) as conn:
                        conn.settimeout(40)
                        msg=json.dumps(dict(secret='{{{secret}}}',path=json.loads(line) if line else '',offset=offset)).encode()
                        conn.sendall(struct.pack('>I',len(msg))+msg)
                        if not line: break
                        with conn.makefile('rb') as f:
                            if total is None:
                                header=f.read(4)
                                total=struct.unpack('>I',header)[0]
                                if not 0<total<=33554432: raise ValueError('size')
                                child.stdin.write(header)
                            end=min(total,offset+4194304)
                            while offset<end:
                                data=f.read(min(65536,end-offset))
                                if not data: raise EOFError()
                                child.stdin.write(data)
                                offset+=len(data)
                            child.stdin.flush()
                if not line: break
            raise SystemExit(child.wait())
        finally:
            if child.poll() is None: child.kill()
PY
""".Replace("\r\n", "\n");
}
