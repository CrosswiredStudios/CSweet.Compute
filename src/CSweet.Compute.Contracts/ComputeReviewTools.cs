namespace CSweet.Compute.Contracts;

/// <summary>Canonical tool verification shared by the dispatch signer and the offline cache warmer.</summary>
public static class ComputeReviewTools
{
    // The first shell command runs on the verified Office disk before any project code.
    // Pin actual executable hashes and local container IDs in the guest, outside all
    // project mounts. Recheck inside the same signed packet before every later use.
    public static string Preflight(string digest, bool first)
    {
        if (digest is not { Length: 71 } || !digest.StartsWith("sha256:", StringComparison.Ordinal) ||
            digest.AsSpan(7).ContainsAnyExcept("0123456789abcdef"))
            throw new ArgumentException("A pinned image digest is required.", nameof(digest));
        return ($$"""
set -eu
/usr/bin/python3 -I - <<'CSWEET_VERIFY'
import hashlib, json, pathlib, shutil, subprocess
def fingerprint(name):
    digest = hashlib.sha256()
    with open(shutil.which(name) or name, 'rb') as f:
        for chunk in iter(lambda: f.read(1048576), b''): digest.update(chunk)
    return digest.hexdigest()
tools = {t:fingerprint(t) for t in ['/bin/sh','/usr/bin/python3','docker','mkdir','base64','dd','sha256sum','tail']}
for tag in ['csweet/python:3.12','csweet/node:22']:
    tools[tag] = json.loads(subprocess.check_output(['docker','image','inspect',tag]))[0]['Id']
    if not tools[tag].startswith('sha256:') or len(tools[tag]) != 71: raise SystemExit('Missing built-in test software')
record = pathlib.Path('.csweet-tools-{{digest[7..]}}')
if {{(first ? "True" : "False")}}:
    with record.open('x') as f: json.dump(tools, f)
if not record.is_file() or record.is_symlink() or json.loads(record.read_text()) != tools:
    raise SystemExit('The test computer software changed. Repair the Office installation.')
CSWEET_VERIFY
""" + "\n").ReplaceLineEndings("\n");
    }
}
