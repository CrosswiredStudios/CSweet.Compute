"""Offline integration of the embedded guest relay, native npm registry selection and cache reuse."""
import os, base64, hashlib, io, json, pathlib, socket, struct, subprocess, sys, tarfile, tempfile, time, zipfile

def digest(value):
    return 'sha512-'+base64.b64encode(hashlib.sha512(value).digest()).decode()

def main():
    with tempfile.TemporaryDirectory() as work:
        root = pathlib.Path(work)
        cache = root / 'cache'
        cache.mkdir()
        fixture = io.BytesIO()
        manifest = json.dumps(dict(name='fixture', version='1.0.0', scripts={'postinstall':'exit 91'})).encode()
        with tarfile.open(fileobj=fixture, mode='w:gz') as tar:
            entry = tarfile.TarInfo('package/package.json')
            entry.size = len(manifest)
            tar.addfile(entry, io.BytesIO(manifest))
            entry = tarfile.TarInfo('package/random.bin')
            entry.size = 9*1024*1024
            tar.addfile(entry, io.BytesIO(os.urandom(entry.size)))
        payload = fixture.getvalue()
        package = dict(name='test', version='1.0.0', dependencies={'fixture':'1.0.0'}, optionalDependencies={'other':'1.0.0'})
        pin = dict(version='1.0.0', resolved='https://registry.npmjs.org/fixture/-/fixture-1.0.0.tgz', integrity=digest(payload))
        lock = json.dumps(dict(lockfileVersion=3, packages={'': package, 'node_modules/fixture': pin,
            'node_modules/other':dict(pin, optional=True, os=['darwin'], resolved='https://registry.npmjs.org/other/-/other-1.0.0.tgz')})).encode()
        (root/'package.json').write_text(json.dumps(package))
        (root/'package-lock.json').write_bytes(lock)
        with zipfile.ZipFile(root/'source.zip','w') as z:
            for f in ['package.json','package-lock.json']: z.write(root/f,f)
        with socket.socket() as s:
            s.bind(('127.0.0.1',0))
            port=s.getsockname()[1]
        code=(pathlib.Path(__file__).parent.parent/'src/CSweet.Compute.Provider/ComputePackageProxy.cs').read_text()
        script=code.split("<<'PY'\n")[1].split('\nPY\n')[0].replace('{{{root}}}',root.as_posix()).replace(
            '/var/lib/csweet-compute/work/npm-{{{digest}}}/cache',cache.as_posix()).replace('{{{digest}}}',hashlib.sha256(lock).hexdigest()).replace(
            '{{{secret}}}','test').replace('{{{port}}}',str(port))
        proc=subprocess.Popen([sys.executable,'-I','-c',script])
        paths=[]
        try:
            for _ in range(15):
                if proc.poll()!=None: break
                try: conn=socket.create_connection(('127.0.0.1',port),30)
                except OSError: time.sleep(.15);continue
                with conn,conn.makefile('rb') as stream:
                    n=struct.unpack('>I',stream.read(4))[0]
                    req=json.loads(stream.read(n))
                    assert req['secret']=='test'
                    if not req['path']: break
                    assert req['path']=='/fixture/-/fixture-1.0.0.tgz',req
                    start=req['offset']
                    assert start==len(paths)*4194304
                    paths.append(req['path'])
                    conn.sendall((struct.pack('>I',len(payload)) if not start else b'')+payload[start:start+4194304])
            assert proc.wait(timeout=12)==0 and len(paths)==3,paths
            subprocess.run(['docker','run','--pull=never','--rm','--network=none','-v',str(root)+':/app','-w','/app',
                'csweet/node:22','npm','ci','--offline','--ignore-scripts','--no-audit','--no-fund','--cache=/app/cache'],check=True)
            print("One allowed pull in three segments, foreign optional package skipped, offline npm ci succeeded")
        finally:
            if proc.poll()==None: proc.kill()

if __name__=='__main__': main()
