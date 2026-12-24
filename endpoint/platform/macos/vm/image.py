"""Assemble the Alpine guest image for macOS Virtualization.framework sessions.

Usage: image.py --output DIR [--cache DIR] [--clang PATH] [--lld PATH]

Everything that goes into the guest is a pinned upstream binary: the Alpine minirootfs, its
packages (kernel with virtiofs and fuse modules, Python, bash, git), omp and the conda-forge clang
toolchain. Only AgentProof's own guest programs (the Linux guard and the init) are compiled here,
cross-compiled against the Alpine sysroot with ld.lld.

Outputs beside the binaries: vmlinuz (guest kernel), initrd (self-contained gzip initramfs with
the rootfs, the modules, init and guest.py references), guard (the Linux guard for the guest
boot share) and omp (the agent; the macOS build of omp cannot run in the guest).
"""
import gzip
import hashlib
import json
import os
from pathlib import Path
import shutil
import ssl
import stat
import subprocess
import sys
import tarfile
import time
import urllib.request

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[3]
LOCK = json.loads((HERE / 'image.lock.json').read_text())
SOURCES = [HERE / 'image.lock.json', HERE / 'image.py', ROOT / 'endpoint/platform/linux/guard.cpp',
           ROOT / 'endpoint/platform/linux/vm/init.c', ROOT / 'endpoint/platform/linux/vm/guest.py']
LINKS = {'guard': '/boot/guard', 'agent': '/boot/agent', 'launch.py': '/boot/launch.py',
         'bridge.py': '/boot/bridge.py', 'system.md': '/boot/system.md', 'launch.json': '/boot/launch.json',
         'usr/bin/true': '/bin/true', 'usr/bin/false': '/bin/false'}


def stamp():
    h = hashlib.sha256()
    for path in SOURCES:
        h.update(path.read_bytes())
    return h.hexdigest()


def find(name, *candidates):
    env = os.environ.get('AGENTPROOF_VM_' + name.upper())
    if env:
        return env
    for candidate in candidates:
        found = shutil.which(candidate)
        if found:
            return found
    raise SystemExit(f'agentproof-vm-image: {name} not found (tried {", ".join(candidates)}); '
                     'pass --' + name + ' or install the pixi environment')


def trust():
    """The framework Python on macOS has no default CA file; the system and conda bundles have one."""
    for candidate in (os.environ.get('SSL_CERT_FILE'), '/etc/ssl/cert.pem',
                      os.path.join(os.environ.get('CONDA_PREFIX', ''), 'ssl', 'cacert.pem')):
        if candidate and os.path.isfile(candidate):
            return ssl.create_default_context(cafile=candidate)
    return ssl.create_default_context()


def fetch(artifacts, cache):
    downloads = cache / 'downloads'
    downloads.mkdir(parents=True, exist_ok=True)
    result = {}
    for item in artifacts:
        name = Path(item['url']).name
        dest = downloads / name
        if not dest.is_file() or dest.stat().st_size != item['size'] or \
                hashlib.sha256(dest.read_bytes()).hexdigest() != item['sha256']:
            print('fetch', name, flush=True)
            request = urllib.request.Request(item['url'], headers={'User-Agent': 'AgentProof'})
            with urllib.request.urlopen(request, timeout=300, context=trust()) as response:
                data = response.read()
            if len(data) != item['size'] or hashlib.sha256(data).hexdigest() != item['sha256']:
                raise SystemExit(f'agentproof-vm-image: checksum mismatch for {item["url"]}')
            dest.write_bytes(data)
        result[name] = dest
    return result


def unpack(archive, dest):
    dest.mkdir(parents=True, exist_ok=True)
    subprocess.run(['tar', 'xzf', str(archive), '-C', str(dest), '--no-same-owner',
                    '--exclude=.SIGN.*', '--exclude=.PKGINFO', '--exclude=.pre-install',
                    '--exclude=.post-install'], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def complete(archives, rootfs):
    """Every library a package asks for must be in the image: a missing one breaks its programs only when they run."""
    for archive in archives:
        info = subprocess.run(['tar', 'xzOf', str(archive), '.PKGINFO'], check=True, capture_output=True, text=True)
        for line in info.stdout.splitlines():
            name = line.removeprefix('depend = so:')
            if name != line and not any((rootfs / folder / name).exists() for folder in ('lib', 'usr/lib')):
                raise SystemExit(f'agentproof-vm-image: {archive.name} needs {name}; add its package to image.lock.json')


def run(command, env=None):
    subprocess.run(command, check=True, env=env)


def cpio(name, st, data):
    link = data if stat.S_ISLNK(st.st_mode) else b''
    size = len(link) if stat.S_ISLNK(st.st_mode) else len(data)
    fields = (0, st.st_mode & 0xffffffff, 0, 0, 1, 0, size, 0, 0, 0, 0, len(name) + 1, 0)
    head = b'070701' + ''.join('%08X' % value for value in fields).encode() + name.encode() + b'\0'
    head += b'\0' * ((-len(head)) % 4)
    return head + data + b'\0' * ((-len(data)) % 4)


def pack(rootfs, dest):
    paths = []
    for root, dirs, files in os.walk(rootfs):
        dirs.sort()
        files.sort()
        rel = os.path.relpath(root, rootfs)
        if rel != '.':
            paths.append((rel, root))
        for name in files:
            paths.append((os.path.join(rel, name) if rel != '.' else name, os.path.join(root, name)))
    with open(dest, 'wb') as raw:
        with gzip.GzipFile(filename='', mode='wb', fileobj=raw, mtime=0, compresslevel=6) as stream:
            for name, path in paths:
                st = os.lstat(path)
                if stat.S_ISLNK(st.st_mode):
                    stream.write(cpio(name, st, os.readlink(path).encode()))
                elif stat.S_ISDIR(st.st_mode):
                    stream.write(cpio(name, st, b''))
                elif stat.S_ISREG(st.st_mode):
                    stream.write(cpio(name, st, open(path, 'rb').read()))
            trailer = 'TRAILER!!!'
            head = b'070701' + ''.join('%08X' % value for value in (0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, len(trailer) + 1, 0)).encode()
            head += trailer.encode() + b'\0'
            head += b'\0' * ((-len(head)) % 4)
            stream.write(head)


def build(output, cache, clang, clangxx, lld):
    work = cache / 'work'
    shutil.rmtree(work, ignore_errors=True)
    work.mkdir(parents=True)
    artifacts = fetch([LOCK['minirootfs'], LOCK['omp'], *LOCK['runtime'], *LOCK['build'], *LOCK['kernel']], cache)
    rootfs, sysroot, kv = work / 'rootfs', work / 'sysroot', work / 'kernel'
    unpack(artifacts[Path(LOCK['minirootfs']['url']).name], rootfs)
    runtime = [artifacts[f"{item['name']}-{item['version']}.apk"] for item in LOCK['runtime']]
    for archive in runtime:
        unpack(archive, rootfs)
    complete(runtime, rootfs)
    shutil.copytree(rootfs, sysroot, symlinks=True)
    for item in LOCK['build']:
        unpack(artifacts[f"{item['name']}-{item['version']}.apk"], sysroot)
    unpack(artifacts[f"{LOCK['kernel'][0]['name']}-{LOCK['kernel'][0]['version']}.apk"], kv)
    # clang finds ld.lld on PATH; keep the rest of the toolchain environment intact.
    env = dict(os.environ, PATH=os.path.dirname(os.path.abspath(lld)) + os.pathsep + os.environ.get('PATH', ''))
    target = ['--target=x86_64-alpine-linux-musl', '--sysroot=' + str(sysroot), '-fuse-ld=lld']
    output.mkdir(parents=True, exist_ok=True)
    init = output / 'init'
    guard = output / 'guard'
    run([clang, *target, '-static', '-O2', '-o', str(init),
         str(ROOT / 'endpoint/platform/linux/vm/init.c')], env)
    run([clangxx, *target, '-D_GNU_SOURCE', '-static', '-O2', '-std=c++20', '-o', str(guard),
         str(ROOT / 'endpoint/platform/linux/guard.cpp'), '-lseccomp'], env)
    shutil.copy(init, rootfs / 'init')
    os.chmod(rootfs / 'init', 0o755)
    init.unlink()
    kernel = next((kv / 'boot').glob('vmlinuz*'), None)
    if kernel is None:
        raise SystemExit('agentproof-vm-image: no kernel image in the linux-virt package')
    shutil.copy(kernel, output / 'vmlinuz')
    kernel_tree = next(kv.glob('lib/modules/*/kernel'))
    (rootfs / 'modules').mkdir(exist_ok=True)
    # virtiofs for the shared boot and tool directories; vsock carries the interception filesystem
    # session to the host without a serial port.
    for index, (folder, name) in enumerate((
            ('fs/fuse', 'fuse'), ('fs/fuse', 'virtiofs'),
            ('net/vmw_vsock', 'vsock'), ('net/vmw_vsock', 'vmw_vsock_virtio_transport_common'),
            ('net/vmw_vsock', 'vmw_vsock_virtio_transport'))):
        data = gzip.decompress((kernel_tree / folder / f'{name}.ko.gz').read_bytes())
        (rootfs / 'modules' / f'{index}.ko').write_bytes(data)
    for directory in ('boot', 'work', 'home/agent', 'run', 'tmp'):
        (rootfs / directory).mkdir(parents=True, exist_ok=True)
    for name, link_target in LINKS.items():
        link = rootfs / name
        if link.exists() or link.is_symlink():
            link.unlink()
        link.symlink_to(link_target)
    pack(rootfs, output / 'initrd')
    shutil.copy(ROOT / 'endpoint/platform/linux/vm/guest.py', output / 'guest.py')
    shutil.copyfile(artifacts[Path(LOCK['omp']['url']).name], output / 'omp')
    os.chmod(output / 'omp', 0o755)
    shutil.rmtree(work, ignore_errors=True)


def main():
    args = sys.argv[1:]
    options = {}
    while args:
        if args[0] in ('--output', '--cache', '--clang', '--clangxx', '--lld') and len(args) >= 2:
            options[args[0][2:]] = args[1]
            args = args[2:]
        else:
            raise SystemExit(__doc__)
    if 'output' not in options:
        raise SystemExit(__doc__)
    output = Path(options['output']).resolve()
    cache = Path(options.get('cache', output.parent.parent / 'vm-image-cache')).resolve()
    cache.mkdir(parents=True, exist_ok=True)
    mark = stamp()
    stamp_file = output / '.stamp'
    if stamp_file.is_file() and stamp_file.read_text().strip() == mark and \
            all((output / name).is_file() for name in ('vmlinuz', 'initrd', 'guard', 'guest.py', 'omp')):
        return
    clang = options.get('clang') or find('clang', 'clang', 'clang-19')
    clangxx = options.get('clangxx') or find('clangxx', 'clang++', 'clang++-19')
    lld = options.get('lld') or find('lld', 'ld.lld', 'lld')
    started = time.monotonic()
    build(output, cache, clang, clangxx, lld)
    stamp_file.write_text(mark + '\n')
    print(f'guest image: {output / "vmlinuz"} and {output / "initrd"} ({time.monotonic() - started:.1f}s)', flush=True)


if __name__ == '__main__':
    main()
