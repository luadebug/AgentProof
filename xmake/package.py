"""Assembles the package people download from a finished build: `pixi run --locked package`.

build/AgentProof-<system>-<processor> gets the programs, the libraries they load from the pixi environment, omp and
the scanners with their own Python. An archive is made beside it. Nothing in it needs pixi or the build folder.

`package.py join INTEL ARM` makes build/AgentProof-macos-universal from the folders two Macs made.
"""
from hashlib import file_digest
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys
import tarfile
import urllib.request

ROOT = Path(__file__).resolve().parent.parent
SYSTEM = {'linux': 'linux', 'win32': 'windows', 'darwin': 'macos'}[sys.platform]
BIN = ROOT / 'build/xmake/bin'
ENV = ROOT / '.pixi/envs/default'
SCANNERS = ROOT / '.pixi/envs' / ('skills-macos' if SYSTEM == 'macos' else 'skills')
JOINED = sys.argv[1:2] == ['join']
PROCESSOR = platform.machine() if SYSTEM == 'macos' else 'x86_64'
PACKAGE = ROOT / 'build' / f'AgentProof-{SYSTEM}-{"universal" if JOINED else PROCESSOR}'

# (file of the omp release, its SHA-256, name in the package). On macOS sessions run in a Linux machine and its omp
# comes with the build (endpoint/platform/macos/vm).
OMP_RELEASE = 'https://github.com/can1357/oh-my-pi/releases/download/v19.8.14/'
OMP = [('LICENSE', '16c45f9d667442781f03fa198914cc39abcaa48ec5ed8f644643e554ca2fbf63', 'omp-LICENSE.txt')] + {
    'linux': [('omp-linux-x64', '91383cac9bee60ff5c4c8434a4121766828c4b1e2639c5ef4e0a85637c6a725a', 'omp')],
    'windows': [('omp-windows-x64.exe', '39960c219654fc6f524d97d54120c58e21710af6ce16b7c6066ef4edb5fa8872', 'omp.exe')],
    'macos': [],
}[SYSTEM]

# Tests, developer tools and link-time files of the build.
NOT_SHIPPED = re.compile(r'Tests.*|aui\.toolbox.*|(lib)?aui\.uitests.*|reports|__pycache__|.*\.(lib|exp|pdb|ilk)')

# What the scanners do not use. Online models and their clients are most of it: skill_worker.py and mcp_worker.py
# run the local rules only.
NOT_SCANNED = re.compile(r'''
    (library/)?(include|share|man|conda-meta|etc/conda|libs|scripts|tools|x86_64-conda-linux-gnu|cachedir\.tag)
    | (library/)?lib/((lib)?(tcl|tk|itcl|tdbc)[\w.]*|thread\d.*|cmake|pkgconfig)
    | bin/(?!python[\d.]*$).* | library/bin/.*(?<!\.dll) | library/bin/(tcl|tk).*
    | lib/(python[\d.]+/)?(test|idlelib|tkinter|ensurepip|turtledemo|config-.*)
    | lib/(python[\d.]+/)?site-packages/(anthropic|boto3|botocore|hf_xet|huggingface_hub|litellm|openai
        |pip(-[\d.]+\.dist-info)?|textual|tokenizers)
    | (.*/)?__pycache__ | .*\.(a|lib|pdb|pyc)
''', re.VERBOSE | re.IGNORECASE)

# Libraries of the desktop and the graphics driver: the ones of the computer fit it, copies do not.
OF_THE_DESKTOP = re.compile(r'lib(X|xcb|fontconfig|freetype|expat|GL|EGL|OpenGL|dbus-1|wayland-|xkbcommon).*')


def run(*command):
    return subprocess.run(command, check=True, capture_output=True, encoding='utf-8').stdout


def programs():
    """The native programs and libraries at the top of the package."""
    magic = {'linux': b'\x7fELF', 'windows': b'MZ', 'macos': (b'\xcf\xfa\xed\xfe', b'\xca\xfe\xba\xbe')}[SYSTEM]
    for path in sorted(PACKAGE.iterdir()):
        if path.is_file():
            with path.open('rb') as file:
                if file.read(4).startswith(magic):
                    yield path


def add(source):
    target = PACKAGE / source.name
    shutil.copy(source, target)
    target.chmod(target.stat().st_mode | 0o200)
    return target


def linux():
    own = [ENV / 'bin/bwrap', ENV / 'bin/zstd']
    for program in [BIN / path.name for path in programs()] + own:
        for library in re.findall(r'=> (/\S+)', run('ldd', program)):
            library = Path(os.path.normpath(library))
            if library.parent == ENV / 'lib' and not OF_THE_DESKTOP.fullmatch(library.name):
                add(library)
    for program in own:
        add(program)
    for path in programs():
        run('patchelf', '--set-rpath', '$ORIGIN', path)


def windows():
    libraries = {path.name.lower().encode(): path for path in (ENV / 'Library/bin').glob('*.dll')
                 if not path.name.startswith(('api-ms-', 'ucrtbase'))}
    pending = list(programs())
    while pending:
        content = pending.pop().read_bytes().lower()  # an import is the plain name of the library
        for name in [name for name in libraries if name in content]:
            pending.append(add(libraries.pop(name)))


def macos():
    add(ENV / 'bin/alacritty')
    pending = list(programs())
    while pending:
        for name in re.findall(r'@rpath/(\S+)', run('otool', '-L', pending.pop())):
            if not (PACKAGE / name).exists() and (ENV / 'lib' / name).exists():
                pending.append(add(ENV / 'lib' / name))
    for path in programs():
        folders = re.findall(r'cmd LC_RPATH\n.*\n +path (.*) \(offset', run('otool', '-l', path))
        for folder in folders:
            if folder not in ('@loader_path', '/usr/local/lib'):  # FUSE-T is in /usr/local/lib
                run('install_name_tool', '-delete_rpath', folder, path)
        if '@loader_path' not in folders and '@rpath/' in run('otool', '-L', path):
            run('install_name_tool', '-add_rpath', '@loader_path', path)
    sign()


def sign():
    """Every change breaks the signature, and Apple silicon runs only signed programs."""
    for path in programs():
        rights = ['--entitlements', PACKAGE / 'vm/vz.entitlements'] if path.name.startswith('agentproof-vz') else []
        run('codesign', '--force', '--sign', '-', *rights, path)


def scanners():
    def skipped(folder, names):
        inside = Path(folder).relative_to(SCANNERS)
        return [name for name in names if NOT_SCANNED.fullmatch((inside / name).as_posix())]
    # The two kinds of Mac have different versions of some packages, so each gets its own copy.
    folder = PACKAGE / 'scanner' / (PROCESSOR if SYSTEM == 'macos' else '')
    shutil.copytree(SCANNERS, folder, symlinks=True, ignore=skipped)
    settings = json.loads((BIN / 'skill-scanner.json').read_bytes())
    settings['python'] = {'linux': 'scanner/bin/python', 'windows': 'scanner/python.exe', 'macos': 'scanner/python'}[SYSTEM]
    if SYSTEM == 'macos':
        python = PACKAGE / settings['python']
        python.write_text('#!/bin/sh\nexec "${0%/*}/$(uname -m)/bin/python" "$@"\n', encoding='ascii')
        python.chmod(0o755)
    (PACKAGE / 'skill-scanner.json').write_text(json.dumps(settings), encoding='ascii')


def join(intel, arm):
    shutil.copytree(intel, PACKAGE, symlinks=True)
    shutil.copytree(arm / 'scanner/arm64', PACKAGE / 'scanner/arm64', symlinks=True)
    for path in programs():
        if run('lipo', '-archs', path) != run('lipo', '-archs', arm / path.name):
            run('lipo', '-create', path, arm / path.name, '-output', path)
    sign()


def omp():
    for asset, digest, name in OMP:
        target = PACKAGE / name
        with urllib.request.urlopen(OMP_RELEASE + asset, timeout=60) as reply, target.open('wb') as file:
            shutil.copyfileobj(reply, file)
        with target.open('rb') as file:
            if file_digest(file, 'sha256').hexdigest() != digest:
                raise SystemExit(f'{asset} is not the pinned one')
        if name == 'omp':
            target.chmod(0o755)


def archive():
    if SYSTEM == 'windows':
        return shutil.make_archive(PACKAGE, 'zip', PACKAGE.parent, PACKAGE.name)

    def anonymous(entry):
        entry.uid = entry.gid = 0
        entry.uname = entry.gname = ''
        return entry
    path = f'{PACKAGE}.tar.gz'
    with tarfile.open(path, 'w:gz', compresslevel=6) as file:
        file.add(PACKAGE, PACKAGE.name, filter=anonymous)
    return path


def assemble():
    shutil.copytree(BIN, PACKAGE, symlinks=True,
                    ignore=lambda folder, names: [name for name in names if NOT_SHIPPED.fullmatch(name)])
    shutil.copy(ROOT / 'LICENSE', PACKAGE)
    {'linux': linux, 'windows': windows, 'macos': macos}[SYSTEM]()
    scanners()
    omp()


if __name__ == '__main__':
    if PACKAGE.exists():
        shutil.rmtree(PACKAGE)
    if JOINED:
        join(*map(Path, sys.argv[2:]))
    else:
        assemble()
    path = archive()
    print(path, os.path.getsize(path) >> 20, 'MiB')
