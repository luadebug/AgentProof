"""Fetch the pinned Linux Vulkan runtime and Qwen GGUF shards."""
import hashlib
import os
from pathlib import Path
import subprocess
import tarfile

ROOT = Path(os.environ.get('AGENTPROOF_QWEN_DATA') or Path(__file__).resolve().parent / 'build/inference')
MODEL = 'https://huggingface.co/Qwen/Qwen2.5-7B-Instruct-GGUF/resolve/bb5d59e06d9551d752d08b292a50eb208b07ab1f/'
RUNTIME = 'https://github.com/ggml-org/llama.cpp/releases/download/b13525/llama-b13525-bin-ubuntu-vulkan-x64.tar.gz'


def fetch(name, url, expected):
    path = ROOT / name
    source = path if path.exists() else path.with_suffix(path.suffix + '.part')
    if source != path:
        subprocess.run(['curl', '--disable', '--fail', '--location', '--proto', '=https', '--continue-at', '-',
                        '--connect-timeout', '15', '--output', source, url], check=True)
    with source.open('rb') as stream:
        if hashlib.file_digest(stream, 'sha256').hexdigest() != expected:
            raise SystemExit(f'Checksum mismatch. Inspect {source} before downloading again.')
    if source != path:
        source.rename(path)
    print(f'SHA-256 OK: {name}')
    return path


def main():
    ROOT.mkdir(parents=True, exist_ok=True)
    archive = fetch('llama-b13525.tar.gz', RUNTIME, '22f551ed6467ce81367a712d8af7192eb2ab14531d9922e8f850d10b5ab2c68c')
    if not (ROOT / 'llama-b13525/llama-server').is_file():
        with tarfile.open(archive) as tar:
            tar.extractall(ROOT, filter='data')
    for number, digest in enumerate((
        'dfce12e3862a5283ccfb88221b48480e58745165de856439950d0f22590580db',
        '539cf93f78e887edea1c04e2d7d8cdaca9d01dae9c9025bcb8accbe29df3d72a',
    ), 1):
        name = f'qwen2.5-7b-instruct-q4_k_m-{number:05}-of-00002.gguf'
        fetch(name, MODEL + name, digest)


if __name__ == '__main__':
    main()
