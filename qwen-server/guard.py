"""Single RTX 3090 worker. The monitor stays running even with the model unloaded."""
import asyncio
from collections import deque
from datetime import datetime
import math
import os
from pathlib import Path
import socket
import subprocess
import time

from fetch_qwen import ROOT

SERVER = ROOT / 'llama-b13525/llama-server'
MODEL = ROOT / 'qwen2.5-7b-instruct-q4_k_m-00001-of-00002.gguf'
ALIAS = 'qwen2.5-7b'
FIELDS = 'power.draw.average,power.draw.instant,enforced.power.limit,temperature.gpu,clocks.gr,clocks.mem'
STALE = 2
TOKENS = 256
BURST = 300
IDLE = 60
COOLDOWN = 60
PER_MINUTE = 12


class SafetyStop(RuntimeError):
    pass


def check(line, temperatures):
    """Trip on any reading outside the running limits. Return the sample time and whether a load may start:
    the stricter start limits keep the model from loading beside another GPU workload."""
    try:
        stamp, fields = line.decode('ascii').split(',', 1)
        sampled = datetime.strptime(stamp, '%Y/%m/%d %H:%M:%S.%f').timestamp()
        values = list(map(float, fields.split(',')))
        average, instant, limit, gpu, core, memory = values
        cpu = max(int(path.read_text()) for path in temperatures) / 1000
    except (ValueError, OSError, OverflowError) as error:
        raise SafetyStop('Invalid GPU or CPU telemetry.') from error
    if abs(time.time() - sampled) >= STALE:
        raise SafetyStop('Stale GPU telemetry.')
    if (not all(map(math.isfinite, values)) or not 0 < limit <= 100 or core > 600 or memory > 5001
            or average > 113 or instant > 135 or gpu >= 73 or cpu >= 76):
        raise SafetyStop(f'Power or temperature guard tripped. {FIELDS}: {values}; CPU: {cpu} C')
    return sampled, average < 106 and gpu < 68


def preflight():
    if not (os.access(SERVER, os.X_OK) and MODEL.is_file()
            and MODEL.with_name(MODEL.name.replace('00001', '00002')).is_file()):
        raise SafetyStop('Run pixi run fetch first.')
    devices = subprocess.check_output(['/usr/bin/nvidia-smi', '--query-gpu=name', '--format=csv,noheader'],
                                      text=True, timeout=5).splitlines()
    if devices != ['NVIDIA GeForce RTX 3090']:
        raise SafetyStop('This profile requires a single RTX 3090.')
    temperatures = [p.with_name(p.name.replace('_label', '_input'))
                    for p in Path('/sys/class/hwmon').glob('hwmon*/temp*_label')
                    if p.read_text().startswith('Package id')]
    if not temperatures:
        raise SafetyStop('CPU package temperatures unavailable.')
    return temperatures


def launch(path):
    # Full offload trips the power guard while processing omp's tool descriptions.
    command = ['/usr/bin/setpriv', '--pdeathsig', 'KILL', SERVER, '--model', MODEL, '--alias', ALIAS,
               '--device', 'Vulkan0', '--gpu-layers', '20', '--no-op-offload', '--fit', 'off',
               '--flash-attn', 'on', '--no-warmup', '--threads', '4', '--threads-batch', '4',
               '--threads-http', '2', '--poll', '0', '--poll-batch', '0', '--parallel', '1',
               '--ctx-size', '4096', '--batch-size', '128', '--ubatch-size', '32', '--predict', str(TOKENS),
               '--cache-ram', '0', '--temp', '0', '--seed', '42', '--no-webui', '--host', path,
               '--verbosity', '4', '--cors-origins', 'localhost', '--no-cache-idle-slots']
    # Inherited LLAMA_ARG_* values must not change the listener or workload.
    env = {'HOME': os.environ['HOME'], 'PATH': '/usr/bin:/bin', 'LANG': 'C.UTF-8',
           'LD_LIBRARY_PATH': str(SERVER.parent), 'OMP_NUM_THREADS': '2', 'OPENBLAS_NUM_THREADS': '1'}
    return subprocess.Popen(command, env=env, stdin=subprocess.DEVNULL,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def notify(message):
    if address := os.getenv('NOTIFY_SOCKET'):
        if address.startswith('@'):
            address = '\0' + address[1:]
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as sock:
            sock.setblocking(False)
            sock.sendto(message, address)


class Guard:
    def __init__(self, path, start=launch):
        self.path = path
        self.start = start
        self.process = None
        self.busy = False
        self.starts = deque()
        self.last_sample = 0
        self.samples = 0
        self.cool = False
        self.idle_since = 0
        self.deadline = 0
        self.stopped = 0
        self.failed = False

    def acquire(self):
        now = time.monotonic()
        while self.starts and now - self.starts[0] >= 60:
            self.starts.popleft()
        if (self.failed or self.busy or len(self.starts) >= PER_MINUTE or self.samples < 4
                or now - self.last_sample >= STALE or (self.process is None and not self.cool)):
            return False
        # A disconnect must not buy a fresh five minutes by forcing a reload.
        if self.process is None and (not self.deadline or now - self.stopped >= COOLDOWN):
            self.deadline = now + BURST
        if now >= self.deadline:
            return False
        if self.process is None:
            try:
                self.process = self.start(self.path)
            except OSError:
                self.failed = True
                return False
        self.starts.append(now)
        self.busy = True
        return True

    def release(self, completed):
        self.busy = False
        self.idle_since = time.monotonic()
        if not completed:
            if self.process is not None and self.process.poll() is not None:
                self.failed = True
            self.unload()

    def unload(self):
        if self.process is not None:
            self.process.kill()
            self.process.wait(timeout=2)
            self.process = None
            self.path.unlink(missing_ok=True)
            self.samples = 0
            self.stopped = time.monotonic()

    def tick(self):
        now = time.monotonic()
        self.last_sample = now
        self.samples += 1
        if self.failed or (self.process is not None and self.process.poll() is not None):
            raise SafetyStop('Model worker failed to start or exited unexpectedly.')
        if now >= self.deadline or (not self.busy and now - self.idle_since >= IDLE):
            self.unload()

    async def monitor(self, stream, temperatures, ready):
        previous = 0
        try:
            while True:
                async with asyncio.timeout(STALE):
                    line = await stream.readline()
                    if not line:
                        raise SafetyStop('GPU telemetry stopped.')
                    sampled, self.cool = await asyncio.to_thread(check, line, temperatures)
                if sampled <= previous or (previous and sampled - previous >= STALE):
                    raise SafetyStop('GPU telemetry stalled.')
                previous = sampled
                self.tick()
                if self.samples >= 4:
                    ready.set()
                notify(b'WATCHDOG=1')
        except TimeoutError as error:
            raise SafetyStop('No live GPU or CPU telemetry.') from error
        finally:
            self.failed = True
            self.unload()
