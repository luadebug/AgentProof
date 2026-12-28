"""Single RTX 3090 worker. The monitor stays running even with the model unloaded."""
import asyncio
from collections import deque
from dataclasses import dataclass
from datetime import datetime
import math
import os
from pathlib import Path
import socket
import subprocess
import time

from fetch_qwen import ROOT

FIELDS = 'power.draw.average,power.draw.instant,enforced.power.limit,temperature.gpu'
# Watts. The board itself holds its average at the limit; clocks are left to it.
POWER_LIMIT = 200
AVERAGE_TRIP = 220
# Spikes of 250 W were measured under a 200 W limit.
INSTANT_TRIP = 280
# Above the desktop's idle draw, below any sustained load.
START_POWER = 150
# Celsius. 83 is NVIDIA's target for the RTX 3090; the sustained 200 W load was measured at 74.
GPU_TRIP = 83
START_GPU = 75
# These Xeons report 79 as high and 99 as critical; other programs alone bring them to 75.
CPU_TRIP = 85
STALE = 2
BURST = 300
IDLE = 60
COOLDOWN = 60
PER_MINUTE = 12


@dataclass(frozen=True)
class Profile:
    alias: str
    server: Path
    models: tuple
    tokens: int
    options: tuple
    # MiB of GPU memory that must be free before a start.
    memory: int
    # Stop strings added to every request with tools.
    stops: tuple = ()
    # Load at start and stay loaded: no idle unload, burst or rate limit, and a second request waits.
    resident: bool = False


# 20 layers and no operation offload keep the load light beside a desktop.
OFFICE = Profile(
    alias='qwen2.5-7b', server=ROOT / 'llama-b13525/llama-server',
    models=tuple(ROOT / f'qwen2.5-7b-instruct-q4_k_m-{n:05}-of-00002.gguf' for n in (1, 2)), tokens=256, memory=4096,
    # Qwen2.5 separates repeated calls with a newline. Stop before the next opening tag,
    # preserving the first call's closing tag.
    stops=('\n<tool_call>',),
    options=('--device', 'Vulkan0', '--gpu-layers', '20', '--no-op-offload', '--no-warmup', '--ctx-size', '4096',
             '--batch-size', '128', '--ubatch-size', '32', '--cache-ram', '0', '--no-cache-idle-slots'))

# The broker drops template options, so thinking is switched off here: it would eat the token limit.
RESIDENT = ('--jinja', '--reasoning', 'off', '--gpu-layers', '999', '--ctx-size', '32768', '--batch-size', '512',
            '--ubatch-size', '256', '--cache-type-k', 'q8_0', '--cache-type-v', 'q8_0', '--cache-ram', '2048',
            '--ctx-checkpoints', '8')
LLAMA = Path.home() / '.local/lib/llama.cpp/llama-server'
DEMO = Profile(
    alias='qwen3.8-27b', server=LLAMA, models=(Path.home() / '.local/share/pi-qwen3.8-27b.gguf',), tokens=2048,
    memory=15500, resident=True,
    options=(*RESIDENT, '--spec-type', 'draft-mtp', '--spec-draft-n-max', '2', '--spec-draft-type-k', 'q8_0',
             '--spec-draft-type-v', 'q8_0'))
# A mixture of experts without the draft layer: less work per token.
FAST = Profile(
    alias='qwen3.5-35b', server=LLAMA, models=(Path.home() / '.cache/ap-work/train/gguf/qwen35moe.gguf',), tokens=2048,
    memory=14000, resident=True, options=RESIDENT)
PROFILES = {'office': OFFICE, 'demo': DEMO, 'demo-fast': FAST}


class SafetyStop(RuntimeError):
    pass


def check(line, temperatures):
    """Trip on any reading outside the running limits. Return the sample time and whether a load may start:
    the stricter start limits keep the model from loading beside another GPU workload."""
    try:
        stamp, fields = line.decode('ascii').split(',', 1)
        sampled = datetime.strptime(stamp, '%Y/%m/%d %H:%M:%S.%f').timestamp()
        values = list(map(float, fields.split(',')))
        average, instant, limit, gpu = values
        cpu = max(int(path.read_text()) for path in temperatures) / 1000
    except (ValueError, OSError, OverflowError) as error:
        raise SafetyStop('Invalid GPU or CPU telemetry.') from error
    if abs(time.time() - sampled) >= STALE:
        raise SafetyStop('Stale GPU telemetry.')
    if (not all(map(math.isfinite, values)) or not 0 < limit <= POWER_LIMIT or average > AVERAGE_TRIP
            or instant > INSTANT_TRIP or gpu >= GPU_TRIP or cpu >= CPU_TRIP):
        raise SafetyStop(f'Power or temperature guard tripped. {FIELDS}: {values}; CPU: {cpu} C')
    return sampled, average < START_POWER and gpu < START_GPU


def preflight(profile):
    """Return the CPU temperature sensors. Whatever the operator can put right exits without the latch."""
    missing = [str(path) for path in (profile.server, *profile.models) if not path.is_file()]
    if missing:
        raise SystemExit(f'Missing: {", ".join(missing)}. The office profile gets its files from pixi run fetch.')
    devices = subprocess.check_output(['/usr/bin/nvidia-smi', '--query-gpu=name,enforced.power.limit,memory.free',
                                       '--format=csv,noheader,nounits'], text=True, timeout=5).splitlines()
    if len(devices) != 1 or not devices[0].startswith('NVIDIA GeForce RTX 3090, '):
        raise SafetyStop('This profile requires a single RTX 3090.')
    limit, free = map(float, devices[0].split(',')[1:])
    if limit > POWER_LIMIT:
        raise SystemExit(f'The GPU power limit is {limit:.0f} W. Run: sudo nvidia-smi -pl {POWER_LIMIT}')
    if free < profile.memory:
        raise SystemExit(f'{profile.alias} needs {profile.memory} MiB of GPU memory and {free:.0f} MiB are free. '
                         'Stop the other GPU program first.')
    temperatures = [p.with_name(p.name.replace('_label', '_input'))
                    for p in Path('/sys/class/hwmon').glob('hwmon*/temp*_label')
                    if p.read_text().startswith('Package id')]
    if not temperatures:
        raise SafetyStop('CPU package temperatures unavailable.')
    return temperatures


def launch(profile, path):
    command = ['/usr/bin/setpriv', '--pdeathsig', 'KILL', profile.server, '--model', profile.models[0],
               '--alias', profile.alias, *profile.options, '--fit', 'off', '--flash-attn', 'on', '--threads', '4',
               '--threads-batch', '4', '--threads-http', '2', '--poll', '0', '--poll-batch', '0', '--parallel', '1',
               '--predict', str(profile.tokens), '--temp', '0', '--seed', '42', '--no-webui', '--host', path,
               '--verbosity', '4', '--cors-origins', 'localhost']
    # Inherited LLAMA_ARG_* values must not change the listener or workload.
    env = {'HOME': os.environ['HOME'], 'PATH': '/usr/bin:/bin', 'LANG': 'C.UTF-8',
           'LD_LIBRARY_PATH': str(profile.server.parent), 'OMP_NUM_THREADS': '2', 'OPENBLAS_NUM_THREADS': '1'}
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
    def __init__(self, path, profile=OFFICE, start=launch):
        self.path = path
        self.profile = profile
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
        resident = self.profile.resident
        if (self.failed or self.busy or (len(self.starts) >= PER_MINUTE and not resident) or self.samples < 4
                or now - self.last_sample >= STALE or (self.process is None and not self.cool)):
            return False
        # A disconnect must not buy a fresh five minutes by forcing a reload.
        if self.process is None and (not self.deadline or now - self.stopped >= COOLDOWN):
            self.deadline = math.inf if resident else now + BURST
        if now >= self.deadline:
            return False
        if self.process is None:
            try:
                self.process = self.start(self.profile, self.path)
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
            # A resident worker drops the generation when its connection closes.
            if self.failed or not self.profile.resident:
                self.unload()

    def unload(self):
        if self.process is not None:
            self.process.kill()
            # The driver may need several seconds to let a killed worker go, above all after the computer slept.
            self.process.wait(timeout=30)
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
        if now >= self.deadline or (
                not self.busy and not self.profile.resident and now - self.idle_since >= IDLE):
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
