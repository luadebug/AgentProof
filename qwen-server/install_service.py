"""Install a user unit without starting or enabling it."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile

NAME = 'agentproof-qwen.service'


def unit(python, script):
    def quote(path):
        text = str(path)
        if any(ord(c) < 32 for c in text):
            raise ValueError('Control character in service path.')
        return '"' + text.replace('\\', '\\\\').replace('"', '\\"').replace('%', '%%') + '"'

    # ':' disables systemd environment substitution inside the absolute paths.
    return f'''[Unit]
Description=AgentProof guarded Qwen origin
StartLimitIntervalSec=600
StartLimitBurst=3

[Service]
Type=notify
ExecStart=:{quote(python)} -E -s -u {quote(script)}
# Exit 3 is a latched safety stop; SIGKILL is the telemetry watchdog. Neither restarts.
Restart=on-failure
RestartSec=30
RestartPreventExitStatus=3 SIGKILL
KillMode=control-group
TimeoutStartSec=20
TimeoutStopSec=5
WatchdogSec=5
WatchdogSignal=SIGKILL
NoNewPrivileges=yes
LockPersonality=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
RestrictNamespaces=yes
SystemCallArchitectures=native
LimitCORE=0
UMask=0077
'''


def main():
    config = Path(os.environ.get('XDG_CONFIG_HOME') or Path.home() / '.config') / 'systemd/user'
    if sys.argv[1:2] == ['--dir']:
        config = Path(sys.argv[2])
    config.mkdir(parents=True, exist_ok=True)
    service = config / NAME
    contents = unit(sys.executable, Path(__file__).resolve().with_name('server.py'))
    with tempfile.NamedTemporaryFile('w', dir=config, delete_on_close=False) as temp:
        temp.write(contents)
        temp.close()
        os.replace(temp.name, service)
    if len(sys.argv) == 1:
        subprocess.run(['systemctl', '--user', 'daemon-reload'], check=True)
    print(f'Installed {service} (not enabled, not started).\nNext steps:\n'
          f'  systemctl --user start {NAME}\n  journalctl --user -u {NAME} -f\n'
          f'  systemctl --user enable {NAME}   # optional, only after a supervised first run')


if __name__ == '__main__':
    main()
