"""The mean of adapters of one line of training: average.py OUT ADAPTER ADAPTER..."""
from pathlib import Path
import shutil
import sys

from safetensors.torch import load_file, save_file


def main(out, *adapters):
    tensors = [load_file(Path(adapter) / 'adapter_model.safetensors') for adapter in adapters]
    if any(other.keys() != tensors[0].keys() for other in tensors):
        raise SystemExit('The adapters have different layers')
    Path(out).mkdir(parents=True)  # an earlier adapter is never overwritten
    mean = {name: sum(some[name].float() * (1 / len(tensors)) for some in tensors) for name in tensors[0]}
    save_file(mean, Path(out) / 'adapter_model.safetensors', metadata={'format': 'pt'})
    shutil.copy(Path(adapters[0]) / 'adapter_config.json', out)


if __name__ == '__main__':
    if len(sys.argv) < 4:
        raise SystemExit(__doc__)
    main(*sys.argv[1:])
