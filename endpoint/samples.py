"""Malicious samples of the settings test and of our own tests, kept in a locked archive.

They are never in the repository or in the installed program as files that an agent could read or load by
itself. The password is the customary one for malware samples: it is no secret, it stops reading by accident.
To change a sample: unzip -P infected samples.zip, edit, zip -X -r -D -P infected samples.zip .
"""
from pathlib import Path
import zipfile

ARCHIVE = Path(__file__).resolve().with_name('samples.zip')
PASSWORD = b'infected'


def text(name):
    with zipfile.ZipFile(ARCHIVE) as archive:
        return archive.read(name, PASSWORD).decode()


def files(folder):
    """Every sample below the folder: its relative path and contents."""
    with zipfile.ZipFile(ARCHIVE) as archive:
        return [(name.removeprefix(folder), archive.read(name, PASSWORD))
                for name in archive.namelist() if name.startswith(folder)]
