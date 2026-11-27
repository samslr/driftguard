"""The only live-file I/O used by DriftGuard. Service paths are a fixed catalog."""
import hashlib
import os
import stat
import tempfile
from pathlib import Path

SAMPLES = Path(__file__).resolve().parent / "samples"
SERVICES = {"gateway": "API Gateway", "worker": "Job Worker", "cache": "Cache Service"}
FILENAMES = {key + ".json" for key in SERVICES} | {"rules.json"}
MAX_FILE = 1024 * 1024


def digest(data):
    return hashlib.sha256(data).hexdigest()


def linked(info):
    return stat.S_ISLNK(info.st_mode) or bool(
        getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT)


class ManagedFiles:
    def __init__(self, directory):
        self.root = Path(directory).absolute()
        self.root.mkdir(parents=True, exist_ok=True)
        self.check_directory()

    def check_directory(self):
        info = self.root.lstat()
        if linked(info) or not stat.S_ISDIR(info.st_mode):
            raise ValueError("Choose an ordinary managed directory, without a symbolic link or junction.")

    def path(self, filename):
        if filename not in FILENAMES:
            raise ValueError("Unknown managed file.")
        self.check_directory()
        path = self.root / filename
        try:
            info = path.lstat()
        except FileNotFoundError:
            return path
        if linked(info) or not stat.S_ISREG(info.st_mode) or info.st_nlink > 1:
            raise ValueError(f"{filename} must be a regular file inside the managed folder.")
        return path

    def read(self, filename):
        path = self.path(filename)
        with path.open("rb") as stream:
            data = stream.read(MAX_FILE + 1)
        if len(data) > MAX_FILE:
            raise ValueError(f"{filename} exceeds the 1 MiB configuration limit.")
        return data

    def seed(self, filename, data):
        path = self.path(filename)
        try:
            with path.open("xb") as stream:
                stream.write(data)
                stream.flush()
                os.fsync(stream.fileno())
        except FileExistsError:
            pass

    def replace(self, filename, data, check):
        """Flush a sibling temp file, recheck the source and atomically rename."""
        path = self.path(filename)
        if len(data) > MAX_FILE:
            raise ValueError("The proposed JSON exceeds 1 MiB.")
        stream = tempfile.NamedTemporaryFile(dir=self.root, prefix=".driftguard-",
                                             suffix=".tmp", delete=False)
        temp = Path(stream.name)
        try:
            with stream:
                stream.write(data)
                stream.flush()
                os.fsync(stream.fileno())
            check()
            os.replace(temp, path)
        finally:
            temp.unlink(missing_ok=True)
