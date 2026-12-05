"""Use Debian's own version ordering, with a dpkg fallback for receivers."""
import subprocess
from functools import lru_cache

try:
    import apt_pkg
except ImportError:
    apt_pkg = None


@lru_cache(maxsize=1)
def backend():
    if apt_pkg is not None:
        apt_pkg.init_system()
        return "python3-apt"
    try:
        return "dpkg" if subprocess.run(
            ["/usr/bin/dpkg", "--compare-versions", "0", "eq", "0"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=3,
        ).returncode == 0 else None
    except (OSError, subprocess.SubprocessError):
        return None


@lru_cache(maxsize=16384)
def compare(left, right):
    source = backend()
    if source == "python3-apt":
        return apt_pkg.version_compare(left, right)
    if source == "dpkg":
        for operator, result in (("lt", -1), ("gt", 1)):
            tested = subprocess.run(["/usr/bin/dpkg", "--compare-versions", left, operator, right],
                                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=3)
            if tested.returncode == 0:
                return result
            if tested.returncode != 1:
                raise ValueError("debian_version_compare")
        return 0
    raise ValueError("debian_version_backend")
