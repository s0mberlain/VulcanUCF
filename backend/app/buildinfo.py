"""Which version of the app is running, and how version numbers compare.

A release image gets its version, commit and build time as build arguments (Dockerfile, CI,
scripts/build.sh): APP_VERSION is `git describe` output such as `v1.2.0` (a tagged release) or
`v1.2.0-3-ge0e6d16` (3 commits after v1.2.0). When the variables are missing, as when the app
runs from a source checkout, `git describe` is asked directly; without git the version falls back
to `app.__version__` and the commit is unknown.
"""

import os
import re
import subprocess
from dataclasses import asdict, dataclass
from functools import lru_cache
from pathlib import Path

from app import __version__

# v1.2.0, V1.2.0, 1.2.0-rc1, optionally followed by describe's -<n>-g<hash>
_DESCRIBE = re.compile(
    r"^[vV]?(?P<base>\d+\.\d+\.\d+(?:-[0-9A-Za-z.]+?)?)"
    r"(?:-(?P<ahead>\d+)-g(?P<hash>[0-9a-f]{4,40}))?$"
)
_SEMVER = re.compile(r"^[vV]?(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?$")


@dataclass(frozen=True)
class BuildInfo:
    # what the app shows, without a leading v: "1.2.0" or "1.2.0-3-ge0e6d16"
    version: str
    # the release this build is based on: "1.2.0" (None when unknown)
    release: str | None
    # full or short commit hash, "" when unknown
    commit: str
    # ISO time the image was built, "" when unknown
    build_time: str
    # release = exactly a tagged release; development = commits after it or local changes;
    # unknown = no version information was given at build time and git was not available
    kind: str

    def as_dict(self) -> dict:
        return asdict(self)


def parse_semver(text: str) -> tuple[int, int, int, tuple] | None:
    """`v1.2.3` -> a key that sorts like semver (a pre-release sorts before its release)."""
    m = _SEMVER.match(text.strip())
    if not m:
        return None
    pre = m.group(4)
    # (1,) after (0, ...): a version without a pre-release tag is newer than one with it
    pre_key: tuple = (
        (1,) if not pre else (0, *((0, int(p)) if p.isdigit() else (1, p) for p in pre.split(".")))
    )
    return int(m.group(1)), int(m.group(2)), int(m.group(3)), pre_key


def is_newer(candidate: str, current: str | None) -> bool:
    a, b = parse_semver(candidate), parse_semver(current or "")
    if a is None:
        return False
    return b is None or a > b


def from_describe(describe: str, commit: str = "", build_time: str = "") -> BuildInfo:
    d = describe.strip()
    # without the suffix first, or "-dirty" would be read as a pre-release name
    dirty = d.endswith("-dirty")
    m = _DESCRIBE.match(d.removesuffix("-dirty"))
    if not m:
        # no tag reachable: describe --always gives only a hash
        if re.fullmatch(r"[0-9a-f]{4,40}(-dirty)?", d):
            return BuildInfo(d, None, commit or d.removesuffix("-dirty"), build_time, "development")
        return BuildInfo(d or __version__, None, commit, build_time, "unknown")
    base = m.group("base")
    ahead = int(m.group("ahead") or 0)
    dev = ahead > 0 or dirty
    version = d[1:] if d[:1] in "vV" else d
    return BuildInfo(
        version,
        base,
        commit or (m.group("hash") or ""),
        build_time,
        "development" if dev else "release",
    )


def _git(*args: str) -> str:
    here = Path(__file__).resolve().parent
    out = subprocess.run(
        ["git", *args], cwd=here, capture_output=True, text=True, timeout=5, check=True
    )
    return out.stdout.strip()


@lru_cache
def current() -> BuildInfo:
    env_version = os.environ.get("APP_VERSION", "").strip()
    commit = os.environ.get("GIT_COMMIT", "").strip()
    built = os.environ.get("BUILD_TIME", "").strip()
    if env_version:
        return from_describe(env_version, commit, built)
    try:
        describe = _git("describe", "--tags", "--match", "[vV][0-9]*", "--always", "--dirty")
        commit = commit or _git("rev-parse", "HEAD")
    except (OSError, subprocess.SubprocessError):
        return BuildInfo(__version__, __version__, commit, built, "unknown")
    return from_describe(describe, commit, built)
