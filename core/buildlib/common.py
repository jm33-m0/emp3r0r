from __future__ import annotations

"""Shared constants, logging, process execution, and version/magic-string helpers."""

import hashlib
import os
import pathlib
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import time

# Remote payload tooling is downloaded once when the builder image is built
# (see Dockerfile) and cached there. The build/install scripts copy it from
# these locations instead of hitting the network on every run.
DONUT_IMAGE_BIN = pathlib.Path("/opt/donut/donut")
CRYSTALPALACE_IMAGE_DIR = pathlib.Path("/opt/crystalpalace")
# proxy-ns is an operator-side tool built in the image and shipped in the kit.
# It is intentionally not given capabilities: it needs several powerful ones
# (cap_sys_admin, cap_net_admin, ...), so operators run it with sudo.
PROXY_NS_IMAGE_BIN = pathlib.Path("/opt/proxy-ns/proxy-ns")
# proxy-ns refuses to start without a config; the image caches the upstream
# default so the kit/install can drop it at the compiled-in /etc path.
PROXY_NS_IMAGE_CONFIG = pathlib.Path("/opt/proxy-ns/config.json")
PROXY_NS_SYSTEM_CONFIG = pathlib.Path("/etc/proxy-ns/config.json")
REQUIRED_GO_VERSION = "1.26.11"
REQUIRED_ZIG_VERSION = "0.16.0"
# zig is the explicit cross compiler for the Windows loader (and backs the
# mingw shims in the builder image), so the builder image ships it as well.
REQUIRED_FREE_KB = 10 * 1024 * 1024  # 10 GB

# Optional agent features. Every feature is opt-in with a ``with_<feature>``
# build tag. The default full build enables them all; ``--agent-tags`` selects
# an exact subset so an agent carries only what it needs, and ``--agent-slim``
# selects the minimal build (plain HTTP polling + crypto/tls). The tag names
# must stay in sync with the //go:build constraints across core/.
ALL_AGENT_TAGS = (
    "with_mesh with_kcp with_h2conn with_quic with_utls "
    "with_doh with_ech with_netlink with_uring"
)

# The smallest agent: no optional subsystems are compiled in.
SLIM_AGENT_TAGS = ""

# What each opt-in tag enables, shown in --help and --list-agent-tags.
# Keep in sync with core/ build constraints and with install.py.
AGENT_TAG_DOCS: dict[str, str] = {
    "with_mesh": "P2P mesh and memberlist gossip (peer discovery/routing)",
    "with_kcp": "KCP P2P mesh transport and the xtaci kcp-go stack",
    "with_h2conn": "HTTP/2 duplex (h2conn) C2 channel",
    "with_quic": "QUIC C2 transport and the quic-go stack",
    "with_utls": "uTLS TLS fingerprinting (otherwise crypto/tls)",
    "with_doh": "DNS-over-HTTPS resolver (otherwise the OS resolver)",
    "with_ech": "ECH (Encrypted Client Hello) for C2 TLS; requires with_doh",
    "with_netlink": "netlink route/neighbour enumeration (procfs fallback)",
    "with_uring": "io_uring file-transfer acceleration (sync fallback)",
    "with_transport_tor": "Tor custom transport (agent dialer; needs a bridge)",
}


def agent_tag_reference() -> str:
    """Render the agent feature-tag reference for --help/--list-agent-tags."""
    width = max(len(tag) for tag in AGENT_TAG_DOCS)
    lines = ["Agent feature tags (combine freely with --agent-tags):"]
    for tag, desc in AGENT_TAG_DOCS.items():
        lines.append(f"  {tag:<{width}}  {desc}")
    lines.append("")
    lines.append(
        f"--agent-slim builds: {SLIM_AGENT_TAGS or '(no optional features)'}"
    )
    lines.append(f"the default full build enables: {ALL_AGENT_TAGS}")
    return "\n".join(lines)

# Extra Go build tags applied to every agent payload in the current run. Set
# once by build()/build_single_payload() from the CLI and environment so the
# per-artefact helpers stay focused on their own toolchain concerns.
AGENT_EXTRA_TAGS = ""

USE_COLOR = sys.stdout.isatty() and not os.environ.get("NO_COLOR")
IS_DRY_RUN = os.environ.get("EMP3R0R_DRY_RUN", "0").lower() in ("1", "true", "yes")


def _fmt(text: str, color_code: str) -> str:
    if USE_COLOR:
        return f"\033[{color_code}m{text}\033[0m"
    return text


def log_success(msg: str) -> None:
    print(f"\n{_fmt(f'[SUCCESS] {msg}', '32')}\n")


def log_info(msg: str) -> None:
    print(_fmt(f"[INFO] {msg}", "34"))


def log_warn(msg: str) -> None:
    print(_fmt(f"[WARN] {msg}", "33"))


def log_error(msg: str, exit_code: int = 1) -> None:
    print(f"\n{_fmt(f'[ERROR] {msg}', '31')}\n", file=sys.stderr)
    sys.exit(exit_code)


def run_cmd(
    cmd: list[str] | str,
    check: bool = True,
    cwd: pathlib.Path | str | None = None,
    env: dict[str, str] | None = None,
    capture_output: bool = False,
    text: bool = True,
    shell: bool = False,
) -> subprocess.CompletedProcess:
    cmd_str = cmd if isinstance(cmd, str) else " ".join(cmd)
    if IS_DRY_RUN:
        print(_fmt(f"[DRY-RUN] Would execute: {cmd_str} (cwd: {cwd or '.'})", "36"))
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    try:
        return subprocess.run(
            cmd,
            check=check,
            cwd=cwd,
            env=env,
            capture_output=capture_output,
            text=text,
            shell=shell,
        )
    except subprocess.CalledProcessError as e:
        if not check:
            raise e
        log_error(f"Command failed (exit code {e.returncode}): {cmd_str}")
        raise e


def write_text_atomic(path: pathlib.Path, content: str) -> None:
    """Write a text file, force-overwriting whatever is already there.

    On Linux, truncating a file that is still mapped or held open (a sourced
    completion script, a previous installer still running, ...) fails with
    ETXTBSY/EBUSY ("Text file busy"). Writing a temp file in the same
    directory and renaming it over the target (os.replace) swaps the
    directory entry and never touches the busy inode, so the overwrite
    always succeeds.
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = path.with_name(path.name + ".tmp")
    tmp_path.write_text(content, encoding="utf-8")
    os.replace(tmp_path, path)
    path.chmod(0o644)


def copy2_atomic(src: pathlib.Path, dst: pathlib.Path) -> None:
    """Copy a file, force-overwriting any existing file.

    On Linux, truncating a file that is still mapped/executed (e.g. a
    running emp3r0r-cc during a reinstall) fails with ETXTBSY/EBUSY
    ("Text file busy"). Copying to a temp file in the same directory and
    renaming it over the target (os.replace) never touches the busy inode,
    so reinstalling over a running binary works.
    """
    dst = pathlib.Path(dst)
    dst.parent.mkdir(parents=True, exist_ok=True)
    tmp = dst.with_name(dst.name + ".tmp")
    shutil.copy2(src, tmp)
    os.replace(tmp, dst)


def secure_installed_path(path: pathlib.Path, recursive: bool = False) -> None:
    """Make an installed path root-owned and writable by root only.

    Operators need to read and execute these files, and buildable modules are
    copied into their workspace before use, so directories/executables stay
    0755 and ordinary files become 0644. Symlinks are re-owned without
    following them.
    """
    if IS_DRY_RUN or os.name != "posix" or not hasattr(os, "chown"):
        return

    def _secure(p: pathlib.Path) -> None:
        if p.is_symlink():
            try:
                os.lchown(p, 0, 0)
            except OSError as e:
                log_warn(f"Could not secure symlink {p}: {e}")
            return
        try:
            mode = p.stat().st_mode
            p.chmod(0o755 if p.is_dir() or mode & 0o111 else 0o644)
        except OSError as e:
            log_warn(f"Could not secure permissions on {p}: {e}")
            return
        try:
            os.chown(p, 0, 0)
        except OSError as e:
            log_warn(f"Could not change owner of {p}: {e}")

    _secure(path)
    if recursive and path.is_dir() and not path.is_symlink():
        for dirpath, dirnames, filenames in os.walk(path):
            for name in dirnames + filenames:
                _secure(pathlib.Path(dirpath) / name)


def read_release_version(core_dir: pathlib.Path) -> str:
    """Return the release version from the Go source.

    ``core/internal/def/version.go`` holds ``const Version = "x.y.z"``, which
    release-please updates directly (release-type: go, version-file pointing at
    that file). Reading it ties the build to the released version instead of
    whatever git tag happens to be checked out.
    """
    version_file = core_dir / "internal" / "def" / "version.go"
    if version_file.is_file():
        content = version_file.read_text(encoding="utf-8")
        match = re.search(
            r'^[ \t]*const Version[ \t]*=[ \t]*"([0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?)"',
            content,
            re.MULTILINE,
        )
        if match:
            return match.group(1)
    return ""


def get_git_version() -> str:
    env_tag = os.environ.get("TAG")
    if env_tag:
        return env_tag
    res = run_cmd(
        ["git", "describe", "--tags", "--always"], check=False, capture_output=True
    )
    if res.returncode == 0 and res.stdout.strip():
        return res.stdout.strip()
    return "unknown"


def get_version(core_dir: pathlib.Path) -> str:
    build_time = time.strftime("%y%m%d%H%M")
    # version.go is authoritative; an explicit EMP3R0R_VERSION (set by install.py for
    # the container build) pins it even when the source is read elsewhere. Dev
    # checkouts without the constant fall back to git.
    version = (
        validate_build_value(os.environ.get("EMP3R0R_VERSION", ""), "EMP3R0R_VERSION")
        if os.environ.get("EMP3R0R_VERSION", "").strip()
        else ""
    ) or read_release_version(core_dir) or get_git_version()
    return f"{version}-{build_time}"


# MagicString store: the static pre-shared key must stay identical across
# builds, otherwise a rebuild orphans the agents already deployed. The builder
# owns the value: it reads this file, reuses it, and only generates a new one
# when the file is absent (or when EMP3R0R_MAGIC_STRING is set). Go code is only
# a consumer of the value embedded with -ldflags.
MAGIC_STRING_FILE = pathlib.Path.home() / ".emp3r0r" / "magic_string"


def persist_magic_string(value: str) -> None:
    """Store the MagicString with owner-only permissions (best effort)."""
    if IS_DRY_RUN:
        return
    try:
        MAGIC_STRING_FILE.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        write_text_atomic(MAGIC_STRING_FILE, value + "\n")
        MAGIC_STRING_FILE.chmod(0o600)
    except OSError as e:
        log_warn(f"Could not persist MagicString to {MAGIC_STRING_FILE}: {e}")


def validate_build_value(value: str, label: str) -> str:
    """Reject values interpolated into go build shell/ldflags."""
    value = value.strip()
    if not value or not re.fullmatch(r"[A-Za-z0-9._:+/-]{1,256}", value):
        log_error(f"{label} contains characters that are unsafe in a build command")
    return value


def resolve_magic_string(persist: bool = True) -> str:
    """Return the MagicString to embed, keeping it stable across builds.

    Precedence:
      1. EMP3R0R_MAGIC_STRING, an explicit value (useful in CI, or when the
         store lives outside the build container); persisted unless disabled;
      2. the persisted store (~/.emp3r0r/magic_string), reused as-is;
      3. a freshly generated value, persisted unless disabled.
    """
    if env := os.environ.get("EMP3R0R_MAGIC_STRING", "").strip():
        env = validate_build_value(env, "MagicString")
        log_info("Using MagicString from EMP3R0R_MAGIC_STRING")
        if persist:
            persist_magic_string(env)
        return env

    if MAGIC_STRING_FILE.is_file():
        if value := MAGIC_STRING_FILE.read_text(encoding="utf-8").strip():
            value = validate_build_value(value, "MagicString")
            log_info(f"Reusing MagicString from {MAGIC_STRING_FILE}")
            return value
        log_warn(f"{MAGIC_STRING_FILE} is empty; generating a new MagicString")

    value = hashlib.sha256(os.urandom(32)).hexdigest()
    if persist:
        persist_magic_string(value)
        log_success(f"Generated a new MagicString and stored it in {MAGIC_STRING_FILE}")
    return validate_build_value(value, "MagicString")


