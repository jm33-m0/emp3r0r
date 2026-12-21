#!/usr/bin/env python3
from __future__ import annotations

"""
emp3r0r Core Build and Installation Script (Python)
---------------------------------------------------
Builds C2 server binaries (CC, cat, listener), agent stubs (pure Go & CGO),
and shared objects; installs module sources for on-demand builds in the operator
workspace. Performs local system installation, operator bundle packaging, and
uninstallation.

Usage:
  python3 build.py [COMMAND] [OPTIONS]

Commands:
  --build             Build binaries and agent stubs in temp directory
  --install           Build binaries, install to system prefix, package operator bundle
  --install-only      Skip build; install pre-built binaries and package operator bundle
  --debug             Build with debug mode (no garble), install, package operator bundle
  --release           Build and package full release tarball (emp3r0r.tar.zst)
  --uninstall         Remove installed files and completions from install prefix
  --package-operator  Package existing installed files into emp3r0r-operator-kit.tar.zst
  --build-payload     Build exactly one agent payload (see single payload options)

Single payload options (only with --build-payload):
  --payload-kind TYPE     shared (c-shared object), cgo (cgo exe), or pure (pure Go exe)
  --payload-os OS         linux or windows (default: linux)
  --payload-arch ARCH     target arch (default: amd64)
  --payload-output PATH   output file path (required)
  --payload-debug         build without garble/stripping
  --payload-magic-string S
                          MagicString to embed so the payload interoperates
                          with an already-built C2 (random when omitted)

Target selection options (combinable with any build command):
  --lightweight       Build only linux/amd64 and windows/amd64 exe/dll targets.
                      Much faster than a full build; ideal for development and
                      quick deployments that only need x86-64 coverage.
  --targets OS/ARCH[,OS/ARCH,...]
                      Comma-separated list of exact OS/arch targets to build.
                      Examples:
                        --targets linux/amd64
                        --targets linux/amd64,windows/amd64,windows/386
                      Recognised OS values : linux, windows
                      Recognised arch values: amd64, 386, arm, arm64, mips,
                                              mips64, riscv64, ppc64
                      The special token "shared" selects all shared-object
                      (.so/.dll) variants for the matched targets.
                      C2 server binaries (cc, cat, listener) are always built.

Agent feature selection options (combinable with any build command):
  --agent-tags TAGS   Exact set of opt-in feature tags for every agent payload,
                      e.g. "with_quic with_utls". The default full build enables
                      every feature; pass --agent-tags to build a lean agent with
                      only what it needs. See --list-agent-tags.
  --agent-slim        Build the smallest agent: plain HTTP polling + crypto/tls,
                      no optional subsystems.

Garble option:
  --garble PATH       Use a custom garble executable instead of the one on PATH,
                      e.g. a patched build with a different fingerprint.

Environment variables:
  EMP3R0R_DISABLE_GARBLE=1   Disable garble obfuscation for non-debug builds
  EMP3R0R_GARBLE=PATH        Use a custom garble executable for release builds
  PREFIX=/usr/local          Custom install prefix
  EMP3R0R_VERSION            Override the release version (default: the
                             `const Version` in core/internal/def/version.go)
  EMP3R0R_TARGETS            Comma-separated targets (same format as --targets)
  EMP3R0R_LIGHTWEIGHT=1      Equivalent to --lightweight
  EMP3R0R_SLIM_AGENT=1       Equivalent to --agent-slim
  EMP3R0R_AGENT_TAGS         Exact opt-in feature tags for agent payloads
"""

import argparse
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


def check_required_go() -> str:
    go_bin = shutil.which("go")
    if not go_bin:
        msg = f"You need to set up Go {REQUIRED_GO_VERSION} first"
        if IS_DRY_RUN:
            log_warn(f"[DRY-RUN] {msg}")
            go_bin = "go"
        else:
            log_error(msg)

    res = run_cmd([go_bin, "version"], check=False, capture_output=True)
    current_ver = ""
    if res.returncode == 0:
        parts = res.stdout.strip().split()
        if len(parts) >= 3:
            current_ver = parts[2].removeprefix("go")

    if current_ver != REQUIRED_GO_VERSION:
        log_warn(f"Go {REQUIRED_GO_VERSION} is recommended, found {current_ver}")

    goroot = pathlib.Path("/usr/local/go")
    official_go = goroot / "bin" / "go"
    shipped_root = os.environ.get("EMP3R0R_GOROOT", "").strip()
    shipped_go = pathlib.Path(shipped_root) / "bin" / "go" if shipped_root else None
    gopath = pathlib.Path(os.environ.get("GOPATH", pathlib.Path.home() / "go"))

    # Prefer the GOROOT selected by the operator kit. Otherwise pin the
    # canonical /usr/local/go only when it is a real toolchain: hosts where Go
    # lives elsewhere (e.g. actions/setup-go under /opt/hostedtoolcache) would
    # otherwise export a nonexistent GOROOT and every go invocation would fail.
    if shipped_go is not None and shipped_go.is_file() and os.access(shipped_go, os.X_OK):
        os.environ["GOROOT"] = shipped_root
        actual_go = str(shipped_go)
    elif official_go.is_file() and os.access(official_go, os.X_OK):
        os.environ["GOROOT"] = str(goroot)
        actual_go = str(official_go)
    else:
        actual_go = go_bin
    os.environ["GOTOOLCHAIN"] = "local"

    path_entries = os.environ.get("PATH", "").split(os.path.pathsep)
    new_paths = []
    if (goroot / "bin").exists():
        new_paths.append(str(goroot / "bin"))
    if (gopath / "bin").exists():
        new_paths.append(str(gopath / "bin"))
    for p in path_entries:
        if p not in new_paths:
            new_paths.append(p)
    os.environ["PATH"] = os.path.pathsep.join(new_paths)

    log_info(f"Using Go toolchain: {actual_go} (version {current_ver})")
    return actual_go


def check_disk_space(core_dir: pathlib.Path) -> None:
    for check_path in [core_dir, pathlib.Path("/")]:
        try:
            stat = shutil.disk_usage(check_path)
            avail_kb = stat.free // 1024
            if avail_kb < REQUIRED_FREE_KB:
                avail_gb = avail_kb / (1024 * 1024)
                log_warn(
                    f"{check_path} only has {avail_gb:.2f}GB available. "
                    "Installation might fail due to garble's huge cache."
                )
        except Exception as e:
            log_warn(f"Failed to check disk space for {check_path}: {e}")
    log_info("Disk space check passed: at least 10GB free for build and temp files")


def locate_zig_install() -> pathlib.Path | None:
    """Return the installation root of the builder image's zig, if any.

    The Dockerfile extracts zig to /opt/zig and links it onto PATH. Only
    installations that look complete (the binary plus its sibling ``lib/``)
    are accepted.
    """
    existing = shutil.which("zig")
    if not existing:
        return None
    root = pathlib.Path(existing).resolve().parent
    if (root / "lib").is_dir():
        return root
    return None


def link_system_command(target: pathlib.Path, name: str) -> None:
    """Point /usr/local/bin/<name> at ``target`` (best effort)."""
    usr_local_bin = pathlib.Path("/usr/local/bin")
    usr_local_bin.mkdir(parents=True, exist_ok=True)
    symlink = usr_local_bin / name
    try:
        if symlink.is_symlink() or symlink.exists():
            symlink.unlink(missing_ok=True)
        symlink.symlink_to(target)
        secure_installed_path(symlink)
        log_info(f"Linked {name} executable to {symlink}")
    except OSError as e:
        log_warn(f"Could not symlink {symlink}: {e}")


def install_zig(target_dir: pathlib.Path | None = None) -> pathlib.Path | None:
    """Install the builder image's zig toolchain under ``target_dir/zig``.

    ``zig cc`` is the explicit cross compiler for C modules, so zig is
    installed next to emp3r0r (and copied into the operator kit). The builder
    image downloads and caches the pinned zig once (see Dockerfile); this
    copies it and ``/usr/local/bin/zig`` points at the installed binary.
    Returns the executable path, or None when the image has no usable zig.
    """
    existing_root = locate_zig_install()

    if target_dir is None:
        if existing_root is not None:
            log_info(f"zig is already installed: {existing_root / 'zig'}")
            return existing_root / "zig"
        log_warn(
            f"zig {REQUIRED_ZIG_VERSION} is not available; run the build inside "
            "the builder image"
        )
        return None

    zig_dir = target_dir / "zig"
    zig_bin = zig_dir / "zig"
    if zig_bin.is_file():
        log_info(f"zig is already installed: {zig_bin}")
        return zig_bin

    if existing_root is None or existing_root.resolve() == zig_dir.resolve():
        log_warn(
            f"zig {REQUIRED_ZIG_VERSION} is not available in the builder image; "
            "rebuild it from the current Dockerfile"
        )
        return None

    log_info(f"Copying zig from {existing_root} to {zig_dir}...")
    if IS_DRY_RUN:
        log_warn("[DRY-RUN] would copy zig from the builder image")
        return None
    try:
        zig_dir.mkdir(parents=True, exist_ok=True)
        shutil.copytree(
            existing_root,
            zig_dir,
            dirs_exist_ok=True,
            symlinks=True,
            copy_function=copy2_atomic,
        )
    except OSError as e:
        log_warn(f"Could not copy zig from {existing_root}: {e}")
        return None
    if not zig_bin.is_file():
        log_warn(f"Copied zig from {existing_root} but {zig_bin} is missing")
        return None
    link_system_command(zig_bin, "zig")
    return zig_bin


def check_zig() -> None:
    if install_zig() is not None:
        return
    msg = (
        f"zig {REQUIRED_ZIG_VERSION} is required but was not found. "
        "Run the build inside the builder image (see Dockerfile), or install "
        "zig manually on PATH."
    )
    if IS_DRY_RUN:
        log_warn(f"[DRY-RUN] {msg}")
    else:
        log_error(msg)


def locate_nasm_bin() -> pathlib.Path | None:
    """Return the builder image's nasm executable, if any."""
    existing = shutil.which("nasm")
    if existing:
        return pathlib.Path(existing).resolve()
    return None


def install_nasm(target_dir: pathlib.Path | None = None) -> pathlib.Path | None:
    """Install nasm under ``target_dir/nasm`` so payloads can be assembled.

    The Windows loader and Crystal-Kit assemble their SilentMoonwalk stubs with
    nasm, so the operator host needs it just like zig. nasm is a single binary,
    so unlike zig there is no split install root to preserve: copy the builder
    image's copy next to emp3r0r (and into the operator kit) and link
    ``/usr/local/bin/nasm`` at it. Returns the installed binary, or None on
    failure.
    """
    if target_dir is None:
        existing = locate_nasm_bin()
        if existing is not None:
            log_info(f"nasm is already installed: {existing}")
            return existing
        log_warn("nasm is not available; run the build inside the builder image")
        return None

    nasm_dir = target_dir / "nasm"
    nasm_bin = nasm_dir / "nasm"
    if nasm_bin.is_file():
        log_info(f"nasm is already installed: {nasm_bin}")
        return nasm_bin

    existing = locate_nasm_bin()
    if existing is None:
        log_warn(
            "nasm was not found in the builder image; the operator kit will "
            "not be able to assemble the Windows loader"
        )
        return None
    if existing.resolve() == nasm_bin.resolve():
        return nasm_bin

    log_info(f"Copying nasm from {existing} to {nasm_bin}...")
    if IS_DRY_RUN:
        log_warn("[DRY-RUN] would copy nasm from the builder image")
        return None
    try:
        nasm_dir.mkdir(parents=True, exist_ok=True)
        copy2_atomic(existing, nasm_bin)
        nasm_bin.chmod(0o755)
    except OSError as e:
        log_warn(f"Could not copy nasm from {existing}: {e}")
        return None
    link_system_command(nasm_bin, "nasm")
    return nasm_bin


def locate_go_root() -> pathlib.Path | None:
    """Return the Go toolchain root used by this build, if any."""
    for candidate in [pathlib.Path("/usr/local/go")]:
        if (candidate / "bin" / "go").is_file():
            return candidate
    go_bin = shutil.which("go")
    if not go_bin:
        return None
    resolved = pathlib.Path(go_bin).resolve()
    root = resolved.parent.parent
    if (root / "bin" / "go").is_file():
        return root
    return None


def install_go(target_dir: pathlib.Path | None = None) -> pathlib.Path | None:
    """Ship the Go toolchain under ``target_dir/go``.

    The malasada producer is Go source that the detection loop can edit and
    rebuild, so the operator kit must carry a compiler. The builder image
    already pins a verified Go release; copy that tree and let the module build
    set GOROOT to the shipped copy.
    """
    if target_dir is None:
        root = locate_go_root()
        if root is not None:
            log_info(f"Go is already installed: {root}")
            return root / "bin" / "go"
        log_warn("Go is not available; run the build inside the builder image")
        return None

    go_dir = target_dir / "go"
    go_bin = go_dir / "bin" / "go"
    if go_bin.is_file():
        log_info(f"Go is already installed: {go_bin}")
        return go_bin

    root = locate_go_root()
    if root is None:
        log_warn("Go was not found in the builder image; the malasada producer will not rebuild")
        return None
    if root.resolve() == go_dir.resolve():
        return go_bin

    log_info(f"Copying Go from {root} to {go_dir}...")
    if IS_DRY_RUN:
        log_warn("[DRY-RUN] would copy the Go toolchain")
        return None
    try:
        shutil.copytree(root, go_dir, dirs_exist_ok=True, symlinks=True, copy_function=copy2_atomic)
    except OSError as e:
        log_warn(f"Could not copy Go from {root}: {e}")
        return None
    if not go_bin.is_file():
        log_warn(f"Copied Go from {root} but {go_bin} is missing")
        return None
    return go_bin


def install_garble(target_dir: pathlib.Path) -> pathlib.Path | None:
    """Ship the garble binary used by on-demand Go agent builds."""
    custom = os.environ.get("EMP3R0R_GARBLE", "").strip()
    candidate = os.path.expanduser(custom) if custom else "garble"
    garble = shutil.which(candidate)
    if not garble:
        log_warn("garble was not found; on-demand Go agents will build without obfuscation")
        return None
    dst = target_dir / "garble"
    log_info(f"Copying garble from {garble} to {dst}...")
    if IS_DRY_RUN:
        log_warn("[DRY-RUN] would copy garble")
        return None
    try:
        copy2_atomic(garble, dst)
        dst.chmod(0o755)
    except OSError as e:
        log_warn(f"Could not copy garble from {garble}: {e}")
        return None
    return dst


def check_build_toolchain() -> None:
    required = ["make", "clang", "gcc", "nasm"]
    missing = []
    for tool in required:
        if not shutil.which(tool):
            missing.append(tool)

    has_mingw = shutil.which("x86_64-w64-mingw32-gcc") or shutil.which(
        "i686-w64-mingw32-gcc"
    )
    if not has_mingw:
        missing.append("mingw-w64")

    if missing:
        unique_missing = list(dict.fromkeys(missing))
        msg = (
            f"Missing required toolchains: {' '.join(unique_missing)}. "
            "Please run build inside the builder container, or install them manually on the host."
        )
        if IS_DRY_RUN:
            log_warn(f"[DRY-RUN] {msg}")
        else:
            log_error(msg)


# Path to the SilentMoonwalk desync core relative to core_dir.
SMW_ASM_REL = pathlib.Path("lib/syscall/smw/csrc/DesyncSpoofer.asm")
SMW_SYSO_REL = pathlib.Path("lib/syscall/smw/desyncspoofer.syso")

# The Linux stager module is built later, on the operator host, from the
# installed modules/ tree. The malasada module owns the stage0 blob, so the
# pinned stage0 size is captured while the source tree is available.
MALASADA_STAGE0_REL = pathlib.Path(
    "modules/malasada/src/internal/stage0/stage0_linux_amd64.bin"
)
MALASADA_STAGE0_LEN_REL = pathlib.Path(
    "modules/stager_linux/malasada_stage0_len.mk"
)


def assemble_smw(core_dir: pathlib.Path) -> None:
    """Assemble the SilentMoonwalk desync core into a .syso object.

    The Go linker consumes .syso files found in a package directory, so the
    cgo build of lib/syscall/smw needs desyncspoofer.syso to exist. It is
    generated here (and via `go generate` / `make -C lib/syscall/smw`) rather
    than committed, so the NASM source stays the single source of truth and
    only the build environment needs nasm installed.
    """
    asm_file = core_dir / SMW_ASM_REL
    syso_file = core_dir / SMW_SYSO_REL

    if not asm_file.is_file():
        log_error(f"SilentMoonwalk assembly not found: {asm_file}")
        return

    # Skip the rebuild when the object is already up to date.
    try:
        if (
            syso_file.is_file()
            and syso_file.stat().st_mtime >= asm_file.stat().st_mtime
        ):
            log_info(
                f"SilentMoonwalk .syso is up to date: {syso_file.relative_to(core_dir)}"
            )
            return
    except OSError:
        pass

    nasm = shutil.which("nasm")
    if not nasm:
        log_error(
            "nasm not found. Install nasm (see Dockerfile) or run the build inside the builder container."
        )
        return

    cmd = f'{nasm} -f win64 "{asm_file}" -o "{syso_file}"'
    log_info(f"Assembling SilentMoonwalk desync core: {cmd}")
    if IS_DRY_RUN:
        return
    res = run_cmd(cmd, check=False, cwd=str(core_dir), shell=True)
    if res.returncode != 0 or not syso_file.is_file():
        log_error(f"Failed to assemble SilentMoonwalk desync core: {cmd}")


def install_smw_syso(core_dir: pathlib.Path, target_build_dir: pathlib.Path) -> None:
    """Copy the assembled SilentMoonwalk object into a ``build/`` directory.

    ``assemble_smw`` writes the ``.syso`` into the source tree as part of the
    pre-compile step. The operator kit is assembled from the installed prefix
    (and, for ``--package-operator``, straight from the source tree), so the
    object has to be copied explicitly; otherwise the kit ships the C sources
    but not the built object and can no longer assemble it without a toolchain.
    """
    syso = core_dir / SMW_SYSO_REL
    if not syso.is_file():
        log_warn(f"{syso} not found; the operator kit will be missing {syso.name}")
        return
    if IS_DRY_RUN:
        return
    target_build_dir.mkdir(parents=True, exist_ok=True)
    copy2_atomic(syso, target_build_dir / syso.name)
    log_info(f"Included {syso.name} in {target_build_dir}")


def record_malasada_stage0_size(core_dir: pathlib.Path) -> None:
    """Record the pinned malasada stage0 size for the Linux stager module.

    The stager maps only the stage0 shellcode executable and keeps the
    appended agent payload read-only, so it needs stage0's length at build
    time. The module is built from its workspace copy (which does not ship
    vendor/), hence this is captured while the vendored binary is available.
    """
    stage0 = core_dir / MALASADA_STAGE0_REL
    if not stage0.is_file():
        log_warn(
            f"malasada stage0 not found at {stage0}; "
            "the Linux stager will fall back to mapping the whole blob RX"
        )
        return
    size = stage0.stat().st_size
    out = core_dir / MALASADA_STAGE0_LEN_REL
    write_text_atomic(
        out,
        "# Generated by core/build.py -- do not edit.\n"
        "# Length in bytes of the malasada stage0 shellcode prepended to the\n"
        "# Linux agent payload; the stager maps only this prefix executable.\n"
        f"MALASADA_STAGE0_LEN := {size}\n",
    )
    log_info(f"Recorded malasada stage0 size ({size} bytes) for stager_linux")


def locate_donut_bin() -> pathlib.Path | None:
    """Return the donut executable cached by the builder image, if any."""
    existing = shutil.which("donut")
    if existing:
        return pathlib.Path(existing).resolve()
    if DONUT_IMAGE_BIN.is_file():
        return DONUT_IMAGE_BIN.resolve()
    return None


def install_donut(target_dir: pathlib.Path, link_bin: bool = True) -> None:
    """Copy the builder image's donut executable into ``target_dir/bin/donut``.

    The image downloads and caches donut once (see Dockerfile). ``link_bin``
    additionally points /usr/local/bin/donut at the installed copy, which the
    C2 needs to find the tool on PATH.
    """
    bin_target = target_dir / "bin"
    installed = bin_target / "donut"
    if installed.is_file():
        log_info(f"donut already installed at {installed}")
        return

    donut_bin = locate_donut_bin()
    if donut_bin is None:
        log_warn(
            "donut was not found in the builder image; rebuild it from the "
            "current Dockerfile"
        )
        return

    bin_target.mkdir(parents=True, exist_ok=True)
    copy2_atomic(donut_bin, installed)
    installed.chmod(0o755)
    if link_bin:
        link_system_command(installed, "donut")


def install_proxy_ns(target_dir: pathlib.Path, link_bin: bool = False) -> None:
    """Copy the builder image's proxy-ns into ``target_dir``.

    The binary goes to ``target_dir/bin/proxy-ns`` and the default config to
    ``target_dir/etc/proxy-ns/config.json`` (the kit layout). proxy-ns runs a
    program in its own network namespace and forces all its traffic through a
    SOCKS5 proxy, so an operator can opt into transparent proxying per command
    without tun2socks' CAP_NET_ADMIN on the host. It needs privileged
    namespace/TUN operations, so it is run with sudo rather than given
    capabilities. With ``link_bin`` (direct host install) the binary is also
    linked into /usr/local/bin and the config installed at the compiled-in
    /etc path unless one already exists.
    """
    bin_target = target_dir / "bin"
    installed = bin_target / "proxy-ns"
    if installed.is_file():
        log_info(f"proxy-ns already installed at {installed}")
    else:
        if not PROXY_NS_IMAGE_BIN.is_file():
            log_warn(
                "proxy-ns was not found in the builder image; rebuild it from "
                "the current Dockerfile"
            )
            return
        bin_target.mkdir(parents=True, exist_ok=True)
        copy2_atomic(PROXY_NS_IMAGE_BIN, installed)
        installed.chmod(0o755)

    if PROXY_NS_IMAGE_CONFIG.is_file():
        config_target = target_dir / "etc" / "proxy-ns" / "config.json"
        if not config_target.exists():
            config_target.parent.mkdir(parents=True, exist_ok=True)
            copy2_atomic(PROXY_NS_IMAGE_CONFIG, config_target)

    if link_bin:
        link_system_command(installed, "proxy-ns")
        if PROXY_NS_IMAGE_CONFIG.is_file() and not PROXY_NS_SYSTEM_CONFIG.exists():
            PROXY_NS_SYSTEM_CONFIG.parent.mkdir(parents=True, exist_ok=True)
            copy2_atomic(PROXY_NS_IMAGE_CONFIG, PROXY_NS_SYSTEM_CONFIG)


def install_crystalpalace(target_dir: pathlib.Path) -> None:
    """Copy the builder image's Crystal Palace distribution into the module.

    crystal_pack expects ``target_dir/crystalpalace/crystalpalace.jar``. The
    image downloads, verifies and extracts the distribution once (see
    Dockerfile), so the build never hits the network.
    """
    installed = target_dir / "crystalpalace" / "crystalpalace.jar"
    if installed.is_file():
        log_info(f"Crystal Palace already installed at {installed}")
        return

    if not CRYSTALPALACE_IMAGE_DIR.is_dir():
        log_warn(
            f"Crystal Palace not found in {CRYSTALPALACE_IMAGE_DIR}; rebuild the "
            "builder image from the current Dockerfile or crystal_pack will not work"
        )
        return

    dest = target_dir / "crystalpalace"
    log_info(f"Copying Crystal Palace from {CRYSTALPALACE_IMAGE_DIR} to {dest}...")
    if IS_DRY_RUN:
        log_warn("[DRY-RUN] would copy Crystal Palace from the builder image")
        return
    target_dir.mkdir(parents=True, exist_ok=True)
    try:
        shutil.copytree(
            CRYSTALPALACE_IMAGE_DIR,
            dest,
            dirs_exist_ok=True,
            symlinks=True,
            copy_function=copy2_atomic,
        )
    except OSError as e:
        log_warn(f"Could not copy Crystal Palace from {CRYSTALPALACE_IMAGE_DIR}: {e}")
        return
    if installed.is_file():
        log_success(f"Installed Crystal Palace to {dest}")
    else:
        log_warn(f"Copied Crystal Palace but {installed} is missing")


def agent_build_tags(mode: str) -> str:
    """Build tags for agent executables (cgo and pure Go).

    The full feature set is the default so an untagged build keeps every
    transport; ``--agent-slim``/``--agent-tags`` add the requested tags.
    """
    base = "netgo agent" if mode == "--debug" else "netgo release agent"
    return f"{base} {AGENT_EXTRA_TAGS}" if AGENT_EXTRA_TAGS else base


def agent_shared_tags(mode: str) -> str:
    """Build tags for the agent c-shared object (Linux .so / Windows DLL)."""
    base = "emp3r0r_so" if mode == "--debug" else "release emp3r0r_so"
    return f"{base} {AGENT_EXTRA_TAGS}" if AGENT_EXTRA_TAGS else base


def resolve_agent_tags(args: "argparse.Namespace") -> str:
    """Resolve the opt-in agent feature tags from CLI flags and environment.

    Precedence: ``--agent-tags`` / ``EMP3R0R_AGENT_TAGS`` selects an exact
    feature set (opt in to exactly what the agent needs); ``--agent-slim`` /
    ``EMP3R0R_SLIM_AGENT=1`` selects the minimal set; otherwise the full set is
    used. C2 server binaries always get the full set.
    """
    extra = getattr(args, "agent_tags", "") or os.environ.get(
        "EMP3R0R_AGENT_TAGS", ""
    )
    extra = extra.strip()
    if extra:
        return extra

    if getattr(args, "agent_slim", False) or os.environ.get(
        "EMP3R0R_SLIM_AGENT", "0"
    ).lower() in ("1", "true", "yes"):
        return SLIM_AGENT_TAGS

    return ALL_AGENT_TAGS


def build_agent_pure(
    arch: str,
    os_name: str,
    output: str,
    extra_flags: str,
    extra_extldflags: str,
    arg1: str,
    ldflags: str,
    temp_dir: pathlib.Path,
    core_dir: pathlib.Path,
    gobuild_cmd: str,
    build_opt: str,
) -> None:
    log_info(f"Building pure agent stub for {os_name} {arch}")

    tags = agent_build_tags(arg1)
    win_gui_flag = (
        "-H=windowsgui " if (arg1 != "--debug" and os_name == "windows") else ""
    )

    current_ldflags = ldflags
    if extra_extldflags:
        current_ldflags += f" -extldflags '{extra_extldflags}'"

    out_file = resolve_output_path(output, temp_dir)
    env = os.environ.copy()
    env["CGO_ENABLED"] = "0"
    env["GOARCH"] = arch
    env["GOOS"] = os_name

    cmd_str = (
        f"{gobuild_cmd} {build_opt} {extra_flags} -trimpath -buildvcs=false "
        f'-tags \'{tags}\' -o "{out_file}" -ldflags="{win_gui_flag}{current_ldflags}"'
    )

    print(f"Running: CGO_ENABLED=0 GOARCH={arch} GOOS={os_name} {cmd_str}")
    agent_cmd_dir = core_dir / "cmd" / "agent"
    res = run_cmd(cmd_str, check=False, cwd=agent_cmd_dir, env=env, shell=True)
    if res.returncode != 0:
        log_error(f"Failed to build pure agent stub for {os_name} {arch}")


def build_agent_cgo(
    arch: str,
    os_name: str,
    output: str,
    extra_flags: str,
    extra_extldflags: str,
    arg1: str,
    ldflags: str,
    temp_dir: pathlib.Path,
    core_dir: pathlib.Path,
    gobuild_cmd: str,
    build_opt: str,
) -> None:
    log_info(f"Building CGO agent stub for {os_name} {arch}")

    tags = agent_build_tags(arg1)

    cc_targets = {
        "amd64": "x86_64-linux-musl",
        "386": "x86-linux-musl",
        "arm64": "aarch64-linux-musl",
        "riscv64": "riscv64-linux-musl",
    }
    target = cc_targets.get(arch)
    cc_cmd = f"zig cc -target {target}" if target else "musl-gcc"

    extldflags = "-static -Wl,--gc-sections"
    if "-static-pie" in extra_extldflags:
        extldflags = "-s -Wl,--gc-sections"
    if arg1 != "--debug":
        extldflags += " -s"
    if extra_extldflags:
        extldflags += f" {extra_extldflags}"

    out_file = resolve_output_path(output, temp_dir)
    env = os.environ.copy()
    env["CGO_ENABLED"] = "1"
    env["CC"] = cc_cmd
    env["GOARCH"] = arch
    env["GOOS"] = os_name

    cmd_str = (
        f"{gobuild_cmd} {build_opt} {extra_flags} -trimpath -buildvcs=false "
        f"-tags '{tags}' -o \"{out_file}\" -ldflags=\"{ldflags} -linkmode external -extldflags '{extldflags}'\""
    )

    print(
        f'Running: CGO_ENABLED=1 CC="{cc_cmd}" GOARCH={arch} GOOS={os_name} {cmd_str}'
    )
    agent_cmd_dir = core_dir / "cmd" / "agent"
    res = run_cmd(cmd_str, check=False, cwd=agent_cmd_dir, env=env, shell=True)
    if res.returncode != 0:
        log_error(f"Failed to build CGO agent stub for {os_name} {arch}")


def build_shared_object(
    arch: str,
    os_name: str,
    output: str,
    arg1: str,
    ldflags: str,
    temp_dir: pathlib.Path,
    core_dir: pathlib.Path,
    gobuild_cmd: str,
    build_opt: str,
) -> None:
    log_info(f"Building shared object for {os_name} {arch}")

    tags = agent_shared_tags(arg1)
    # mingw-w64's DLL pseudo-relocation startup (_pei386_runtime_relocator)
    # calls alloca() with a runtime-computed size, which the compiler lowers to
    # a ___chkstk_ms stack-probe call. zig 0.16 honours -nostdlib by dropping
    # compiler-rt (the only provider of that helper); zig 0.13 always linked
    # compiler-rt regardless. Link it back explicitly with -lgcc, which resolves
    # to zig's bundled compiler_rt.lib, or lld-link fails on the undefined
    # symbol. The mingw DLL is therefore built with no default runtime. Linux
    # c-shared objects are loaded by ld-linux and must keep libc: the Go cgo
    # runtime and memmod reference libc symbols such as `environ`, and
    # -nostdlib leaves them undefined so the payload dies with a symbol lookup
    # error before Go ever starts.
    extldflags = "-Wl,--gc-sections"
    if os_name == "windows":
        extldflags = "-lgcc -nostdlib -nodefaultlibs " + extldflags
    if arg1 != "--debug":
        extldflags = f"-s {extldflags}"

    win_gui_flag = (
        "-H=windowsgui " if (arg1 != "--debug" and os_name == "windows") else ""
    )
    out_file = resolve_output_path(output, temp_dir)

    env = os.environ.copy()
    env["CGO_ENABLED"] = "1"
    env["GOOS"] = os_name
    env["GOARCH"] = arch

    if os_name == "windows":
        tags = f"netgo {tags}"
        zig_target = {
            "386": "x86-windows-gnu",
            "amd64": "x86_64-windows-gnu",
            "arm64": "aarch64-windows-gnu",
        }.get(arch, "x86_64-windows-gnu")
        env["CC"] = f"zig cc -target {zig_target}"
        env["CXX"] = f"zig c++ -target {zig_target}"
    elif os_name == "linux":
        # Route every Linux target through zig so all artifacts share one
        # toolchain and the oldest supported ABI (glibc 2.17). amd64 was
        # previously omitted here and silently fell back to the builder's
        # system GCC (manylinux2014 / CentOS 7), an old, differently
        # configured compiler, which broke the c-shared stub.
        zig_target = {
            "amd64": "x86_64-linux-gnu.2.17",
            "386": "x86-linux-gnu.2.17",
            "arm": "arm-linux-gnueabihf.2.17",
            "arm64": "aarch64-linux-gnu.2.17",
            "riscv64": "riscv64-linux-musl",
        }.get(arch)
        if zig_target:
            env["CC"] = f"zig cc -target {zig_target}"

    # The agent c-shared object is linked by zig/lld so it stays pinned to
    # glibc 2.17. lld leaves R_*_RELATIVE addends out of the init-array section
    # on disk; tools.materializeInitArray() resolves them before malasada reads
    # the array, so no host linker is needed here.
    cmd_str = (
        f'{gobuild_cmd} {build_opt} -trimpath -buildvcs=false -tags "{tags}" '
        f'-o "{out_file}" -buildmode c-shared -ldflags="{win_gui_flag}{ldflags} -linkmode external -extldflags \'{extldflags}\'"'
    )

    print(f"Running shared object build for {os_name} {arch}: {cmd_str}")
    agent_cmd_dir = core_dir / "cmd" / "agent"
    res = run_cmd(cmd_str, check=False, cwd=agent_cmd_dir, env=env, shell=True)
    if res.returncode != 0:
        log_error(f"Failed to build shared object for {os_name} {arch}")


# ---------------------------------------------------------------------------
# Target filter helpers
# ---------------------------------------------------------------------------

# Lightweight preset: linux/amd64 exe+so and windows/amd64 exe+dll.
LIGHTWEIGHT_TARGETS: frozenset[str] = frozenset(
    {
        "linux/amd64",
        "windows/amd64",
    }
)


def parse_targets(targets_str: str) -> frozenset[str]:
    """Parse a comma-separated 'os/arch' target string into a frozenset.

    Each token must be in the form 'OS/ARCH'. Case is normalised to lowercase.
    An empty string or None returns an empty frozenset (= build all targets).
    """
    if not targets_str:
        return frozenset()
    tokens = {t.strip().lower() for t in targets_str.split(",") if t.strip()}
    valid_os = {"linux", "windows"}
    valid_arch = {"amd64", "386", "arm", "arm64", "mips", "mips64", "riscv64", "ppc64"}
    for tok in tokens:
        parts = tok.split("/")
        if len(parts) != 2 or parts[0] not in valid_os or parts[1] not in valid_arch:
            log_error(
                f"Invalid target '{tok}'. Expected 'OS/ARCH', e.g. 'linux/amd64'. "
                f"Valid OS: {sorted(valid_os)}, valid ARCH: {sorted(valid_arch)}"
            )
    return frozenset(tokens)


def want_target(os_name: str, arch: str, target_filter: frozenset[str]) -> bool:
    """Return True if the given OS/arch combination should be built.

    An empty filter means 'build everything'.
    """
    if not target_filter:
        return True
    return f"{os_name}/{arch}" in target_filter


def resolve_target_filter(args: "argparse.Namespace") -> frozenset[str]:
    """Determine the effective target filter from CLI args and env vars.

    Priority (highest first):
      1. --lightweight flag
      2. EMP3R0R_LIGHTWEIGHT=1 env var
      3. --targets CLI option
      4. EMP3R0R_TARGETS env var
      5. Empty set (build all)
    """
    if getattr(args, "dynamic_agents", False):
        log_info("Dynamic agents: skipping prebuilt agent stubs; go_agent is shipped for build.py")
        return frozenset({"_dynamic/_dynamic"})

    if getattr(args, "lightweight", False) or os.environ.get(
        "EMP3R0R_LIGHTWEIGHT", "0"
    ).lower() in ("1", "true", "yes"):
        log_info(
            f"Lightweight build: restricting targets to {sorted(LIGHTWEIGHT_TARGETS)}"
        )
        return LIGHTWEIGHT_TARGETS

    raw = getattr(args, "targets", None) or os.environ.get("EMP3R0R_TARGETS", "")
    if raw:
        filt = parse_targets(raw)
        log_info(f"Target filter active: {sorted(filt)}")
        return filt

    return frozenset()  # build all


def resolve_output_path(output: str, temp_dir: pathlib.Path) -> pathlib.Path:
    """Resolve a build output path against the temporary staging directory.

    Callers may pass a bare filename (staged under temp_dir, as the full build
    does) or an absolute path (used by --build-payload to drop exactly one
    artefact where the caller asked for it).
    """
    out_file = pathlib.Path(output)
    if not out_file.is_absolute():
        out_file = temp_dir / out_file
    return out_file


def resolve_mod_opt(
    core_dir: pathlib.Path, go_bin: str, auto_vendor: bool = True
) -> str:
    """Return the ``-mod`` flag for a Go build.

    Uses the existing vendor/ tree when present. When it is absent and
    ``auto_vendor`` is set (the full build) the dependencies are vendored so
    the resulting tree is self-contained; a targeted --build-payload build
    passes ``auto_vendor=False`` and falls back to the module cache instead of
    rewriting the source tree for a single artefact.
    """
    vendor_dir = core_dir / "vendor"
    mod_txt = vendor_dir / "modules.txt"

    if vendor_dir.is_dir() and mod_txt.is_file():
        log_info("Using existing vendor/ directory for local modules")
        return "-mod=vendor"

    if not auto_vendor:
        log_info("vendor/ directory not found; using the Go module cache")
        return ""

    log_info(
        "vendor/ directory missing or incomplete, attempting to vendor dependencies..."
    )
    res = run_cmd([go_bin, "mod", "vendor"], check=False, cwd=core_dir)
    if res.returncode == 0:
        log_info("Successfully vendored modules")
        return "-mod=vendor"
    log_warn("go mod vendor failed; falling back to default Go module resolution")
    return ""


def resolve_garble() -> str:
    """Return the shell-quoted garble executable used for release builds.

    ``EMP3R0R_GARBLE`` (from ``--garble``) takes precedence over the builder
    image's garble, so a user can plug in a patched/forked binary that does not
    carry the vanilla garble fingerprint.
    """
    custom = os.environ.get("EMP3R0R_GARBLE", "").strip()
    candidate = os.path.expanduser(custom) if custom else "garble"
    garble = shutil.which(candidate)
    if not garble:
        if custom:
            log_error(f"Custom garble not found or not executable: {custom}")
        log_error("garble not found. It should be installed in the builder container.")
    if custom:
        log_info(f"Using custom garble: {garble}")
    else:
        log_info("Using garble for obfuscation")
    return shlex.quote(str(pathlib.Path(garble).resolve()))


def resolve_gobuild(
    go_bin: str, mod_opt: str, debug: bool, ldflags: str
) -> tuple[str, str, str]:
    """Resolve the Go build command and ldflags for the requested mode.

    Release builds are obfuscated with garble unless ``EMP3R0R_DISABLE_GARBLE``
    is set; debug builds (and garble-disabled release builds) use plain go and
    keep their symbols. Returns ``(gobuild_cmd, build_opt, ldflags)``.
    """
    if debug:
        return go_bin, f"build {mod_opt}".strip(), ldflags

    disable_garble = os.environ.get("EMP3R0R_DISABLE_GARBLE", "0").lower() in (
        "1",
        "true",
        "yes",
    )
    ldflags += " -s -w"
    if disable_garble:
        log_info("Garble disabled by EMP3R0R_DISABLE_GARBLE, using plain go build")
        return go_bin, f"build {mod_opt}".strip(), ldflags

    return resolve_garble(), f"-tiny -seed=random build {mod_opt}".strip(), ldflags


# ---------------------------------------------------------------------------
# Core build function
# ---------------------------------------------------------------------------


def build(
    arg1: str,
    temp_dir: pathlib.Path,
    core_dir: pathlib.Path,
    target_filter: frozenset[str] | None = None,
) -> None:
    """Build all emp3r0r components.

    Args:
        arg1: Build mode flag (``--debug``, ``--install``, ``--release``, …).
        temp_dir: Temporary staging directory for build artefacts.
        core_dir: Root of the ``core/`` source tree.
        target_filter: Set of ``'os/arch'`` strings that restrict which agent
            stubs and shared objects are built.  An empty set or ``None`` means
            build every target (default full build).
    """
    if target_filter is None:
        target_filter = frozenset()

    check_build_toolchain()
    go_bin = check_required_go()
    check_disk_space(core_dir)

    mod_opt = resolve_mod_opt(core_dir, go_bin)

    check_zig()
    assemble_smw(core_dir)
    record_malasada_stage0_size(core_dir)

    crystal_kit_dir = core_dir / "modules" / "Crystal-Kit"
    if crystal_kit_dir.is_dir():
        install_crystalpalace(crystal_kit_dir)

    magic_str = resolve_magic_string()
    version = get_version(core_dir)

    ldflags = (
        f"-v -X 'github.com/jm33-m0/emp3r0r/core/internal/def.MagicString={magic_str}' "
        f"-X 'github.com/jm33-m0/emp3r0r/core/internal/def.QUICKey={magic_str}' "
        f"-X 'github.com/jm33-m0/emp3r0r/core/internal/def.BuildVersion={version}'"
    )

    gobuild_cmd, build_opt, ldflags = resolve_gobuild(
        go_bin, mod_opt, arg1 == "--debug", ldflags
    )

    if target_filter:
        log_info(
            f"Active target filter: {sorted(target_filter)} — skipping all other stubs"
        )
    else:
        log_info("No target filter: building all platforms")

    # ── C2 server binaries (always built, no target filter) ──────────────────
    # C2 binaries always carry the full feature set so a single server serves
    # every agent flavour. `with_gvisor` is additionally required by the
    # operator-side tun2socks engine (internal/cc/base/tun2socks): it builds the
    # gVisor user-space TCP stack into the operator console.

    log_info("Building CC")
    env_cgo0 = os.environ.copy()
    env_cgo0["CGO_ENABLED"] = "0"
    cc_cmd = f"{go_bin} build {mod_opt} -tags '{ALL_AGENT_TAGS} with_gvisor' -buildvcs=false -o \"{temp_dir / 'cc.exe'}\" -ldflags=\"{ldflags}\""
    res = run_cmd(
        cc_cmd, check=False, cwd=core_dir / "cmd" / "cc", env=env_cgo0, shell=True
    )
    if res.returncode != 0:
        log_error("Failed to build CC")

    log_info("Building cat")
    cat_cmd = f"{go_bin} build {mod_opt} -tags '{ALL_AGENT_TAGS}' -buildvcs=false -o \"{temp_dir / 'cat.exe'}\" -ldflags=\"{ldflags}\""
    res = run_cmd(
        cat_cmd, check=False, cwd=core_dir / "cmd" / "cat", env=env_cgo0, shell=True
    )
    if res.returncode != 0:
        log_error("Failed to build cat")

    log_info("Building listener")
    listener_cmd = f"{go_bin} build {mod_opt} -tags '{ALL_AGENT_TAGS}' -buildvcs=false -o \"{temp_dir / 'listener.exe'}\" -ldflags=\"{ldflags}\""
    res = run_cmd(
        listener_cmd,
        check=False,
        cwd=core_dir / "cmd" / "listener",
        env=env_cgo0,
        shell=True,
    )
    if res.returncode != 0:
        log_error("Failed to build listener")

    if arg1 != "--debug":
        ldflags += " -buildid="

    pie_flags = "-buildmode=pie"
    ext_pie = "-static-pie"

    # Helper so call-sites stay readable.
    def _want(os_name: str, arch: str) -> bool:
        return want_target(os_name, arch, target_filter)

    # ── Linux agent stubs ────────────────────────────────────────────────────
    if _want("linux", "amd64"):
        build_agent_cgo(
            "amd64",
            "linux",
            "stub-amd64",
            pie_flags,
            ext_pie,
            arg1,
            ldflags,
            temp_dir,
            core_dir,
            gobuild_cmd,
            build_opt,
        )
    if _want("linux", "386"):
        build_agent_cgo(
            "386",
            "linux",
            "stub-386",
            pie_flags,
            ext_pie,
            arg1,
            ldflags,
            temp_dir,
            core_dir,
            gobuild_cmd,
            build_opt,
        )
    if _want("linux", "arm"):
        build_agent_pure(
            "arm",
            "linux",
            "stub-arm",
            "",
            "",
            arg1,
            ldflags,
            temp_dir,
            core_dir,
            gobuild_cmd,
            build_opt,
        )
    if _want("linux", "arm64"):
        build_agent_cgo(
            "arm64",
            "linux",
            "stub-arm64",
            pie_flags,
            ext_pie,
            arg1,
            ldflags,
            temp_dir,
            core_dir,
            gobuild_cmd,
            build_opt,
        )
    if _want("linux", "mips"):
        build_agent_pure(
            "mips",
            "linux",
            "stub-mips",
            "",
            "",
            arg1,
            ldflags,
            temp_dir,
            core_dir,
            gobuild_cmd,
            build_opt,
        )
    if _want("linux", "mips64"):
        build_agent_pure(
            "mips64",
            "linux",
            "stub-mips64",
            "",
            "",
            arg1,
            ldflags,
            temp_dir,
            core_dir,
            gobuild_cmd,
            build_opt,
        )
    if _want("linux", "riscv64"):
        build_agent_cgo(
            "riscv64",
            "linux",
            "stub-riscv64",
            pie_flags,
            ext_pie,
            arg1,
            ldflags,
            temp_dir,
            core_dir,
            gobuild_cmd,
            build_opt,
        )
    if _want("linux", "ppc64"):
        build_agent_pure(
            "ppc64",
            "linux",
            "stub-ppc64",
            "",
            "",
            arg1,
            ldflags,
            temp_dir,
            core_dir,
            gobuild_cmd,
            build_opt,
        )

    # ── Windows agent stubs ──────────────────────────────────────────────────
    if _want("windows", "amd64"):
        build_agent_pure(
            "amd64",
            "windows",
            "stub-win-amd64",
            "",
            "",
            arg1,
            ldflags,
            temp_dir,
            core_dir,
            gobuild_cmd,
            build_opt,
        )
    if _want("windows", "386"):
        build_agent_pure(
            "386",
            "windows",
            "stub-win-386",
            "",
            "",
            arg1,
            ldflags,
            temp_dir,
            core_dir,
            gobuild_cmd,
            build_opt,
        )
    if _want("windows", "arm64"):
        build_agent_pure(
            "arm64",
            "windows",
            "stub-win-arm64",
            "",
            "",
            arg1,
            ldflags,
            temp_dir,
            core_dir,
            gobuild_cmd,
            build_opt,
        )

    # ── Shared Objects ───────────────────────────────────────────────────────
    if _want("windows", "amd64"):
        build_shared_object(
            "amd64",
            "windows",
            "stub-win-amd64.dll",
            arg1,
            ldflags,
            temp_dir,
            core_dir,
            gobuild_cmd,
            build_opt,
        )
    if _want("windows", "386"):
        build_shared_object(
            "386",
            "windows",
            "stub-win-386.dll",
            arg1,
            ldflags,
            temp_dir,
            core_dir,
            gobuild_cmd,
            build_opt,
        )
    if _want("windows", "arm64"):
        build_shared_object(
            "arm64",
            "windows",
            "stub-win-arm64.dll",
            arg1,
            ldflags,
            temp_dir,
            core_dir,
            gobuild_cmd,
            build_opt,
        )
    if _want("linux", "amd64"):
        build_shared_object(
            "amd64",
            "linux",
            "stub-amd64.so",
            arg1,
            ldflags,
            temp_dir,
            core_dir,
            gobuild_cmd,
            build_opt,
        )
    if _want("linux", "386"):
        build_shared_object(
            "386",
            "linux",
            "stub-386.so",
            arg1,
            ldflags,
            temp_dir,
            core_dir,
            gobuild_cmd,
            build_opt,
        )
    if _want("linux", "arm"):
        build_shared_object(
            "arm",
            "linux",
            "stub-arm.so",
            arg1,
            ldflags,
            temp_dir,
            core_dir,
            gobuild_cmd,
            build_opt,
        )
    if _want("linux", "riscv64"):
        build_shared_object(
            "riscv64",
            "linux",
            "stub-riscv64.so",
            arg1,
            ldflags,
            temp_dir,
            core_dir,
            gobuild_cmd,
            build_opt,
        )

    # Modules are not compiled during installation. Buildable modules are
    # copied into the operator workspace, which takes precedence over this
    # installed tree, and are built there on demand with the shipped zig
    # toolchain.


def find_installed_prefix(prefix: str) -> pathlib.Path:
    detected = pathlib.Path(prefix)
    if not (detected / "lib" / "emp3r0r" / "emp3r0r-cc").is_file():
        for candidate in [pathlib.Path("/usr/local"), pathlib.Path("/usr")]:
            if (candidate / "lib" / "emp3r0r" / "emp3r0r-cc").is_file():
                detected = candidate
                break

    if not (detected / "lib" / "emp3r0r" / "emp3r0r-cc").is_file():
        log_error(
            "emp3r0r is not installed. Please run --install on the C2 server first"
        )

    return detected


def package_operator_bundle(prefix: str, core_dir: pathlib.Path) -> None:
    installed_prefix = find_installed_prefix(prefix)
    log_info(f"Using installed files from {installed_prefix}")

    # Make sure the pre-compile artefacts are present in the source tree before
    # collecting them; ``--package-operator`` may run on its own, without a
    # preceding full build.
    assemble_smw(core_dir)

    with tempfile.TemporaryDirectory(prefix="emp3r0r-operator-bundle-") as bundle_stage:
        stage_path = pathlib.Path(bundle_stage)
        kit_dir = stage_path / "emp3r0r-operator-kit"
        kit_dir.mkdir(parents=True, exist_ok=True)

        bin_src = installed_prefix / "bin" / "emp3r0r"
        lib_src = installed_prefix / "lib" / "emp3r0r"

        (kit_dir / "bin").mkdir(parents=True, exist_ok=True)
        (kit_dir / "lib" / "emp3r0r").mkdir(parents=True, exist_ok=True)

        if bin_src.exists():
            copy2_atomic(bin_src, kit_dir / "bin" / "emp3r0r")
        else:
            log_error("Failed to copy emp3r0r launcher")

        for binary in ["emp3r0r-cc", "emp3r0r-cat"]:
            src = lib_src / binary
            if src.exists():
                copy2_atomic(src, kit_dir / "lib" / "emp3r0r" / binary)
            else:
                log_error(f"Failed to copy {binary}")

        listener_src = installed_prefix / "bin" / "emp3r0r-listener"
        if listener_src.exists():
            copy2_atomic(listener_src, kit_dir / "bin" / "emp3r0r-listener")
        else:
            log_warn(f"emp3r0r-listener not found at {listener_src}; skipping")

        for name in ["build", "modules", "c_agent", "tmux", "zig", "nasm", "go", "garble", "go_agent"]:
            src_path = lib_src / name
            dst_path = kit_dir / "lib" / "emp3r0r" / name
            if src_path.is_dir():
                shutil.copytree(
                    src_path,
                    dst_path,
                    dirs_exist_ok=True,
                    copy_function=copy2_atomic,
                )
            elif src_path.is_file():
                copy2_atomic(src_path, dst_path)
            else:
                log_warn(f"{src_path} not found; operator package may be incomplete")

        # The installed build/ may predate the current source tree (e.g. a
        # --package-operator run after a source-only build), so refresh the
        # pre-compiled SilentMoonwalk object from the source tree as well.
        install_smw_syso(core_dir, kit_dir / "lib" / "emp3r0r" / "build")

        install_donut(kit_dir / "lib" / "emp3r0r", link_bin=False)
        install_proxy_ns(kit_dir / "lib" / "emp3r0r")

        # Copy Python installer directly from repo root
        root_install_py = core_dir.parent / "install.py"
        if root_install_py.is_file():
            copy2_atomic(root_install_py, kit_dir / "install.py")
            try:
                (kit_dir / "install.py").chmod(0o755)
            except Exception:
                pass
            log_info("Included install.py in operator kit")
        else:
            log_error(f"Root install.py not found at {root_install_py}")

        # Ship the container recipe as a plain `Dockerfile` so operators on
        # Windows -- where install.py cannot run -- can `docker build .` the
        # extracted kit without passing -f.
        operator_dockerfile = core_dir / "Dockerfile.operator"
        if operator_dockerfile.is_file():
            copy2_atomic(operator_dockerfile, kit_dir / "Dockerfile")
            log_info("Included operator Dockerfile in operator kit")
        else:
            log_warn(
                f"Operator Dockerfile not found at {operator_dockerfile}; "
                "the kit cannot be built as a container image"
            )

        operator_bundle_name = "emp3r0r-operator-kit.tar.zst"
        bundle_tar = core_dir / operator_bundle_name
        res = run_cmd(
            [
                "tar",
                "-I",
                "zstd",
                "-cpf",
                str(bundle_tar),
                "-C",
                str(stage_path),
                "emp3r0r-operator-kit",
            ],
            check=False,
        )
        if res.returncode != 0:
            log_error("Failed to create operator package")

        log_success(f"Created portable operator package: {bundle_tar}")
        log_success("Transfer to your operator machine, then:")
        log_success(
            f"  tar -I zstd -xpf {operator_bundle_name} && ./emp3r0r-operator-kit/install.py"
        )
        log_success("Or run the operator from a container (recommended on Windows):")
        log_success(
            "  install.py --operator-image builds and exports emp3r0r-operator-image.tar.zst"
        )
        log_success("  transfer it, then on the operator machine: docker load -i <file>")
        log_success("  Full operator guide: docs/OPERATOR.md")


def remove_obsolete_wireguard_config() -> None:
    """Remove the tmpfiles entry older installs used to create /var/run/wireguard.

    WireGuard now runs entirely in userspace (wireguard-go plus a gVisor
    netstack), so it needs neither a kernel TUN device nor the WireGuard socket
    directory; CAP_NET_ADMIN is only required by tun2socks, which creates a
    kernel TUN and installs routes. Deleting this emp3r0r-specific entry stops
    the host from recreating that directory on emp3r0r's behalf.
    /var/run/wireguard itself is left alone: it may belong to a real WireGuard
    installation.
    """
    stale = pathlib.Path("/etc/tmpfiles.d/emp3r0r-wireguard.conf")
    if IS_DRY_RUN:
        log_info(f"Would remove obsolete {stale}")
        return
    try:
        stale.unlink(missing_ok=True)
    except OSError as e:
        log_warn(f"Could not remove obsolete {stale}: {e}")


def do_install(prefix: str, temp_dir: pathlib.Path, core_dir: pathlib.Path) -> None:
    if (
        not IS_DRY_RUN
        and os.name != "nt"
        and hasattr(os, "geteuid")
        and os.geteuid() != 0
    ):
        log_error("You must be root to install emp3r0r")

    log_info(f"emp3r0r will be installed to {prefix}")

    if not shutil.which("tmux") and not IS_DRY_RUN:
        log_error("tmux not found")

    if shutil.which("tmux") or IS_DRY_RUN:
        res = run_cmd(["tmux", "has-session", "-t", "emp3r0r"], check=False)
        if res.returncode == 0 or IS_DRY_RUN:
            run_cmd(["tmux", "kill-session", "-t", "emp3r0r"], check=False)

    data_dir = pathlib.Path(prefix) / "lib" / "emp3r0r"
    bin_dir = pathlib.Path(prefix) / "bin"
    build_dir = data_dir / "build"

    if not IS_DRY_RUN:
        build_dir.mkdir(parents=True, exist_ok=True)
        bin_dir.mkdir(parents=True, exist_ok=True)

    if not IS_DRY_RUN:
        if (temp_dir / "tmux").is_dir():
            shutil.copytree(
                temp_dir / "tmux",
                data_dir / "tmux",
                dirs_exist_ok=True,
                copy_function=copy2_atomic,
            )
        if (temp_dir / "modules").is_dir():
            modules_dir = data_dir / "modules"
            if modules_dir.exists():
                shutil.rmtree(modules_dir)
            shutil.copytree(
                temp_dir / "modules",
                modules_dir,
                copy_function=copy2_atomic,
            )
        if (temp_dir / "c_agent").is_dir():
            shutil.copytree(
                temp_dir / "c_agent",
                data_dir / "c_agent",
                dirs_exist_ok=True,
                copy_function=copy2_atomic,
            )
        if (temp_dir / "go_agent").is_dir():
            shutil.copytree(
                temp_dir / "go_agent",
                data_dir / "go_agent",
                dirs_exist_ok=True,
                copy_function=copy2_atomic,
            )

        for stub in temp_dir.glob("stub*"):
            copy2_atomic(stub, build_dir / stub.name)

        # The SilentMoonwalk .syso is assembled by the pre-compile step into the
        # source tree; carry it into the prefix so the operator kit ships it too.
        install_smw_syso(core_dir, build_dir)

        tmux_conf = data_dir / "tmux" / ".tmux.conf"
        if tmux_conf.is_file():
            tmux_sh_dir = str(data_dir / "tmux" / "sh")
            content = tmux_conf.read_text(encoding="utf-8")
            content = content.replace("~/sh", tmux_sh_dir)
            write_text_atomic(tmux_conf, content)

        if (temp_dir / "cc.exe").is_file():
            (temp_dir / "cc.exe").chmod(0o755)
        if (temp_dir / "cat.exe").is_file():
            (temp_dir / "cat.exe").chmod(0o755)

        if (temp_dir / "emp3r0r").is_file():
            copy2_atomic(temp_dir / "emp3r0r", bin_dir / "emp3r0r")
            (bin_dir / "emp3r0r").chmod(0o755)
        if (temp_dir / "listener.exe").is_file():
            copy2_atomic(temp_dir / "listener.exe", bin_dir / "emp3r0r-listener")
            (bin_dir / "emp3r0r-listener").chmod(0o755)

        if (temp_dir / "cc.exe").is_file():
            copy2_atomic(temp_dir / "cc.exe", data_dir / "emp3r0r-cc")
            (data_dir / "emp3r0r-cc").chmod(0o755)
        if (temp_dir / "cat.exe").is_file():
            copy2_atomic(temp_dir / "cat.exe", data_dir / "emp3r0r-cat")
            (data_dir / "emp3r0r-cat").chmod(0o755)

    install_donut(data_dir)
    install_proxy_ns(data_dir, link_bin=True)
    # zig ships with emp3r0r so the C2 can build the C modules on the host.
    install_zig(data_dir)
    # nasm ships with emp3r0r so the Windows loader and Crystal-Kit can
    # assemble their SilentMoonwalk stubs on the operator host.
    install_nasm(data_dir)
    # Go ships with emp3r0r so the editable malasada producer can rebuild on
    # the operator host.
    install_go(data_dir)
    install_garble(data_dir)

    # The install tree is root-owned and read-only to operators; buildable
    # modules are copied into their workspace before they are used.
    secure_installed_path(data_dir, recursive=True)
    for name in ["emp3r0r", "emp3r0r-listener"]:
        binary_path = bin_dir / name
        if binary_path.exists():
            secure_installed_path(binary_path)

    is_container = (
        pathlib.Path("/.dockerenv").exists()
        or pathlib.Path("/run/.containerenv").exists()
    )

    if not is_container:
        # tun2socks creates a kernel TUN device and installs routes, so
        # emp3r0r-cc needs CAP_NET_ADMIN to use it without root. WireGuard
        # itself runs in userspace and needs no privileges; the
        # kernel-WireGuard socket directory is obsolete and cleaned up below.
        if shutil.which("setcap"):
            log_info("Setting cap_net_admin on emp3r0r-cc (for tun2socks)...")
            run_cmd(
                ["setcap", "cap_net_admin=eip", str(data_dir / "emp3r0r-cc")],
                check=False,
            )
        else:
            log_warn(
                "setcap not found; tun2socks will require running emp3r0r as root"
            )
        remove_obsolete_wireguard_config()

        cc_bin = data_dir / "emp3r0r-cc"
        bash_comp_dir = pathlib.Path("/etc/bash_completion.d")
        if bash_comp_dir.is_dir():
            res = run_cmd(
                [str(cc_bin), "completion", "bash"], check=False, capture_output=True
            )
            if res.returncode == 0 and res.stdout:
                try:
                    write_text_atomic(bash_comp_dir / "emp3r0r", res.stdout)
                    log_info(
                        "Installed Bash completion to /etc/bash_completion.d/emp3r0r"
                    )
                except OSError as e:
                    log_warn(
                        f"Could not install Bash completion (overwrite failed: {e}); continuing"
                    )
    else:
        log_info("Running inside container, skipping autocomplete setup")

    log_success("Installed emp3r0r, please check")


def do_uninstall(prefix: str) -> None:
    if os.geteuid() != 0:
        log_error("You must be root to uninstall emp3r0r")

    log_info(f"emp3r0r will be uninstalled from {prefix}")

    data_dir = pathlib.Path(prefix) / "lib" / "emp3r0r"
    bin_dir = pathlib.Path(prefix) / "bin"

    if data_dir.exists():
        shutil.rmtree(data_dir, ignore_errors=True)
    if (bin_dir / "emp3r0r").exists():
        (bin_dir / "emp3r0r").unlink(missing_ok=True)
    if (bin_dir / "emp3r0r-listener").exists():
        (bin_dir / "emp3r0r-listener").unlink(missing_ok=True)

    bash_comp = pathlib.Path("/etc/bash_completion.d/emp3r0r")
    bash_comp.unlink(missing_ok=True)

    for zsh_dir in [
        pathlib.Path("/usr/local/share/zsh/site-functions"),
        pathlib.Path("/usr/share/zsh/site-functions"),
        pathlib.Path("/usr/share/zsh/vendor-completions"),
        pathlib.Path.home() / ".zsh" / "completions",
    ]:
        zsh_comp = zsh_dir / "_emp3r0r"
        if zsh_comp.exists():
            zsh_comp.unlink(missing_ok=True)
            log_info(f"Removed Zsh completion from {zsh_dir}")

    remove_obsolete_wireguard_config()

    log_success("emp3r0r has been removed")


# Build artefacts that must not travel with the C agent source. The operator
# renders its own config/MagicString and builds the agent on demand, so a
# packaged build/ (or vendored .o/.a) would be stale, arch-specific, and could
# carry the packaging host's embedded config. Modules keep their built payloads;
# the C agent source is shipped as source only.
_C_AGENT_IGNORE = shutil.ignore_patterns(
    "build", "compile_commands.json", ".cache", "__pycache__", "*.o", "*.a"
)


_GO_AGENT_IGNORE = shutil.ignore_patterns(
    ".cache", "__pycache__", "*.o", "*.a", "*.so", "*.exe", "*.dll"
)


def prepare_go_agent_source(core_dir: pathlib.Path, temp_dir: pathlib.Path) -> None:
    """Copy the Go module and the single-payload builder into the kit.

    The installed tree is read-only; the operator mirrors this directory into
    the workspace so the detection loop can inspect and edit it, and generate
    can run build.py against the edited tree.
    """
    dst = temp_dir / "go_agent"
    if IS_DRY_RUN:
        log_warn("[DRY-RUN] would prepare go_agent source")
        return
    dst.mkdir(parents=True, exist_ok=True)
    for name in ["go.mod", "go.sum", "build.py"]:
        src = core_dir / name
        if src.is_file():
            copy2_atomic(src, dst / name)
    for name in ["cmd/agent", "internal", "lib", "pkg", "vendor"]:
        src = core_dir / name
        if src.is_dir():
            shutil.copytree(
                src,
                dst / name,
                dirs_exist_ok=True,
                copy_function=copy2_atomic,
                ignore=_GO_AGENT_IGNORE,
            )


def prepare_malasada_dependencies(temp_dir: pathlib.Path) -> None:
    """Resolve malasada's Go module dependencies into the staged module tree.

    The repository keeps only malasada's own source and go.mod/go.sum. Running
    ``go mod vendor`` on the staged copy gives the installed operator kit a
    self-contained offline build without committing third-party trees to git.
    """
    src_dir = temp_dir / "modules" / "malasada" / "src"
    if not (src_dir / "go.mod").is_file():
        return
    if IS_DRY_RUN:
        log_warn("[DRY-RUN] would resolve malasada Go dependencies")
        return
    go_root = locate_go_root()
    go_bin = str(go_root / "bin" / "go") if go_root is not None else shutil.which("go")
    if not go_bin:
        log_warn("Go was not found; skipping malasada dependency vendoring")
        return
    env = os.environ.copy()
    if go_root is not None:
        env["GOROOT"] = str(go_root)
    env["GOTOOLCHAIN"] = "local"
    log_info(f"Resolving malasada Go dependencies in {src_dir}...")
    res = run_cmd([go_bin, "mod", "vendor"], cwd=src_dir, env=env, check=False)
    if res.returncode != 0:
        log_error("Failed to resolve malasada Go dependencies with 'go mod vendor'")


def prepare_misc_files(core_dir: pathlib.Path, temp_dir: pathlib.Path) -> None:
    log_info("Preparing misc files")
    for name in ["tmux", "modules", "c_agent", "emp3r0r"]:
        src = core_dir / name
        if src.exists():
            if src.is_dir():
                shutil.copytree(
                    src,
                    temp_dir / name,
                    dirs_exist_ok=True,
                    copy_function=copy2_atomic,
                    ignore=_C_AGENT_IGNORE if name == "c_agent" else None,
                )
            else:
                copy2_atomic(src, temp_dir / name)

    prepare_malasada_dependencies(temp_dir)
    build_py = core_dir / "build.py"
    if build_py.exists():
        copy2_atomic(build_py, temp_dir / "build.py")
    prepare_go_agent_source(core_dir, temp_dir)


def create_tar(core_dir: pathlib.Path, temp_dir: pathlib.Path) -> None:
    prepare_misc_files(core_dir, temp_dir)
    log_info("Creating archive...")
    release_tar = core_dir / "emp3r0r.tar.zst"
    res = run_cmd(
        [
            "tar",
            "-I",
            "zstd",
            "-cpf",
            str(release_tar),
            "-C",
            str(temp_dir.parent),
            temp_dir.name,
        ],
        check=False,
    )
    if res.returncode != 0:
        log_error("Failed to create archive")
    log_success("Packaged emp3r0r")


# Payload kinds --build-payload can produce. Each maps to the same helper the
# full build uses for that artefact, so a single payload keeps the full
# build's toolchain, tags, ldflags, and per-build MagicString/Version.
PAYLOAD_KINDS = ("shared", "cgo", "pure")


def build_single_payload(args: argparse.Namespace) -> None:
    """Build exactly one agent payload to ``--payload-output``.

    Mirrors the full build flags for the requested artefact: the same Go
    toolchain/garble policy, the same zig cross-compiler (Linux glibc 2.17),
    tags, buildmode, and the ``MagicString``/``Version`` ldflags. Pass
    ``--payload-magic-string`` to match an already-built C2; otherwise a fresh
    per-build string is generated, exactly like the full build does.
    """
    core_dir = pathlib.Path(__file__).resolve().parent

    if not args.payload_output:
        log_error("--payload-output is required with --build-payload")

    go_bin = check_required_go()
    mod_opt = resolve_mod_opt(core_dir, go_bin, auto_vendor=False)

    kind = args.payload_kind
    if kind in ("shared", "cgo"):
        # These link against libc through zig; pure Go does not need a C compiler.
        check_zig()

    magic_str = (
        validate_build_value(args.payload_magic_string, "MagicString")
        if args.payload_magic_string
        else resolve_magic_string(persist=False)
    )
    version = get_version(core_dir)
    ldflags = (
        f"-v -X 'github.com/jm33-m0/emp3r0r/core/internal/def.MagicString={magic_str}' "
        f"-X 'github.com/jm33-m0/emp3r0r/core/internal/def.QUICKey={magic_str}' "
        f"-X 'github.com/jm33-m0/emp3r0r/core/internal/def.BuildVersion={version}'"
    )
    gobuild_cmd, build_opt, ldflags = resolve_gobuild(
        go_bin, mod_opt, args.payload_debug, ldflags
    )

    # Garble's -tiny build strips cgo //export symbols (including Run) from
    # Windows c-shared DLLs, so the loader's GetProcAddress("Run") fails with
    # Win32 error 127. Windows c-shared objects are consumed via exported C
    # entrypoints, so keep plain Go there while preserving the other release
    # flags. Linux .so keeps the garble path.
    if (
        args.payload_kind == "shared"
        and args.payload_os == "windows"
        and not args.payload_debug
    ):
        gobuild_cmd = go_bin
        build_opt = f"build {mod_opt}".strip()
        log_info(
            "Windows c-shared payload: garble disabled to preserve cgo //export symbols"
        )

    if not args.payload_debug:
        ldflags += " -buildid="

    arg1 = "--debug" if args.payload_debug else "--build"
    output = args.payload_output

    with tempfile.TemporaryDirectory(prefix="emp3r0r-payload-") as tmp_dir:
        temp_dir = pathlib.Path(tmp_dir)
        if kind == "shared":
            build_shared_object(
                args.payload_arch,
                args.payload_os,
                output,
                arg1,
                ldflags,
                temp_dir,
                core_dir,
                gobuild_cmd,
                build_opt,
            )
        elif kind == "cgo":
            build_agent_cgo(
                args.payload_arch,
                args.payload_os,
                output,
                "-buildmode=pie",
                "-static-pie",
                arg1,
                ldflags,
                temp_dir,
                core_dir,
                gobuild_cmd,
                build_opt,
            )
        elif kind == "pure":
            build_agent_pure(
                args.payload_arch,
                args.payload_os,
                output,
                "",
                "",
                arg1,
                ldflags,
                temp_dir,
                core_dir,
                gobuild_cmd,
                build_opt,
            )
        else:
            log_error(f"Unknown payload kind: {kind}")

    log_success(
        f"Built {kind} payload for {args.payload_os}/{args.payload_arch} at {output}"
    )


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="emp3r0r Core Build and Installation Script",
        epilog=agent_tag_reference(),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    group = parser.add_mutually_exclusive_group()
    group.add_argument(
        "--build",
        action="store_true",
        help="Build binaries and agent stubs in temp directory",
    )
    group.add_argument(
        "--install",
        action="store_true",
        help="Build binaries, install to prefix, package operator bundle",
    )
    group.add_argument(
        "--install-only",
        action="store_true",
        help="Skip build; install pre-built binaries",
    )
    group.add_argument(
        "--debug",
        action="store_true",
        help="Build with debug mode (no garble), install, package operator bundle",
    )
    group.add_argument(
        "--release", action="store_true", help="Build and package full release tarball"
    )
    group.add_argument(
        "--uninstall",
        action="store_true",
        help="Remove installed files and completions",
    )
    group.add_argument(
        "--package-operator",
        action="store_true",
        help="Package existing install into operator kit",
    )
    group.add_argument(
        "--build-payload",
        action="store_true",
        help=(
            "Build a single agent payload to --payload-output, using the same "
            "toolchain, tags, and ldflags as the full build"
        ),
    )

    # ── Agent feature selection ───────────────────────────────────────────────
    feat_group = parser.add_argument_group(
        "agent feature selection",
        "Each optional agent subsystem is opt-in via a with_<feature> tag. The "
        "default full build enables them all. Use --agent-tags to select an "
        "exact set, or --agent-slim for the minimal agent.",
    )
    feat_group.add_argument(
        "--agent-slim",
        action="store_true",
        default=False,
        help=(
            "Build the smallest agent: plain HTTP polling with crypto/tls and no "
            "optional subsystems. Ignored when --agent-tags is also given."
        ),
    )
    feat_group.add_argument(
        "--agent-tags",
        metavar="TAGS",
        default="",
        help=(
            "Exact space-separated feature tags for every agent payload, e.g. "
            "'with_quic with_utls'. Selects only those features; the default "
            "full build enables all of them. C2 binaries always keep the full "
            "set. See the tag reference below or --list-agent-tags."
        ),
    )
    parser.add_argument(
        "--garble",
        metavar="PATH",
        default="",
        help=(
            "Use this custom garble executable instead of the one on PATH, e.g. "
            "a patched build with a different fingerprint. Mirrors "
            "EMP3R0R_GARBLE."
        ),
    )
    parser.add_argument(
        "--list-agent-tags",
        action="store_true",
        help="Print the available agent feature tags and exit",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Print build and setup commands without executing them",
    )
    parser.add_argument(
        "--magic-string",
        metavar="VALUE",
        default="",
        help=(
            "MagicString (static pre-shared key) to embed. Overrides the value "
            "persisted in ~/.emp3r0r/magic_string and is saved there, so later "
            "builds reuse it without the flag."
        ),
    )

    # ── Target selection ─────────────────────────────────────────────────────
    tgt_group = parser.add_argument_group(
        "target selection",
        "Restrict which agent stubs/shared-objects are compiled. "
        "C2 binaries (cc, cat, listener) are always built.",
    )
    tgt_excl = tgt_group.add_mutually_exclusive_group()
    tgt_excl.add_argument(
        "--lightweight",
        action="store_true",
        default=False,
        help=(
            "Build only linux/amd64 and windows/amd64 exe/dll targets. "
            "Fastest preset — ideal for development or x86-64-only deployments. "
            "Equivalent to --targets linux/amd64,windows/amd64."
        ),
    )
    tgt_excl.add_argument(
        "--targets",
        metavar="OS/ARCH[,OS/ARCH,...]",
        default="",
        help=(
            "Comma-separated list of OS/arch targets to build, e.g. "
            "'linux/amd64,windows/amd64,windows/386'. "
            "Valid OS values: linux, windows. "
            "Valid arch values: amd64, 386, arm, arm64, mips, mips64, riscv64, ppc64."
        ),
    )

    # ── Single payload ───────────────────────────────────────────────────────
    parser.add_argument(
        "--dynamic-agents",
        action="store_true",
        default=False,
        help=(
            "Skip prebuilt agent stubs; the kit ships go_agent plus build.py and "
            "generate builds each payload on demand with its selected feature tags."
        ),
    )

    pay_group = parser.add_argument_group(
        "single payload",
        "Options for --build-payload. Builds exactly one agent artefact.",
    )
    pay_group.add_argument(
        "--payload-kind",
        choices=PAYLOAD_KINDS,
        default="shared",
        help="Artefact kind: shared=c-shared object, cgo=cgo executable, pure=pure Go executable",
    )
    pay_group.add_argument(
        "--payload-os",
        choices=["linux", "windows"],
        default="linux",
        help="Target OS for the payload (default: linux)",
    )
    pay_group.add_argument(
        "--payload-arch",
        default="amd64",
        help="Target arch for the payload (default: amd64)",
    )
    pay_group.add_argument(
        "--payload-output",
        default="",
        help="Output path (absolute) for the payload; required with --build-payload",
    )
    pay_group.add_argument(
        "--payload-debug",
        action="store_true",
        help="Build the payload without garble/stripping",
    )
    pay_group.add_argument(
        "--payload-magic-string",
        default="",
        help=(
            "MagicString to embed via ldflags so the payload interoperates with "
            "an already-built C2; random when omitted"
        ),
    )

    return parser.parse_args()


def main() -> None:
    args = parse_args()

    if getattr(args, "list_agent_tags", False):
        print(agent_tag_reference())
        return

    global IS_DRY_RUN
    if args.dry_run:
        IS_DRY_RUN = True
        os.environ["EMP3R0R_DRY_RUN"] = "1"

    global AGENT_EXTRA_TAGS
    AGENT_EXTRA_TAGS = resolve_agent_tags(args)
    if AGENT_EXTRA_TAGS:
        log_info(f"Agent build tags: {AGENT_EXTRA_TAGS}")

    # A --magic-string value is equivalent to EMP3R0R_MAGIC_STRING and is
    # persisted by resolve_magic_string, so later builds can omit it.
    if args.magic_string:
        os.environ["EMP3R0R_MAGIC_STRING"] = args.magic_string

    if args.garble:
        os.environ["EMP3R0R_GARBLE"] = args.garble

    core_dir = pathlib.Path(__file__).resolve().parent
    prefix = os.environ.get("PREFIX", "/usr/local")

    if args.uninstall:
        do_uninstall(prefix)
        return

    if args.package_operator:
        package_operator_bundle(prefix, core_dir)
        return

    if args.build_payload:
        build_single_payload(args)
        return

    mode = "--install"
    if args.release:
        mode = "--release"
    elif args.debug:
        mode = "--debug"
    elif args.build:
        mode = "--build"
    elif args.install_only:
        mode = "--install-only"

    # Resolve which agent targets to build (may be an empty set = all).
    target_filter = resolve_target_filter(args)

    with tempfile.TemporaryDirectory(prefix="emp3r0r-build-") as tmp_dir:
        temp_dir = pathlib.Path(tmp_dir)

        if mode == "--release":
            build(mode, temp_dir, core_dir, target_filter)
            create_tar(core_dir, temp_dir)
        elif mode == "--build":
            build(mode, temp_dir, core_dir, target_filter)
        elif mode == "--install-only":
            do_install(prefix, temp_dir, core_dir)
            package_operator_bundle(prefix, core_dir)
        elif mode in ("--install", "--debug"):
            build(mode, temp_dir, core_dir, target_filter)
            prepare_misc_files(core_dir, temp_dir)
            do_install(prefix, temp_dir, core_dir)
            package_operator_bundle(prefix, core_dir)


if __name__ == "__main__":
    main()
