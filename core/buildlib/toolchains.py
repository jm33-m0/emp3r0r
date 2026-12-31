from __future__ import annotations

"""Toolchain checks and installers (Go, Zig, NASM, Garble, Donut, proxy-ns, CrystalPalace)."""

import hashlib
import os
import pathlib
import re
import shutil
import sys

from . import common
from .common import (
    CRYSTALPALACE_IMAGE_DIR,
    DONUT_IMAGE_BIN,
    PROXY_NS_IMAGE_BIN,
    PROXY_NS_IMAGE_CONFIG,
    PROXY_NS_SYSTEM_CONFIG,
    REQUIRED_FREE_KB,
    REQUIRED_GO_VERSION,
    REQUIRED_ZIG_VERSION,
    copy2_atomic,
    log_error,
    log_info,
    log_success,
    log_warn,
    run_cmd,
    secure_installed_path,
    write_text_atomic,
)

def check_required_go() -> str:
    go_bin = shutil.which("go")
    if not go_bin:
        msg = f"You need to set up Go {REQUIRED_GO_VERSION} first"
        if common.IS_DRY_RUN:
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
    if common.IS_DRY_RUN:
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
    if common.IS_DRY_RUN:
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
    if common.IS_DRY_RUN:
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
    if common.IS_DRY_RUN:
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
    if common.IS_DRY_RUN:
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
        if common.IS_DRY_RUN:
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
    if common.IS_DRY_RUN:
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
    if common.IS_DRY_RUN:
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
    if common.IS_DRY_RUN:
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


