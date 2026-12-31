from __future__ import annotations

"""Agent feature-tag resolution, target filtering, and Go/CGO/shared-object builds."""

import argparse
import os
import pathlib
import shlex
import shutil

from . import common
from .common import (
    ALL_AGENT_TAGS,
    SLIM_AGENT_TAGS,
    get_version,
    log_error,
    log_info,
    log_warn,
    resolve_magic_string,
    run_cmd,
)
from .toolchains import (
    assemble_smw,
    check_build_toolchain,
    check_disk_space,
    check_required_go,
    check_zig,
    install_crystalpalace,
    record_malasada_stage0_size,
)

def agent_build_tags(mode: str) -> str:
    """Build tags for agent executables (cgo and pure Go).

    The full feature set is the default so an untagged build keeps every
    transport; ``--agent-slim``/``--agent-tags`` add the requested tags.
    """
    base = "netgo agent" if mode == "--debug" else "netgo release agent"
    return f"{base} {common.AGENT_EXTRA_TAGS}" if common.AGENT_EXTRA_TAGS else base


def agent_shared_tags(mode: str) -> str:
    """Build tags for the agent c-shared object (Linux .so / Windows DLL)."""
    base = "emp3r0r_so" if mode == "--debug" else "release emp3r0r_so"
    return f"{base} {common.AGENT_EXTRA_TAGS}" if common.AGENT_EXTRA_TAGS else base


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


