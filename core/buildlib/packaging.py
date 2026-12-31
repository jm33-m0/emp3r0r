from __future__ import annotations

"""Installation, uninstallation, operator kit packaging, and release tarballs."""

import os
import pathlib
import shutil
import subprocess
import tempfile
import time

from . import common
from .common import (
    copy2_atomic,
    log_error,
    log_info,
    log_success,
    log_warn,
    run_cmd,
    secure_installed_path,
    write_text_atomic,
)
from .toolchains import (
    assemble_smw,
    install_donut,
    install_garble,
    install_go,
    install_nasm,
    install_proxy_ns,
    install_smw_syso,
    install_zig,
    locate_go_root,
)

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
    if common.IS_DRY_RUN:
        log_info(f"Would remove obsolete {stale}")
        return
    try:
        stale.unlink(missing_ok=True)
    except OSError as e:
        log_warn(f"Could not remove obsolete {stale}: {e}")


def do_install(prefix: str, temp_dir: pathlib.Path, core_dir: pathlib.Path) -> None:
    if (
        not common.IS_DRY_RUN
        and os.name != "nt"
        and hasattr(os, "geteuid")
        and os.geteuid() != 0
    ):
        log_error("You must be root to install emp3r0r")

    log_info(f"emp3r0r will be installed to {prefix}")

    if not shutil.which("tmux") and not common.IS_DRY_RUN:
        log_error("tmux not found")

    if shutil.which("tmux") or common.IS_DRY_RUN:
        res = run_cmd(["tmux", "has-session", "-t", "emp3r0r"], check=False)
        if res.returncode == 0 or common.IS_DRY_RUN:
            run_cmd(["tmux", "kill-session", "-t", "emp3r0r"], check=False)

    data_dir = pathlib.Path(prefix) / "lib" / "emp3r0r"
    bin_dir = pathlib.Path(prefix) / "bin"
    build_dir = data_dir / "build"

    if not common.IS_DRY_RUN:
        build_dir.mkdir(parents=True, exist_ok=True)
        bin_dir.mkdir(parents=True, exist_ok=True)

    if not common.IS_DRY_RUN:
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
    if common.IS_DRY_RUN:
        log_warn("[DRY-RUN] would prepare go_agent source")
        return
    dst.mkdir(parents=True, exist_ok=True)
    for name in ["go.mod", "go.sum", "build.py"]:
        src = core_dir / name
        if src.is_file():
            copy2_atomic(src, dst / name)
    for name in ["buildlib", "cmd/agent", "internal", "lib", "pkg", "vendor"]:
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
    if common.IS_DRY_RUN:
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
