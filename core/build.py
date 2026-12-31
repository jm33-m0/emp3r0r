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
import os
import pathlib
import sys
import tempfile

from buildlib import common
from buildlib.agents import (
    build,
    build_agent_cgo,
    build_agent_pure,
    build_shared_object,
    resolve_agent_tags,
    resolve_gobuild,
    resolve_mod_opt,
    resolve_target_filter,
)
from buildlib.common import (
    REQUIRED_GO_VERSION,
    REQUIRED_ZIG_VERSION,
    agent_tag_reference,
    get_version,
    log_error,
    log_info,
    log_success,
    resolve_magic_string,
    validate_build_value,
)
from buildlib.packaging import (
    create_tar,
    do_install,
    do_uninstall,
    package_operator_bundle,
    prepare_misc_files,
)
from buildlib.toolchains import (
    check_required_go,
    check_zig,
)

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

    if args.dry_run:
        common.IS_DRY_RUN = True
        os.environ["EMP3R0R_DRY_RUN"] = "1"

    common.AGENT_EXTRA_TAGS = resolve_agent_tags(args)
    if common.AGENT_EXTRA_TAGS:
        log_info(f"Agent build tags: {common.AGENT_EXTRA_TAGS}")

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
