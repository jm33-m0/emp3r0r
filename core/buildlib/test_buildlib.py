from __future__ import annotations

"""Unit tests for core/buildlib and drift checks against standalone install.py."""

import importlib.util
import os
import pathlib
import subprocess
import sys
import unittest

CORE_DIR = pathlib.Path(__file__).resolve().parent.parent
REPO_ROOT = CORE_DIR.parent

if str(CORE_DIR) not in sys.path:
    sys.path.insert(0, str(CORE_DIR))

from buildlib import agents, common, packaging, toolchains  # noqa: E402


def _load_install_module():
    spec = importlib.util.spec_from_file_location(
        "emp3r0r_install_script", REPO_ROOT / "install.py"
    )
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class BuildlibTests(unittest.TestCase):
    def test_install_py_agent_tags_in_sync(self) -> None:
        install_mod = _load_install_module()
        self.assertEqual(common.ALL_AGENT_TAGS, install_mod.ALL_AGENT_TAGS)
        self.assertEqual(common.SLIM_AGENT_TAGS, install_mod.SLIM_AGENT_TAGS)
        self.assertEqual(common.AGENT_TAG_DOCS, install_mod.AGENT_TAG_DOCS)
        for tag in common.AGENT_TAG_DOCS:
            self.assertIn(tag, common.agent_tag_reference())
            self.assertIn(tag, install_mod.agent_tag_reference())

    def test_agent_extra_tags_propagation(self) -> None:
        prev = common.AGENT_EXTRA_TAGS
        try:
            common.AGENT_EXTRA_TAGS = "with_quic with_utls"
            self.assertEqual(
                agents.agent_build_tags("release"),
                "netgo release agent with_quic with_utls",
            )
            self.assertEqual(
                agents.agent_build_tags("--debug"),
                "netgo agent with_quic with_utls",
            )
            self.assertEqual(
                agents.agent_shared_tags("release"),
                "release emp3r0r_so with_quic with_utls",
            )
            self.assertEqual(
                agents.agent_shared_tags("--debug"),
                "emp3r0r_so with_quic with_utls",
            )
        finally:
            common.AGENT_EXTRA_TAGS = prev

    def test_parse_targets_and_want_target(self) -> None:
        selected = agents.parse_targets("linux/amd64,windows/amd64")
        self.assertTrue(agents.want_target("linux", "amd64", selected))
        self.assertTrue(agents.want_target("windows", "amd64", selected))
        self.assertFalse(agents.want_target("linux", "arm64", selected))

    def test_build_py_cli_smoke(self) -> None:
        res = subprocess.run(
            [sys.executable, str(CORE_DIR / "build.py"), "--list-agent-tags"],
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertIn("with_quic", res.stdout)
        self.assertIn(common.ALL_AGENT_TAGS, res.stdout)

    def test_submodules_importable(self) -> None:
        self.assertTrue(callable(toolchains.check_required_go))
        self.assertTrue(callable(packaging.package_operator_bundle))

    def test_version_and_magic_string_helpers(self) -> None:
        version = common.get_version(CORE_DIR)
        self.assertRegex(version, r"^[A-Za-z0-9._:+/-]+-\d{10}$")
        prev = os.environ.get("EMP3R0R_MAGIC_STRING")
        try:
            os.environ["EMP3R0R_MAGIC_STRING"] = "regression-magic"
            self.assertEqual(common.resolve_magic_string(persist=False), "regression-magic")
        finally:
            if prev is None:
                os.environ.pop("EMP3R0R_MAGIC_STRING", None)
            else:
                os.environ["EMP3R0R_MAGIC_STRING"] = prev


if __name__ == "__main__":
    unittest.main()
