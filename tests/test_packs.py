"""Fixture runner for membrane packs.

Runs every pack's fixtures.json against its Lasso plugin. Uses the REAL
mcp-gateway base classes when available (set LASSO_GATEWAY_PATH to a checkout
of lasso-security/mcp-gateway, or pip-install mcp-gateway); falls back to a
minimal context shim otherwise so the policy logic is still exercised.

A fixture with expect "block" that gets allowed is a FAILURE of the pack's
entire purpose — these tests are the pack's contract.

Run:  python3 tests/test_packs.py
"""
from __future__ import annotations

import importlib.util
import json
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

_lasso_path = os.environ.get("LASSO_GATEWAY_PATH")
if _lasso_path and _lasso_path not in sys.path:
    sys.path.insert(0, _lasso_path)

try:
    from mcp_gateway.plugins.base import PluginContext  # real class
    REAL_BASE = True
except ImportError:
    REAL_BASE = False

    class PluginContext:  # minimal shim matching the verified interface
        def __init__(self, server_name, capability_type, capability_name,
                     arguments=None, response=None, mcp_context=None):
            self.server_name = server_name
            self.capability_type = capability_type
            self.capability_name = capability_name
            self.arguments = arguments
            self.response = response
            self.mcp_context = mcp_context


def _load_plugin_module(pack_dir: Path):
    spec = importlib.util.spec_from_file_location(
        f"membrane_{pack_dir.name.replace('-', '_')}", pack_dir / "lasso" / "plugin.py"
    )
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _plugin_class(mod):
    for obj in vars(mod).values():
        if isinstance(obj, type) and getattr(obj, "plugin_type", None) == "guardrail" \
                and obj.__module__ == mod.__name__:
            return obj
    raise AssertionError("no guardrail plugin class found")


def run_pack(pack_dir: Path) -> tuple[int, int]:
    data = json.loads((pack_dir / "fixtures" / "fixtures.json").read_text())
    mod = _load_plugin_module(pack_dir)
    passed = failed = 0
    for fx in data["fixtures"]:
        plugin = _plugin_class(mod)()          # fresh instance per fixture:
        plugin.load(data["config"])            # rate-limit state must not leak
        repeats = int(fx.get("repeat", 1))
        results = []
        for _ in range(repeats):
            ctx = PluginContext(
                server_name="fixture", capability_type="tool",
                capability_name=fx["tool_name"], arguments=fx["arguments"],
            )
            results.append(plugin.process_request(ctx))
        checks = []
        first_expect = fx["expect"]
        checks.append((first_expect, results[0]))
        if "expect_last" in fx:
            checks.append((fx["expect_last"], results[-1]))
        ok = True
        for expect, result in checks:
            blocked = result is None
            if (expect == "block") != blocked:
                ok = False
        status = "PASS" if ok else "FAIL"
        if ok:
            passed += 1
        else:
            failed += 1
        print(f"  [{status}] {data['pack']}/{fx['name']}")
    return passed, failed


def main() -> int:
    print(f"membrane-packs fixture runner (real lasso base: {REAL_BASE})")
    total_pass = total_fail = 0
    for pack_dir in sorted((ROOT / "packs").iterdir()):
        if (pack_dir / "fixtures" / "fixtures.json").exists():
            p, f = run_pack(pack_dir)
            total_pass += p
            total_fail += f
    print(f"TOTAL: {total_pass} pass, {total_fail} fail")
    return 0 if total_fail == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
