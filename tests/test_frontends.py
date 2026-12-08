"""The shared tool layer, the CLI, the MCP server and the Hermes plugin."""

import asyncio
import importlib.util
import json
import os
import shutil
import sys
import types

import pytest

from canspect import cli, tools
from canspect.paths import CanSpectError

from conftest import engine_frames, write_candump

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


@pytest.fixture
def log(tmp_path):
    return write_candump(tmp_path / "drive.log", engine_frames(50))


# --- tools.call --------------------------------------------------------------------
def test_call_checks_arguments(log, dbc):
    with pytest.raises(CanSpectError, match="Unknown argument"):
        tools.call("can_info", {"path": log, "bogus": 1})
    with pytest.raises(CanSpectError, match="needs: dbc, message"):
        tools.call("can_decode", {"path": log})
    with pytest.raises(CanSpectError, match="'offset' must be an integer"):
        tools.call("can_info", {"path": log, "offset": 1.5})
    with pytest.raises(CanSpectError, match="'start_s' must be a finite number"):
        tools.call("can_info", {"path": log, "start_s": float("nan")})
    with pytest.raises(CanSpectError, match="number of seconds"):
        tools.call("can_info", {"path": log, "start_s": True})
    with pytest.raises(CanSpectError, match="'overwrite' must be true or false"):
        tools.call("can_export", {"path": log, "out": log + ".csv", "overwrite": "yes"})
    with pytest.raises(CanSpectError, match="not a CAN ID"):
        tools.call("can_export", {"path": log, "out": log + ".csv", "ids": ["123"[::-1] + "z"]})
    with pytest.raises(CanSpectError, match="Unknown tool"):
        tools.call("can_send", {"path": log})
    with pytest.raises(CanSpectError, match="must end in"):
        tools.call("can_info", {"path": dbc})


def test_call_runs_path_checks_before_reading_and_writing(log, dbc, tmp_path):
    seen = []

    def deny_read(p):
        seen.append(p)
        if p.endswith(".dbc"):
            raise CanSpectError("read denied")

    with pytest.raises(CanSpectError, match="read denied"):
        tools.call("can_stats", {"path": log, "dbc": dbc}, check_read=deny_read)
    assert seen == [os.path.abspath(log), os.path.abspath(dbc)]

    def deny_write(p):
        raise CanSpectError("write denied")
    out = tmp_path / "o.csv"
    with pytest.raises(CanSpectError, match="write denied"):
        tools.call("can_export", {"path": log, "out": str(out)}, check_write=deny_write)
    assert not out.exists()


def test_schemas_are_closed():
    for s in tools.SCHEMAS:
        assert s["parameters"]["additionalProperties"] is False
        assert set(s["parameters"]["required"]) <= set(s["parameters"]["properties"])


def test_result_cap(log, dbc, monkeypatch):
    from canspect import core
    monkeypatch.setattr(core, "MAX_RESULT_CHARS", 500)
    with pytest.raises(CanSpectError, match="over the 500 limit"):
        tools.call("can_info", {"path": log})


# --- CLI ---------------------------------------------------------------------------
def test_cli(log, dbc, capsys, tmp_path):
    assert cli.main(["info", log, "--dbc", dbc]) == 0
    r = json.loads(capsys.readouterr().out)
    assert r["ids"]["items"][0]["message"] == "Engine"
    assert cli.main(["decode", log, "Engine", "--dbc", dbc, "--signals", "Gear", "--max-points", "4",
                     "--mode", "decimate"]) == 0
    assert len(json.loads(capsys.readouterr().out)["signals"][0]["points"]) <= 4
    assert cli.main(["stats", log, "--dbc", dbc, "--messages", "0x123"]) == 0
    assert json.loads(capsys.readouterr().out)["messages"]["items"][0]["frames"] == 50
    out = str(tmp_path / "o.csv")
    assert cli.main(["export", log, out, "--dbc", dbc, "--message", "Engine"]) == 0
    assert cli.main(["export", log, out]) == 2
    assert "exists; pass overwrite=true" in capsys.readouterr().err
    assert cli.main(["export", log, out, "--overwrite"]) == 0


# --- MCP ---------------------------------------------------------------------------
def _text(res):
    """MCPServer.call_tool returns content blocks (and maybe structured output)."""
    blocks = res[0] if isinstance(res, tuple) else res
    if hasattr(blocks, "content"):
        blocks = blocks.content
    return blocks[0].text


def test_mcp_tools(log, dbc):
    pytest.importorskip("mcp")
    from canspect import mcp_server
    server = mcp_server.build()

    async def go():
        listed = await server.list_tools()
        names = {t.name: t for t in listed}
        assert set(names) == {"can_info", "can_decode", "can_stats", "can_export"}
        assert names["can_info"].annotations.read_only_hint is True
        assert names["can_export"].annotations.read_only_hint is False
        return await server.call_tool("can_decode", {"path": log, "dbc": dbc, "message": 0x123,
                                                     "signals": ["Gear"]})
    res = asyncio.run(go())
    assert json.loads(_text(res))["signals"][0]["count"] == 50

    async def bad():
        return await server.call_tool("can_decode", {"path": log, "dbc": dbc, "message": "Nope"})
    from mcp.server.mcpserver.exceptions import ToolError
    with pytest.raises(ToolError, match="No message 'Nope'"):
        asyncio.run(bad())


def test_mcp_stdio_round_trip(log, dbc, tmp_path):
    pytest.importorskip("mcp")
    from mcp import ClientSession, StdioServerParameters
    from mcp.client.stdio import stdio_client

    exe = shutil.which("canspect-mcp", path=os.path.dirname(sys.executable))
    cmd, args = (exe, []) if exe else (sys.executable, ["-m", "canspect.mcp_server"])

    async def go():
        params = StdioServerParameters(command=cmd, args=args, env={**os.environ, "HOME": str(tmp_path)})
        async with stdio_client(params) as (r, w):
            async with ClientSession(r, w) as s:
                init = await s.initialize()
                listed = (await s.list_tools()).tools
                stats = await s.call_tool("can_stats", {"path": log, "dbc": dbc})
                bad = await s.call_tool("can_info", {"path": str(tmp_path / "missing.log")})
                return init, listed, stats, bad

    init, listed, stats, bad = asyncio.run(go())
    assert init.server_info.name == "canspect"
    assert {t.name for t in listed} == {"can_info", "can_decode", "can_stats", "can_export"}
    assert json.loads(stats.content[0].text)["messages"]["items"][0]["name"] == "Engine"
    assert bad.is_error is True and "File not found" in bad.content[0].text


# --- Hermes plugin -----------------------------------------------------------------
def _load_plugin(monkeypatch, file_safety=None):
    if file_safety is not None:
        agent = types.ModuleType("agent")
        agent.file_safety = file_safety
        monkeypatch.setitem(sys.modules, "agent", agent)
        monkeypatch.setitem(sys.modules, "agent.file_safety", file_safety)
    spec = importlib.util.spec_from_file_location(
        "canspect_hermes", os.path.join(ROOT, "hermes", "__init__.py"),
        submodule_search_locations=[os.path.join(ROOT, "hermes")])
    mod = importlib.util.module_from_spec(spec)
    monkeypatch.setitem(sys.modules, "canspect_hermes", mod)
    spec.loader.exec_module(mod)
    registered = {}

    class Ctx:
        def register_tool(self, name, toolset, schema, handler, **kw):
            registered[name] = (toolset, schema, handler)
    mod.register(Ctx())
    return registered


def test_hermes_registers_four_tools(monkeypatch, log, dbc):
    reg = _load_plugin(monkeypatch)
    assert set(reg) == {"can_info", "can_decode", "can_stats", "can_export"}
    toolset, schema, handler = reg["can_info"]
    assert toolset == "canspect" and schema["name"] == "can_info"
    out = json.loads(handler({"path": log, "dbc": dbc}))
    assert out["ids"]["items"][0]["message"] == "Engine"
    assert json.loads(handler("not a dict"))["ok"] is False


def test_hermes_denylists(monkeypatch, log, dbc, tmp_path):
    fs = types.ModuleType("agent.file_safety")
    fs.get_read_block_error = lambda p: "Access denied: secret" if "secret" in p else None
    fs.get_write_denied_error = lambda p, verb="Write": f"{verb} denied: protected" if "prot" in p else None
    reg = _load_plugin(monkeypatch, fs)
    stats = reg["can_stats"][2]
    export = reg["can_export"][2]

    secret = tmp_path / "secret.dbc"
    secret.write_text(open(dbc).read())
    assert json.loads(stats({"path": log, "dbc": str(secret)}))["error"] == "Access denied: secret"
    r = json.loads(export({"path": log, "out": str(tmp_path / "prot.csv")}))
    assert r == {"ok": False, "error": "Export denied: protected"}
    assert not (tmp_path / "prot.csv").exists()
    ok = json.loads(export({"path": log, "out": str(tmp_path / "fine.csv")}))
    assert ok["rows"] == 50


def test_hermes_denylist_failure_refuses(monkeypatch, log):
    fs = types.ModuleType("agent.file_safety")

    def broken(p):
        raise RuntimeError("x")
    fs.get_read_block_error = broken
    reg = _load_plugin(monkeypatch, fs)
    r = json.loads(reg["can_info"][2]({"path": log}))
    assert "read denylist check failed" in r["error"]


def test_plugin_yaml_matches_schemas():
    text = open(os.path.join(ROOT, "hermes", "plugin.yaml"), encoding="utf-8").read()
    for s in tools.SCHEMAS:
        assert f"  - {s['name']}" in text
