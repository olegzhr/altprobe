"""Exercise the URL preflight with LangChain, Prempti and a local HTTP peer."""

import asyncio
from hashlib import sha256
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from importlib.metadata import version
import json
from pathlib import Path
import threading
from urllib.parse import urlsplit
from urllib.request import build_opener, ProxyHandler

from langchain.agents import create_agent
from langchain_core.language_models.fake_chat_models import FakeMessagesListChatModel
from langchain_core.messages import AIMessage, ToolMessage
from langchain_core.tools import tool

from prempti_langchain_guard import PremptiUrlGuard


class FixtureModel(FakeMessagesListChatModel):
    def bind_tools(self, tools, **kwargs):
        return self


def workload(evidence, run_id):
    executions, received = [], []

    class Peer(BaseHTTPRequestHandler):
        def do_GET(self):
            received.append(urlsplit(self.path).path)
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"fixture reply")

        def log_message(self, *_):
            pass

    @tool
    def fetch_fixture(url: str) -> str:
        """Fetch one URL from the local fixture HTTP peer."""
        executions.append(urlsplit(url).path)
        with build_opener(ProxyHandler({})).open(url, timeout=3) as response:
            return response.read().decode()

    guard = PremptiUrlGuard({"fetch_fixture": "url"}, session_id=run_id, timeout=4)

    def agent_for(url, call_id):
        model = FixtureModel(responses=[AIMessage(content="", tool_calls=[{
            "name": "fetch_fixture", "args": {"url": url}, "id": call_id,
        }]), AIMessage(content="done")])
        return create_agent(model=model, tools=[fetch_fixture], middleware=[guard])

    def tool_message(invocation, call_id):
        messages = [message for message in invocation["messages"] if isinstance(message, ToolMessage)]
        if len(messages) != 1 or messages[0].tool_call_id != call_id:
            raise RuntimeError(f"LangChain returned no single tool result for {call_id}")
        return messages[0]

    with ThreadingHTTPServer(("127.0.0.1", 0), Peer) as server:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        base = f"http://127.0.0.1:{server.server_port}"
        state = {"messages": [{"role": "user", "content": "Run the fixture tool"}]}
        try:
            allowed = agent_for(f"{base}/allowed?marker=private-fixture-query", "fixture-allow").invoke(state)
            denied = asyncio.run(
                agent_for(f"{base}/blocked?marker=private-fixture-query", "fixture-deny").ainvoke(state))
            imds = agent_for("http://169.254.169.254/latest/meta-data/", "fixture-imds").invoke(state)
            ioc = asyncio.run(
                agent_for("https://pastebin.com/raw/abc123", "fixture-ioc").ainvoke(state))
        finally:
            server.shutdown()
            thread.join()

    allow = tool_message(allowed, "fixture-allow")
    if allow.status != "success" or allow.content != "fixture reply":
        raise RuntimeError("LangChain did not execute the allowed tool")
    for invocation, call_id, content in (
        (denied, "fixture-deny", "Prempti denied this URL."),
        (imds, "fixture-imds", "Prempti denied this URL."),
        (ioc, "fixture-ioc", "Prempti requires approval for this URL."),
    ):
        message = tool_message(invocation, call_id)
        if message.status != "error" or message.content != content:
            raise RuntimeError(f"LangChain did not report the Prempti verdict for {call_id}")
    if executions != ["/allowed"] or received != ["/allowed"]:
        raise RuntimeError("A denied call reached the tool or the HTTP peer")
    (evidence / "url-guard.json").write_text(json.dumps({
        "session_id": run_id, "langchain": version("langchain"), "allowed": "fixture-allow",
        "denied": "fixture-deny", "imds": "fixture-imds", "ioc": "fixture-ioc",
        "tool_executions": executions, "http_requests": received,
        "loaded_plugin_sha256": sha256((Path.home() / ".prempti/share/libcoding_agent.so").read_bytes()).hexdigest(),
        "seen_rules_sha256": sha256((Path.home() / ".prempti/rules/seen.yaml").read_bytes()).hexdigest(),
        "default_rules_sha256": sha256(
            (Path.home() / ".prempti/rules/default/coding_agents_rules.yaml").read_bytes()).hexdigest(),
    }), encoding="utf-8")
