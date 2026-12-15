"""Loopback Anthropic Messages API for one deterministic Read tool call."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import threading
from urllib.parse import urlsplit


MODEL = "claude-sonnet-4-6"
TOOL_ID = "toolu_prempti_lab_read"


def has_read_result(messages, evidence):
    for message in messages:
        content = message.get("content")
        for item in content if isinstance(content, list) else ():
            if (item.get("type") == "tool_result" and item.get("tool_use_id") == TOOL_ID
                    and not item.get("is_error") and evidence in json.dumps(item.get("content"))):
                return True
    return False


def handler(fixture, evidence, trace):
    class MockAnthropic(BaseHTTPRequestHandler):
        def send_json(self, status, data):
            body = json.dumps(data).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            if urlsplit(self.path).path == "/v1/models":
                model = {"type": "model", "id": MODEL, "display_name": MODEL,
                         "created_at": "2026-01-01T00:00:00Z"}
                self.send_json(200, {"data": [model], "first_id": MODEL,
                                     "last_id": MODEL, "has_more": False})
            else:
                self.send_json(404, {"error": {"type": "not_found_error"}})

        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            path = urlsplit(self.path).path
            if path == "/v1/messages/count_tokens":
                return self.send_json(200, {"input_tokens": 12})
            if path != "/v1/messages":
                return self.send_json(404, {"error": {"type": "not_found_error"}})

            messages = body.get("messages", [])
            confirmed = has_read_result(messages, evidence)
            if confirmed:
                block = {"type": "text", "text": evidence}
                reason, step = "end_turn", "read_result_confirmed"
            elif any(isinstance(message.get("content"), list)
                     and any(item.get("type") == "tool_result" for item in message["content"])
                     for message in messages):
                block = {"type": "text", "text": "The expected test fixture was not read"}
                reason, step = "end_turn", "unexpected_read_result"
            else:
                block = {"type": "tool_use", "id": TOOL_ID, "name": "Read",
                         "input": {"file_path": fixture}}
                reason, step = "tool_use", "read_requested"
            trace.append(step)
            message = {"id": f"msg_prempti_lab_{len(trace)}", "type": "message",
                       "role": "assistant", "model": body.get("model", MODEL),
                       "content": [block], "stop_reason": reason, "stop_sequence": None,
                       "usage": {"input_tokens": 12, "output_tokens": 8}}
            if not body.get("stream"):
                return self.send_json(200, message)

            if block["type"] == "tool_use":
                start = {**block, "input": {}}
                delta = {"type": "input_json_delta", "partial_json": json.dumps(block["input"])}
            else:
                start = {"type": "text", "text": ""}
                delta = {"type": "text_delta", "text": block["text"]}
            events = (
                ("message_start", {"message": {**message, "content": [], "stop_reason": None}}),
                ("content_block_start", {"index": 0, "content_block": start}),
                ("content_block_delta", {"index": 0, "delta": delta}),
                ("content_block_stop", {"index": 0}),
                ("message_delta", {"delta": {"stop_reason": reason, "stop_sequence": None},
                                   "usage": {"output_tokens": 8}}),
                ("message_stop", {}),
            )
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.end_headers()
            for name, payload in events:
                data = json.dumps({"type": name, **payload})
                self.wfile.write(f"event: {name}\ndata: {data}\n\n".encode())
            self.wfile.flush()

        def log_message(self, *_):
            pass

    return MockAnthropic


def start(fixture, evidence, trace):
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler(fixture, evidence, trace))
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server
