"""Serve the API on a free loopback port. No proxies or external targets."""

from contextlib import contextmanager
import json
import socket
import threading
import time
from urllib.error import HTTPError
from urllib.request import Request, build_opener, ProxyHandler

import uvicorn

from service.main import app


@contextmanager
def running():
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    root = f"http://127.0.0.1:{sock.getsockname()[1]}/api/v1/"
    server = uvicorn.Server(uvicorn.Config(app, access_log=False, log_level="warning"))
    thread = threading.Thread(target=server.run, kwargs={"sockets": [sock]}, daemon=True)
    thread.start()
    try:
        for _ in range(500):
            if server.started:
                break
            if not thread.is_alive():
                raise RuntimeError("API failed to start")
            time.sleep(.05)
        else:
            raise RuntimeError("API startup timed out")
        yield root
    finally:
        server.should_exit = True
        thread.join(20)
        sock.close()
        if thread.is_alive():
            raise RuntimeError("API did not stop cleanly")


def call(root, path, token=None, body=None):
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = "Bearer " + token
    req = Request(root + path, headers=headers,
                  data=None if body is None else json.dumps(body).encode("ascii"))
    try:
        resp = build_opener(ProxyHandler({})).open(req, timeout=20)
    except HTTPError as exc:
        resp = exc
    with resp:
        return resp.status, json.load(resp)
