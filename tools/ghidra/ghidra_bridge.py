#!/usr/bin/env python3
"""Long-lived Ghidra decompiler bridge for x64sandbox.

Reads one JSON request per line on stdin and writes marker-prefixed JSON
responses on stdout. Ghidra's own logging is redirected to stderr so it can
never corrupt the protocol stream.

Requests:
    {"id": 1, "cmd": "open", "path": "/abs/sample.exe"}
    {"id": 2, "cmd": "decompile", "addr": "0x140001000"}
    {"id": 3, "cmd": "symbols"}
    {"id": 4, "cmd": "close"}

Responses:
    @@EV@@{"event": "boot", ...}
    @@EV@@{"id": 1, "ok": true, "event": "opened", ...}
    @@EV@@{"id": 2, "ok": true, "code": "...", ...}
    @@EV@@{"id": 3, "ok": false, "error": "..."}
"""

import json
import os
import shutil
import sys
import tempfile
import traceback

MARKER = "@@EV@@"

# Keep a private handle on the real stdout for protocol frames, then point fd 1
# at stderr. PyGhidra, JPype and Ghidra's Java logging all write to fd-level
# stdout and would otherwise interleave with our JSON.
_real_stdout_fd = os.dup(1)
os.dup2(2, 1)
PROTO = os.fdopen(_real_stdout_fd, "w", buffering=1, encoding="utf-8")
sys.stdout = sys.stderr


def emit(payload):
    try:
        PROTO.write(MARKER + json.dumps(payload, separators=(",", ":")) + "\n")
        PROTO.flush()
    except Exception:
        pass


def fail(request_id, message):
    emit({"id": request_id, "ok": False, "error": message})


def hexaddr(value):
    return "0x%X" % int(value)


class Session:
    def __init__(self):
        self.context = None
        self.api = None
        self.program = None
        self.decompiler = None
        self.project_dir = None

    def close(self):
        if self.decompiler is not None:
            try:
                self.decompiler.dispose()
            except Exception:
                pass
            self.decompiler = None
        if self.context is not None:
            try:
                self.context.__exit__(None, None, None)
            except Exception:
                pass
            self.context = None
        self.api = None
        self.program = None
        if self.project_dir:
            shutil.rmtree(self.project_dir, ignore_errors=True)
            self.project_dir = None

    def functions(self):
        from ghidra.util.task import ConsoleTaskMonitor  # noqa: F401

        out = []
        manager = self.program.getFunctionManager()
        for fn in manager.getFunctions(True):
            try:
                body = fn.getBody()
                size = int(body.getNumAddresses()) if body is not None else 0
            except Exception:
                size = 0
            try:
                signature = str(fn.getSignature())
            except Exception:
                signature = ""
            out.append(
                {
                    "addr": hexaddr(fn.getEntryPoint().getOffset()),
                    "name": str(fn.getName()),
                    "signature": signature,
                    "size": size,
                    "external": bool(fn.isExternal()),
                    "thunk": bool(fn.isThunk()),
                }
            )
        return out

    def open(self, path):
        import pyghidra
        from ghidra.app.decompiler import DecompInterface

        self.close()
        if not os.path.isfile(path):
            raise FileNotFoundError(path)
        self.project_dir = tempfile.mkdtemp(prefix="x64sandbox-ghidra-")
        self.context = pyghidra.open_program(
            binary_path=path,
            project_location=self.project_dir,
            project_name="x64sandbox",
            analyze=True,
        )
        self.api = self.context.__enter__()
        self.program = self.api.getCurrentProgram()
        self.decompiler = DecompInterface()
        if not self.decompiler.openProgram(self.program):
            raise RuntimeError(self.decompiler.getLastMessage() or "decompiler open failed")

        base = int(self.program.getImageBase().getOffset())
        return {
            "event": "opened",
            "path": path,
            "name": str(self.program.getName()),
            "image_base": hexaddr(base),
            "language": str(self.program.getLanguage().getLanguageID()),
            "compiler": str(self.program.getCompilerSpec().getCompilerSpecID()),
            "functions": self.functions(),
        }

    def decompile(self, addr):
        from ghidra.util.task import ConsoleTaskMonitor

        if self.program is None or self.decompiler is None:
            raise RuntimeError("no program open")

        address = self.program.getAddressFactory().getDefaultAddressSpace().getAddress(
            int(addr, 0) if isinstance(addr, str) else int(addr)
        )
        manager = self.program.getFunctionManager()
        fn = manager.getFunctionAt(address)
        if fn is None:
            fn = manager.getFunctionContaining(address)
        if fn is None:
            raise RuntimeError("no function at %s" % hexaddr(addr))

        monitor = ConsoleTaskMonitor()
        result = self.decompiler.decompileFunction(fn, 120, monitor)
        if not result.decompileCompleted():
            message = result.getErrorMessage() or "decompiler did not complete"
            raise RuntimeError(str(message))
        decompiled = result.getDecompiledFunction()
        if decompiled is None:
            raise RuntimeError("decompiler returned no function")
        signature = ""
        try:
            signature = str(decompiled.getSignature())
        except Exception:
            pass
        return {
            "event": "decompiled",
            "addr": hexaddr(fn.getEntryPoint().getOffset()),
            "name": str(fn.getName()),
            "signature": signature,
            "code": str(decompiled.getC()),
        }


def main():
    install_dir = os.environ.get("GHIDRA_INSTALL_DIR", "")
    if not install_dir or not os.path.isdir(install_dir):
        emit(
            {
                "event": "fatal",
                "error": "GHIDRA_INSTALL_DIR is not set to a Ghidra installation",
            }
        )
        return 1

    try:
        import pyghidra

        pyghidra.start(install_dir=__import__("pathlib").Path(install_dir))
        emit({"event": "boot", "ghidra": install_dir, "version": getattr(pyghidra, "version", "")})
    except Exception as exc:
        emit({"event": "fatal", "error": "Ghidra startup failed: %s" % exc})
        return 1

    session = Session()
    try:
        for line in sys.stdin:
            line = line.strip()
            if not line:
                continue
            try:
                request = json.loads(line)
            except Exception as exc:
                emit({"event": "protocol", "error": "bad request: %s" % exc})
                continue

            rid = request.get("id")
            cmd = request.get("cmd", "")
            try:
                if cmd == "open":
                    payload = session.open(request.get("path", ""))
                    payload["id"] = rid
                    payload["ok"] = True
                    emit(payload)
                elif cmd == "decompile":
                    payload = session.decompile(request.get("addr", "0"))
                    payload["id"] = rid
                    payload["ok"] = True
                    emit(payload)
                elif cmd == "symbols":
                    if session.program is None:
                        raise RuntimeError("no program open")
                    payload = {
                        "id": rid,
                        "ok": True,
                        "event": "symbols",
                        "image_base": hexaddr(session.program.getImageBase().getOffset()),
                        "functions": session.functions(),
                    }
                    emit(payload)
                elif cmd == "ping":
                    emit({"id": rid, "ok": True, "event": "pong"})
                elif cmd == "close":
                    emit({"id": rid, "ok": True, "event": "closed"})
                    break
                else:
                    raise RuntimeError("unknown command: %s" % cmd)
            except Exception as exc:
                detail = str(exc)
                if not detail:
                    detail = traceback.format_exc(limit=3).strip().splitlines()[-1]
                fail(rid, detail)
    finally:
        session.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
