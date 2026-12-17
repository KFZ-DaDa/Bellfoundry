"""Exposure HTTP service. All public reads and writes have one serialization point."""

import gc
import json
import os
import re
import socket
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote

from domain import Domain, Problem, validate, validate_reset
from planner import choose
from replay import PlanReceipt, Recovery, Releases, ScanReceipt
from storage import Archive, Journal, encode


# Every mutation has exactly one logical caller, including after a rotation.
WRITER = {"releases": "feed", "advisories": "feed", "exploited": "feed",
          "scans": "scanner", "changes": "ops", "tokens": "ops", "plans": "ops"}
READERS = {"summary": ("ops",), "advisory": ("ops",),
           "deployment": ("ops", "team"), "exposures": ("ops", "team")}
WITH_ID = {"deployment", "advisory", "exploited", "scans", "changes"}


def route(method, path):
    parts = path.split("/")
    if len(parts) == 2 and parts[0] == "":
        name = parts[1]
        if ((method == "POST" and name in ("releases", "advisories", "tokens", "plans"))
                or (method == "GET" and name in ("summary", "exposures"))):
            return name, None
    if parts[0] == "" and len(parts) in (3, 4) and parts[2]:
        group, ident = parts[1], unquote(parts[2])
        if len(parts) == 3 and method == "GET" and group in ("advisories", "deployments"):
            return ("advisory" if group == "advisories" else "deployment"), ident
        if len(parts) == 4 and method == "POST":
            if ((group == "advisories" and parts[3] == "exploited")
                    or (group == "deployments" and parts[3] in ("scans", "changes"))):
                return parts[3], ident
    raise Problem(404, "not_found")


def failure(problem):
    return problem.status, encode({"error": {"code": problem.code,
                                            "message": problem.message or problem.code}})


def _unique_object(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("duplicate field")
    return obj


def _invalid_number(_):
    raise ValueError("expected integer")


def parse(raw):
    try:
        obj = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_object,
                         parse_constant=_invalid_number, parse_float=_invalid_number)
        if b"\\u" in raw:
            # Reject escaped, unpaired UTF-16 surrogates as well as bad UTF-8.
            json.dumps(obj, ensure_ascii=False).encode()
        return obj
    except (ValueError, RecursionError) as exc:
        raise Problem(422, "validation_failed") from exc


_header = re.compile(r"[\t\x20-\x7e\x80-\xff]{1,200}")


def valid_key(key):
    return type(key) is str and key.strip(" \t") == key and _header.fullmatch(key) is not None


class Session:
    """A reset plus the ordered commands needed to reproduce all replies."""

    def __init__(self, reset=None):
        self.domain = None
        self.replies = {role: {} for role in set(WRITER.values())}
        self.book = Releases()
        self.archive = Archive()
        if reset is not None:
            self.archive.append(encode(reset))
            self.domain = Domain(reset)

    def execute(self, op, ident, key, body, *, recovery=None, targets=None):
        validate(op, body)
        if not valid_key(key):
            raise Problem(422, "validation_failed")
        receipts = self.replies[WRITER[op]]
        previous = receipts.get(key)
        if previous is not None:
            saved, receipt = previous
            if isinstance(receipt, ScanReceipt):
                if not recovery and op == "scans" and self.book.scan(ident, key, body) == saved:
                    return receipt.response(ident, body), None
                raise Problem(409, "idempotency_key_reuse")
            if recovery or saved != encode((op, ident, key, body)):
                raise Problem(409, "idempotency_key_reuse")
            if isinstance(receipt, PlanReceipt):
                return receipt.response(self.book, body), None
            return receipt, None
        # Only requests that reached the key check bind a key. Refusals
        # from this point onwards are committed exactly like successes.
        try:
            if body["day"] < self.domain.day:
                raise Problem(409, "stale_time")
            policy = choose
            if recovery and op == "plans":
                def policy(domain, day, slots):
                    return recovery.plan(day, slots, targets)
            status, result = self.domain.apply(op, ident, body, policy)
            if op == "releases":
                self.book.add(body)
            if recovery and op == "changes":
                recovery.complete_change(result["deployment"])
            if recovery and op == "plans":
                receipts[key] = encode((op, ident, key, body)), PlanReceipt(targets)
                return None, encode(("plan", None, key, body, targets))
            reply = status, encode(result)
        except Problem as exc:
            reply = failure(exc)
        if op == "scans" and reply[0] == 200:
            command = self.book.scan(ident, key, body)
            receipts[key] = command, ScanReceipt(self.domain.deployments[ident])
        else:
            command = encode((op, ident, key, body))
            receipts[key] = command, reply
            if op == "plans" and reply[0] == 201:
                command = self.book.plan(key, body, result["plan"]["upgrades"])
        if not recovery:
            self.archive.append(command)
        return reply, command

    @classmethod
    def restore(cls, records, archive=None):
        records = iter(records)
        first = next(records, None)
        if first is None:
            return cls()
        reset = parse(first)
        validate_reset(reset)
        session = cls(reset)
        if session.archive.records[0] != first:
            raise ValueError("noncanonical reset")
        if archive is not None:
            session.archive = archive
        recovery = Recovery(session)
        scans = session.replies["scanner"]
        deployments = {did.encode(): did for did in session.domain.deployments}
        for record in records:
            if archive is None:
                session.archive.append(record)
            if record.startswith(b"S"):
                name, raw_day, refs, raw_key = record.split(b" ", 3)
                ident, key = deployments.get(name[1:]), raw_key.decode("latin1")
                if ident is None or not valid_key(key) or key in scans:
                    raise ValueError("bad scan command")
                scans[key] = record, recovery.scan(ident, raw_day, refs)
                continue
            event = parse(record)
            if type(event) is not list or len(event) not in (4, 5):
                raise ValueError("bad command")
            op, ident, key, body = event[:4]
            targets = None
            if len(event) == 5:
                if op != "plan":
                    raise ValueError("bad command")
                op, targets = "plans", event[4]
            if type(op) is not str or op not in WRITER:
                raise ValueError("unknown operation")
            if op in WITH_ID:
                if type(ident) is not str:
                    raise ValueError("missing id")
                session.domain.check_path(op, ident, (WRITER[op], None))
            elif ident is not None:
                raise ValueError("unexpected id")
            _, command = session.execute(op, ident, key, body, recovery=recovery, targets=targets)
            if command != record:
                raise ValueError("noncanonical command")
        recovery.finish()
        return session


class Service:
    def __init__(self, path):
        # This process holds many small, acyclic receipt tuples. Reference
        # counting already frees them on reset. Batch cyclic-GC work to avoid
        # repeatedly scanning a growing history during a large recovery.
        young, middle, old = gc.get_threshold()
        if 0 < young < 65536:
            gc.set_threshold(65536, middle, old)
        self.journal = Journal(path)
        self.lock = threading.Lock()
        self.session = Session.restore(self.journal.records())

    def handle(self, method, target, authorization=None, key=None, raw=b""):
        path, _, query = target.partition("?")
        try:
            if (method, path) == ("GET", "/health"):
                return 200, b'{"status":"ok"}'
            if method == "POST" and path in ("/_test/reset", "/_test/import"):
                body = parse(raw)
                if path == "/_test/reset":
                    validate_reset(body)
                    candidate = Session(body)
                else:
                    try:
                        archive = Archive.read(body)
                        candidate = Session.restore(archive.records, archive)
                    except (Problem, ValueError, RecursionError) as exc:
                        raise Problem(422, "validation_failed") from exc
                # A long import can be checked while the current state is in
                # use. Only a fully reconstructed replacement gets published.
                with self.lock:
                    self.journal.replace(raw if path == "/_test/import" else candidate.archive.export())
                    self.session = candidate
                return 204, b""
            with self.lock:
                if (method, path) == ("GET", "/_test/export"):
                    if raw:
                        raise Problem(422, "validation_failed")
                    return 200, self.session.archive.export()
                return self._request(method, path, query, authorization, key, raw)
        except Problem as exc:
            return failure(exc)

    def _request(self, method, path, query, authorization, key, raw):
        domain = self.session.domain
        scheme, _, token = (authorization or "").partition(" ")
        if not domain or scheme.lower() != "bearer" or not token:
            raise Problem(401, "unauthenticated")
        caller = domain.caller(token)
        if caller is None:
            raise Problem(401, "unauthenticated")
        op, ident = route(method, path)
        if caller[0] not in READERS.get(op, (WRITER.get(op),)):
            raise Problem(403, "forbidden")
        if ident is not None:
            domain.check_path(op, ident, caller)
        if method == "GET":
            if raw:
                raise Problem(422, "validation_failed")
            params = parse_qs(query, keep_blank_values=True)
            return 200, encode(domain.read(op, ident, caller, params))
        body = parse(raw)
        try:
            reply, command = self.session.execute(op, ident, key, body)
            if command is not None:
                self.journal.append(command)
            return reply
        except Problem:
            raise
        except Exception:
            # Fail closed if an unexpected error (including a failed disk
            # commit) occurs after a memory update. Never serve that update.
            self.session = None
            self.session = Session.restore(self.journal.records())
            raise


class Server(ThreadingHTTPServer):
    request_queue_size = 256

    def __init__(self, addr, service):
        self.service = service
        super().__init__(addr, Handler)

    def handle_error(self, request, client_address):
        # A disconnect after a commit is safe to retry. Do not log headers.
        pass


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    disable_nagle_algorithm = True
    timeout = 15

    def log_message(self, *args):
        pass

    def single_header(self, name):
        values = self.headers.get_all(name, [])
        return values[0].strip(" \t") if len(values) == 1 else None

    def _body(self):
        def read(count):
            if count < 0:
                raise ValueError
            # A declared length alone must not force a large allocation.
            if count <= 65536:
                data = self.rfile.read(count)
                if len(data) != count:
                    raise ValueError
                return data
            data = bytearray()
            while len(data) < count:
                piece = self.rfile.read(min(count - len(data), 65536))
                if not piece:
                    raise ValueError
                data.extend(piece)
            return bytes(data)

        try:
            if "Transfer-Encoding" in self.headers:
                if ("Content-Length" in self.headers
                        or (self.single_header("Transfer-Encoding") or "").lower() != "chunked"):
                    raise ValueError
                buf = bytearray()
                while True:
                    line = self.rfile.readline(65537)
                    if not line.endswith(b"\r\n"):
                        raise ValueError
                    size = int(line.split(b";", 1)[0], 16)
                    if size == 0:
                        while True:
                            trailer = self.rfile.readline(65537)
                            if trailer == b"\r\n":
                                return bytes(buf)
                            if not trailer.endswith(b"\r\n"):
                                raise ValueError
                    buf.extend(read(size))
                    if read(2) != b"\r\n":
                        raise ValueError
            if "Content-Length" not in self.headers:
                return b""
            size = self.single_header("Content-Length") or ""
            if not (size.isascii() and size.isdigit()):
                raise ValueError
            return read(int(size))
        except (ValueError, OverflowError, socket.timeout):
            self.close_connection = True
            return b""

    def _respond(self):
        raw = self._body()
        try:
            status, body = self.server.service.handle(
                self.command, self.path, self.single_header("Authorization"),
                self.single_header("Idempotency-Key"), raw)
        except Exception:
            status, body = failure(Problem(500, "internal_error"))
            self.close_connection = True
        self.send_response(status)
        if status != 204:
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if body:
            self.wfile.write(body)

    do_GET = do_POST = _respond


if __name__ == "__main__":
    api = Service(os.environ.get("EXPOSURE_DB", "exposure.sqlite3"))
    with Server(("0.0.0.0", int(os.environ.get("PORT", "8080"))), api) as httpd:
        httpd.serve_forever()
