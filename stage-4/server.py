"""Exposure HTTP service. All public reads and writes have one serialization point."""

import gc
import json
import os
import re
import socket
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, unquote

from domain import Domain, Problem, validate, validate_reset
from planner import choose
from replay import PlanReceipt, Recovery, Releases, ScanReceipt
from storage import (Archive, BEGIN_STAGE_2, BEGIN_STAGE_3, BEGIN_STAGE_4, BOUNDARIES,
                     Journal, encode, encode_page)


WRITERS = {"releases": ("feed",), "yanks": ("feed",), "advisories": ("feed",),
           "exploited": ("feed",), "scans": ("scanner",), "changes": ("ops",),
           "tokens": ("ops",), "plans": ("ops",), "freezes": ("ops", "team"),
           "amendments": ("feed",), "withdrawal": ("feed",), "acceptances": ("ops", "team")}
READERS = {"summary": ("ops",), "advisory": ("ops",),
           "deployment": ("ops", "team"), "exposures": ("ops", "team")}
ADVISORY_ACTIONS = {"exploited", "amendments", "withdrawal"}
WITH_ID = {"deployment", "advisory", "scans", "changes"} | ADVISORY_ACTIONS
TEAM_WRITES = {"freezes", "acceptances"}
_DASHBOARD = Path(__file__).with_name("dashboard.html")


def route(method, path):
    parts = path.split("/")
    if len(parts) == 2 and parts[0] == "":
        name = parts[1]
        if name not in WITH_ID and ((method == "POST" and name in WRITERS)
                                    or (method == "GET" and name in READERS)):
            return name, None
    if parts[0] == "" and len(parts) in (3, 4) and parts[2]:
        group, ident = parts[1], unquote(parts[2])
        if len(parts) == 3 and method == "GET" and group in ("advisories", "deployments"):
            return ("advisory" if group == "advisories" else "deployment"), ident
        if len(parts) == 4 and method == "POST":
            if ((group == "advisories" and parts[3] in ADVISORY_ACTIONS)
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


_header = re.compile(r"(?![ \t])[\t\x20-\x7e\x80-\xff]{1,200}(?<![ \t])")
_wire_header = re.compile(_header.pattern.encode("ascii"))
_encoded_token = re.compile(r"(?:[\x21-\x24\x26-\x7e]|%[0-9A-Fa-f]{2})+")


def valid_key(key):
    return type(key) is str and _header.fullmatch(key) is not None


def _writer(op, ident):
    # For writes shared between teams and ops the journal stores the
    # requesting team (None for ops), including on a refused request.
    if op in TEAM_WRITES and ident is not None:
        return "team", ident
    return WRITERS[op][0], None


def _legacy_result(result):
    """Project a freshly reconstructed receipt back to its original wire schema."""
    for label in ("release", "advisory"):
        if label in result:
            del result[label]["ecosystem"]
    for item in result.get("deployment", {}).get("packages", ()):
        del item["ecosystem"]


# A successful acceptance is fully determined by the caller and four
# validated fields. Keep its request as the receipt and expand on retry.
# Refusals stay in the regular command stream with their original errors.
def _acceptance_record(team, key, body):
    # All IDs are ASCII without spaces. Empty caller means operations.
    # The final field is the complete header, which may contain spaces.
    return (f"A{team or ''}/{body['deployment_id']} {body['advisory_id']} "
            f"{body['day']}/{body['until']} {key}").encode("latin1")


def _acceptance_reply(body):
    return 201, encode({"acceptance": {
        "deployment_id": body["deployment_id"], "advisory_id": body["advisory_id"],
        "from": body["day"], "until": body["until"],
    }})


class Session:
    """A reset plus the ordered commands needed to reproduce all replies."""

    def __init__(self, reset=None):
        self.domain = None
        self.replies = {(role, None): {} for role in ("feed", "scanner", "ops")}
        deployments = reset["deployments"] if reset is not None else ()
        self.book = Releases(d["deployment_id"] for d in deployments)
        self._rollouts, self._rollout_ids = [], {}
        self.archive = Archive()
        if reset is not None:
            self.archive.append(encode(reset))
            self.archive.append(BEGIN_STAGE_2)
            self.archive.append(BEGIN_STAGE_3)
            self.archive.append(BEGIN_STAGE_4)
            for team in reset["teams"]:
                self.replies["team", team["team_id"]] = {}
            self.domain = Domain(reset)

    def _rollout(self, packed):
        """Intern distinct stage 4 rollout payloads in first-use order."""
        if not packed:
            return None
        index = self._rollout_ids.setdefault(packed, len(self._rollouts))
        if index == len(self._rollouts):
            self._rollouts.append(packed)
            return None
        return index

    def execute(self, op, ident, key, body, *, recovery=None, targets=None):
        if op == "amendments":
            validate(op, body, self.domain.advisories[ident]["ecosystem"])
        else:
            validate(op, body)
        legacy = recovery is not None and recovery.legacy
        if recovery and recovery.stage < 4 and (
                op in ("amendments", "withdrawal", "acceptances") or "since" in body):
            raise ValueError("stage 4 request in earlier history")
        if recovery and recovery.stage < 3 and "requires" in body:
            raise ValueError("stage 3 request in earlier history")
        if legacy and (op in ("freezes", "yanks") or "ecosystem" in body
                       or (op == "scans" and any("ecosystem" in p for p in body["packages"]))):
            raise ValueError("stage 2 request in stage 1 history")
        if not valid_key(key):
            raise Problem(422, "validation_failed")
        caller = _writer(op, ident)
        if caller not in self.replies:
            raise ValueError("unknown principal")
        receipts = self.replies[caller]
        wire_key = key.encode("latin1")
        previous = receipts.get(wire_key)
        if previous is not None:
            if isinstance(previous, bytes):  # Successful acceptance
                if (not recovery and op == "acceptances"
                        and previous == _acceptance_record(ident, key, body)):
                    return _acceptance_reply(body), None
                raise Problem(409, "idempotency_key_reuse")
            saved, receipt = previous
            if isinstance(receipt, ScanReceipt):
                if not recovery and op == "scans" and self.book.matches(saved, ident, body):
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
            # Older services refused every backwards scan. Such a refusal
            # must remain a refusal even if the scan would be legal today.
            if op == "scans" and (body["day"] < self.domain.known_floor or
                                  (recovery and recovery.stage < 4 and body["day"] < self.domain.day)):
                raise Problem(409, "stale_time")
            if recovery:
                if op in ("advisories", "withdrawal") or (op == "amendments" and "ranges" in body):
                    recovery.flush()
                elif op in ("changes", "scans"):
                    recovery.flush(ident)
                elif op == "acceptances":
                    recovery.flush(body["deployment_id"])
            policy = choose
            if recovery and op == "plans":
                def policy(domain, day, slots):
                    # A repeated rollout may be the result of a failed
                    # upgrade. Only its bytes are shared. Recheck the plan
                    # against this day's actual installation and budget.
                    selection = targets
                    if type(targets) is int:
                        if recovery.stage != 4 or not 0 <= targets < len(self._rollouts):
                            raise ValueError("unknown rollout")
                        selection = self._rollouts[targets].hex()
                    return recovery.plan(day, slots, selection)
            status, result = self.domain.apply(op, ident, body, policy)
            if op == "releases":
                self.book.add(body)
            if recovery:
                if op == "changes":
                    recovery.receipts.pop(ident, None)
                elif op in ("releases", "yanks", "advisories", "withdrawal") or (
                        op == "amendments" and "ranges" in body):
                    recovery.invalidate_catalog(op, ident, body)
            if recovery and op == "plans":
                packed = result["plan"]["upgrades"]
                receipts[wire_key] = encode((op, ident, key, body)), PlanReceipt(packed, legacy)
                if recovery.stage == 4:
                    self._rollout(packed)
                if legacy or type(targets) is int:
                    return None, encode(("plan", None, key, body, targets))
                # plan() checked the last field as canonical lowercase hex.
                # It can be much larger than the remainder of the command.
                prefix = encode(("plan", None, key, body))
                return None, prefix[:-1] + b',"' + targets.encode("ascii") + b'"]'
            if recovery and recovery.stage < 4 and "advisory" in result:
                del result["advisory"]["amended_day"], result["advisory"]["withdrawn_day"]
            if recovery and recovery.stage < 3 and op == "releases":
                del result["release"]["requires"]
            if legacy:
                _legacy_result(result)
            reply = status, encode(result)
        except Problem as exc:
            reply = failure(exc)
        if op == "acceptances" and reply[0] == 201 and not recovery:
            command = _acceptance_record(ident, key, body)
            receipts[wire_key] = command
        elif op == "scans" and reply[0] == 200:
            command = self.book.scan(ident, key, body)
            receipts[wire_key] = command, ScanReceipt(self.domain.deployments[ident], body["day"])
        else:
            command = encode((op, ident, key, body))
            if op == "plans" and reply[0] == 201:
                packed = self.book.plan(result["plan"]["upgrades"])
                receipts[wire_key] = command, PlanReceipt(packed, False)
                prior = self._rollout(packed)
                payload = packed.hex() if prior is None else prior
                command = encode(("plan", None, key, body, payload))
            else:
                receipts[wire_key] = command, reply
        if not recovery:
            self.archive.append(command)
        return reply, command

    @classmethod
    def recover(cls, journal):
        archive = journal.load()
        return cls.restore(archive.records, archive)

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
        if archive is None:
            # Rebuild exactly the original command stream, including the
            # location of its stage boundary, on a journal restart.
            session.archive = Archive()
            session.archive.append(first)
        else:
            session.archive = archive
        recovery = Recovery(session)
        scans = session.replies["scanner", None]
        deployments = {b"S" + did.encode(): did for did in session.domain.deployments}
        # No other caller/site combination may have a successful acceptance.
        owners = {}
        for did, dep in session.domain.deployments.items():
            team = dep["team_id"]
            log = session.domain.history.by_deployment[did]
            owners[f"A{team}/{did}".encode()] = session.replies["team", team], team, did, log
            owners[f"A/{did}".encode()] = session.replies["ops", None], None, did, log
        valid_header = _wire_header.fullmatch
        for record in records:
            if archive is None:
                session.archive.append(record)
            if not record:
                raise ValueError("empty record")
            tag = record[0]
            if tag == b"S"[0]:
                name, raw_day, refs, key = record.split(b" ", 3)
                ident = deployments.get(name)
                if ident is None or key in scans or valid_header(key) is None:
                    raise ValueError("bad scan command")
                scans[key] = record, recovery.scan(ident, raw_day, refs)
                continue
            if tag == b"A"[0]:
                name, aid, period, key = record.split(b" ", 3)
                if recovery.stage != 4 or name not in owners:
                    raise ValueError("invalid acceptance caller or stage")
                ledger, team, did, log = owners[name]
                if key in ledger or valid_header(key) is None:
                    raise ValueError("bad acceptance key")
                recovery.accept(team, did, log, aid, period)
                ledger[key] = record
                continue
            if record in BOUNDARIES:
                recovery.upgrade(record)
                continue
            # Canonical reconstruction below also rejects duplicate
            # fields. Keep the full Unicode checks for escaped code points.
            event = parse(record) if b"\\u" in record else json.loads(record.decode("utf-8"))
            if type(event) is not list or len(event) not in (4, 5):
                raise ValueError("bad command")
            op, ident, key, body = event[:4]
            targets = None
            if len(event) == 5:
                if op != "plan":
                    raise ValueError("bad command")
                op, targets = "plans", event[4]
            if type(op) is not str or op not in WRITERS:
                raise ValueError("unknown operation")
            if ident is not None and type(ident) is not str:
                raise ValueError("invalid id")
            if op in WITH_ID:
                if ident is None:
                    raise ValueError("missing id")
                session.domain.check_path(op, ident, _writer(op, ident))
            elif op not in TEAM_WRITES and ident is not None:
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
        self.session = Session.recover(self.journal)

    def handle(self, method, target, authorization=None, key=None, raw=b""):
        path, _, query = target.partition("?")
        try:
            if (method, path) == ("GET", "/health"):
                return 200, b'{"status":"ok"}'
            if (method, path) == ("GET", "/dashboard"):
                if raw:
                    raise Problem(422, "validation_failed")
                return 200, _DASHBOARD.read_bytes()
            if method == "POST" and path in ("/_test/reset", "/_test/import"):
                body = parse(raw)
                if path == "/_test/reset":
                    validate_reset(body)
                    candidate = Session(body)
                else:
                    try:
                        archive = Archive.read(body, raw)
                        candidate = Session.restore(archive.records, archive)
                    except (Problem, ValueError, RecursionError) as exc:
                        raise Problem(422, "validation_failed") from exc
                # A long import can be checked while the current state is in
                # use. Only a fully reconstructed replacement gets published.
                with self.lock:
                    # A legacy import now includes a durable stage boundary.
                    self.journal.replace(candidate.archive.export())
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
        if caller[0] not in READERS.get(op, WRITERS.get(op)):
            raise Problem(403, "forbidden")
        if ident is not None:
            domain.check_path(op, ident, caller)
        if op in TEAM_WRITES:
            ident = caller[1]
        if method == "GET":
            if raw:
                raise Problem(422, "validation_failed")
            params = parse_qs(query, keep_blank_values=True)
            result = domain.read(op, ident, caller, params)
            return 200, encode_page(result) if op == "exposures" else encode(result)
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
            self.session = Session.recover(self.journal)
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

    def authorization(self):
        """Decode browser-escaped credentials only with a single explicit marker."""
        auth = self.headers.get_all("Authorization", [])
        if len(auth) != 1 or "\r" in auth[0] or "\n" in auth[0]:
            return None
        markers = self.headers.get_all("X-Exposure-Token-Encoding", [])
        if not markers:
            # Spaces in a token and literal percent sequences are significant.
            return auth[0]
        if len(markers) != 1 or markers[0].strip(" \t").lower() != "percent-utf8":
            return None
        scheme, _, text = auth[0].partition(" ")
        if scheme.lower() != "bearer" or not _encoded_token.fullmatch(text):
            return None
        try:
            # Percent decoding is strict UTF-8 and leaves literal plus signs intact.
            return "Bearer " + unquote(text, errors="strict")
        except UnicodeDecodeError:
            return None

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
                self.command, self.path, self.authorization(),
                self.single_header("Idempotency-Key"), raw)
        except Exception:
            status, body = failure(Problem(500, "internal_error"))
            self.close_connection = True
        self.send_response(status)
        if status != 204:
            html = status == 200 and self.command == "GET" and self.path.partition("?")[0] == "/dashboard"
            self.send_header("Content-Type", "text/html; charset=utf-8" if html else "application/json")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if body:
            self.wfile.write(body)

    do_GET = do_POST = _respond


if __name__ == "__main__":
    api = Service(os.environ.get("EXPOSURE_DB", "exposure.sqlite3"))
    host = os.environ.get("EXPOSURE_BIND", "127.0.0.1")
    with Server((host, int(os.environ.get("PORT", "8080"))), api) as httpd:
        httpd.serve_forever()
