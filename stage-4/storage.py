"""SQLite commit boundary and portable, bounded-block event archives."""

import base64
import binascii
import hashlib
import json
import sqlite3
import zlib
from json.encoder import encode_basestring_ascii as quote_json
from operator import itemgetter


_canonical = json.JSONEncoder(sort_keys=True, separators=(",", ":"), allow_nan=False)


def encode(value):
    return _canonical.encode(value).encode()


_page_fields = itemgetter("deployment_id", "ecosystem", "package", "accepted_until",
                          "exploited", "fix_by", "opened_day", "overdue")


def encode_page(page):
    """Reuse encoded roots for advisories on the same installed package."""
    rows = page["exposures"]
    if len(rows) < 50:
        return encode(page)
    # Within one read, version and via are fixed by the deployment and
    # package. When status and dates also match, only the advisory ID varies.
    uniform = len(set(map(_page_fields, rows[:24]))) <= 3
    if uniform and len(set(fields := list(map(_page_fields, rows)))) <= len(rows) // 12:
        out = [b'{"exposures":[']
        shared = {}
        for key, row in zip(fields, rows):
            pair = shared.get(key)
            if pair is None:
                fixed = row.copy()
                until = fixed.pop("accepted_until")
                del fixed["advisory_id"]
                prefix = b'{"accepted_until":' + encode(until) + b',"advisory_id":'
                suffix = b',' + encode(fixed)[1:] + b','
                pair = shared[key] = prefix, suffix
            out.extend((pair[0], quote_json(row["advisory_id"]).encode(), pair[1]))
        out[-1] = out[-1][:-1] + b'],"has_more":' + encode(page["has_more"]) + b'}'
        return b"".join(out)
    keys = list(map(itemgetter("deployment_id", "ecosystem", "package"), rows))
    if len(set(keys)) * 3 > len(rows):
        return encode(page)

    # All rows for this deployment and package share one scan and one
    # version. Join references to the same encoded tail instead of copying
    # a potentially long list of roots for every affected advisory.
    output = [b'{"exposures":[']
    shared = {}
    boolean = ("false", "true")
    start = '{"accepted_until":'
    for key, row in zip(keys, rows):
        if key not in shared:
            did, ecosystem, package = key
            prefix = ',"deployment_id":' + quote_json(did) + ',"ecosystem":' + quote_json(ecosystem)
            tail = (',"package":' + quote_json(package)
                    + ',"version":' + quote_json(row["version"])
                    + ',"via":' + _canonical.encode(row["via"]) + '}')
            shared[key] = prefix, tail.encode()
        prefix, tail = shared[key]
        until = row["accepted_until"]
        output.append((start + ("null" if until is None else str(until))
                       + ',"advisory_id":' + quote_json(row["advisory_id"]) + prefix
                       + ',"exploited":' + boolean[row["exploited"]]
                       + ',"fix_by":' + str(row["fix_by"])
                       + ',"opened_day":' + str(row["opened_day"])
                       + ',"overdue":' + boolean[row["overdue"]]).encode())
        output.append(tail)
        start = ',{"accepted_until":'
    output.append(('],"has_more":' + boolean[page["has_more"]] + '}').encode())
    return b"".join(output)


class Journal:
    """One writer. A row holds one command or a batch of imported commands."""

    def __init__(self, path):
        self.db = sqlite3.connect(path, check_same_thread=False)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA synchronous=FULL")
        # Let a multi-megabyte snapshot commit with one durable WAL write.
        # This changes checkpoint frequency, never the commit sync policy.
        self.db.execute("PRAGMA wal_autocheckpoint=8192")
        self.db.execute("CREATE TABLE IF NOT EXISTS events (seq INTEGER PRIMARY KEY, record BLOB NOT NULL)")

    def load(self):
        """Reuse the verified blocks of an import before appending its tail."""
        archive = Archive()
        for (record,) in self.db.execute("SELECT record FROM events ORDER BY seq"):
            if record.startswith(b"@"):
                wire = record[1:]
                document = json.loads(wire)
                if archive.records or document["format"] != _FORMAT:
                    raise ValueError("invalid journal snapshot")
                archive = Archive.read(document, wire)
            else:
                archive.append(record)
        return archive

    def records(self):
        return iter(self.load().records)

    def append(self, record):
        with self.db:
            self.db.execute("INSERT INTO events(record) VALUES (?)", (record,))

    def replace(self, verified_export):
        # A power loss cannot leave the new reset mixed with the old history.
        snapshot = b"@" + verified_export
        with self.db:
            self.db.execute("DELETE FROM events")
            self.db.execute("INSERT INTO events(record) VALUES (?)", (snapshot,))

    def close(self):
        self.db.close()


_LEGACY = "exposure/1"
_PREVIOUS = "exposure/2"
_STAGE_3 = "exposure/3"
_FORMAT = "exposure/4"
# Boundaries inside the checksummed stream preserve old response shapes.
# A direct stage 1 import has no stage 2 history cutoff.
BEGIN_STAGE_2 = b"!2"
BEGIN_STAGE_3 = b"!3"
FROM_STAGE_1 = b"!13"
BEGIN_STAGE_4 = b"!4"
DIRECT_STAGE_1 = b"!14"
DIRECT_STAGE_2 = b"!24"
BOUNDARIES = (BEGIN_STAGE_2, BEGIN_STAGE_3, FROM_STAGE_1, BEGIN_STAGE_4,
              DIRECT_STAGE_1, DIRECT_STAGE_2)
# Only a stage 3 export imposes a knowledge and backfill cutoff. Direct
# migrations retain the rules of the source service, including stage 2's
# lower bound for as_of. The marker survives a subsequent stage 4 transfer.
_UPGRADES = {_LEGACY: DIRECT_STAGE_1, _PREVIOUS: DIRECT_STAGE_2, _STAGE_3: BEGIN_STAGE_4}
_BLOCK = 256 * 1024


class Archive:
    """Compress full blocks once, off the export path. Cache the completed JSON."""

    def __init__(self):
        self.records = []
        self._blocks = []
        self._tail = bytearray()
        self._export = None

    @staticmethod
    def _pack(raw):
        return base64.b64encode(zlib.compress(raw, 3)).decode("ascii")

    def append(self, record):
        self.records.append(record)
        self._export = None
        self._tail.extend(record)
        self._tail.append(10)
        while len(self._tail) >= _BLOCK:
            self._blocks.append(self._pack(self._tail[:_BLOCK]))
            del self._tail[:_BLOCK]

    @staticmethod
    def _digest(blocks, format_name=_FORMAT):
        digest = hashlib.sha256(format_name.encode())
        for block in blocks:
            digest.update(b"\n")
            digest.update(block.encode("ascii"))
        return digest.hexdigest()

    def export(self):
        if self._export is None:
            blocks = self._blocks.copy()
            if self._tail:
                blocks.append(self._pack(self._tail))
            self._export = encode({"format": _FORMAT, "blocks": blocks, "sha256": self._digest(blocks)})
        return self._export

    @classmethod
    def read(cls, doc, wire=None):
        archive = cls()
        archive.records = list(cls.unpack(doc))
        # The complete blocks were already checked. Preserve them instead
        # of deflating the entire history a second time on import.
        archive._blocks = doc["blocks"].copy()
        if archive._blocks:
            tail = zlib.decompress(base64.b64decode(archive._blocks[-1]))
            if len(tail) < _BLOCK:
                archive._blocks.pop()
                archive._tail.extend(tail)
        if archive.records and doc["format"] != _FORMAT:
            archive.append(_UPGRADES[doc["format"]])
        elif doc["format"] == _FORMAT and wire is not None:
            # Preserve the JSON that was parsed and checked. append()
            # invalidates this cache, just as for a freshly exported file.
            archive._export = bytes(wire)
        return archive

    @classmethod
    def unpack(cls, doc):
        # The checksum detects corruption. The service also validates every
        # record and reconstructs a fresh domain before swapping live state.
        if (type(doc) is not dict or doc.keys() != {"format", "blocks", "sha256"}
                or doc["format"] not in (_LEGACY, _PREVIOUS, _STAGE_3, _FORMAT)
                or type(doc["blocks"]) is not list):
            raise ValueError("invalid archive")
        blocks = doc["blocks"]
        if any(type(s) is not str or len(s) > 2 * _BLOCK for s in blocks):
            raise ValueError("invalid block")
        if doc["sha256"] != cls._digest(blocks, doc["format"]):
            raise ValueError("checksum")
        partial = bytearray()
        for index, block in enumerate(blocks):
            try:
                packed = base64.b64decode(block, validate=True)
                stream = zlib.decompressobj()
                raw = stream.decompress(packed, _BLOCK + 1)
            except (zlib.error, binascii.Error) as exc:
                raise ValueError("invalid compressed block") from exc
            # validate=True checks the alphabet and padding syntax. Only
            # the last quantum can have ambiguous unused bits.
            remainder = len(packed) % 3
            if (not stream.eof or stream.unused_data or stream.unconsumed_tail
                    or not 0 < len(raw) <= _BLOCK
                    or (index < len(blocks) - 1 and len(raw) != _BLOCK)
                    or len(block) != 4 * ((len(packed) + 2) // 3)
                    or (remainder and base64.b64encode(packed[-remainder:]).decode("ascii") != block[-4:])):
                raise ValueError("invalid block boundary")
            parts = raw.split(b"\n")
            partial.extend(parts[0])
            if len(parts) > 1:
                yield bytes(partial)
                yield from parts[1:-1]
                partial = bytearray(parts[-1])
        if partial:
            raise ValueError("incomplete record")
