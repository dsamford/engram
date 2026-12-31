"""Engram's C ABI, driven from Python with nothing but ctypes.

What this guards. A C ABI is for the languages that are not C, and none of
them has a C compiler in the loop: they load the shared library and call it
by name, with whatever they believe the signatures to be. This is that, in
the smallest form: the library is loaded with ctypes, parameters are encoded
and rows decoded by a PackStream reader and writer written here in pure
Python from the layout in engram.h, and nothing from the crate is imported.

If the encoding's documentation were not enough to write a decoder from, or
a function needed something only a C compiler provides, this would be where
it showed.

Usage: python smoke.py <path to the shared library> <path to engram.h>
"""

import ctypes
import re
import struct
import sys
import threading

checks = 0


def check(condition, what):
    global checks
    checks += 1
    if not condition:
        raise AssertionError(what)


# ---- PackStream, as engram.h lays it out ---------------------------------


class Structure:
    """A structure: its tag byte, and its fields."""

    def __init__(self, tag, fields):
        self.tag = tag
        self.fields = fields


def pack(value, out):
    """Append one value's encoding to the bytearray `out`."""
    if value is None:
        out.append(0xC0)
    elif value is True:
        out.append(0xC3)
    elif value is False:
        out.append(0xC2)
    elif isinstance(value, int):
        if -16 <= value <= 127:
            out += struct.pack(">b", value)
        elif -128 <= value <= 127:
            out += b"\xC8" + struct.pack(">b", value)
        elif -32768 <= value <= 32767:
            out += b"\xC9" + struct.pack(">h", value)
        elif -(2**31) <= value < 2**31:
            out += b"\xCA" + struct.pack(">i", value)
        else:
            out += b"\xCB" + struct.pack(">q", value)
    elif isinstance(value, float):
        out += b"\xC1" + struct.pack(">d", value)
    elif isinstance(value, str):
        data = value.encode("utf-8")
        size(len(data), 0x80, 0xD0, out)
        out += data
    elif isinstance(value, (list, tuple)):
        size(len(value), 0x90, 0xD4, out)
        for item in value:
            pack(item, out)
    elif isinstance(value, dict):
        size(len(value), 0xA0, 0xD8, out)
        for key in value:
            pack(key, out)
            pack(value[key], out)
    elif isinstance(value, Structure):
        out.append(0xB0 | len(value.fields))
        out.append(value.tag)
        for field in value.fields:
            pack(field, out)
    else:
        raise TypeError("no encoding for %r" % (value,))


def size(n, tiny, sized, out):
    if n < 16:
        out.append(tiny | n)
    elif n < 0x100:
        out += bytes([sized, n])
    elif n < 0x10000:
        out += bytes([sized + 1]) + struct.pack(">H", n)
    else:
        out += bytes([sized + 2]) + struct.pack(">I", n)


class Reader:
    """A decoder over bytes: `value()` reads the next one."""

    def __init__(self, data):
        self.data = data
        self.at = 0

    def take(self, n):
        taken = self.data[self.at : self.at + n]
        if len(taken) != n:
            raise ValueError("the bytes end in the middle of a value")
        self.at += n
        return taken

    def uint(self, width):
        return int.from_bytes(self.take(width), "big")

    def value(self):
        marker = self.take(1)[0]
        if marker == 0xC0:
            return None
        if marker == 0xC2:
            return False
        if marker == 0xC3:
            return True
        if marker <= 0x7F:
            return marker
        if marker >= 0xF0:
            return marker - 0x100
        if marker == 0xC8:
            return struct.unpack(">b", self.take(1))[0]
        if marker == 0xC9:
            return struct.unpack(">h", self.take(2))[0]
        if marker == 0xCA:
            return struct.unpack(">i", self.take(4))[0]
        if marker == 0xCB:
            return struct.unpack(">q", self.take(8))[0]
        if marker == 0xC1:
            return struct.unpack(">d", self.take(8))[0]
        if 0x80 <= marker <= 0x8F:
            return self.take(marker & 0x0F).decode("utf-8")
        if marker in (0xD0, 0xD1, 0xD2):
            return self.take(self.uint(1 << (marker - 0xD0))).decode("utf-8")
        if marker in (0xCC, 0xCD, 0xCE):
            return bytes(self.take(self.uint(1 << (marker - 0xCC))))
        if 0x90 <= marker <= 0x9F:
            return [self.value() for _ in range(marker & 0x0F)]
        if marker in (0xD4, 0xD5, 0xD6):
            return [self.value() for _ in range(self.uint(1 << (marker - 0xD4)))]
        if 0xA0 <= marker <= 0xAF:
            return self.entries(marker & 0x0F)
        if marker in (0xD8, 0xD9, 0xDA):
            return self.entries(self.uint(1 << (marker - 0xD8)))
        if 0xB0 <= marker <= 0xBF:
            tag = self.take(1)[0]
            return Structure(tag, [self.value() for _ in range(marker & 0x0F)])
        raise ValueError("0x%02X is no marker" % marker)

    def entries(self, n):
        entries = {}
        for _ in range(n):
            key = self.value()
            entries[key] = self.value()
        return entries


def unpack(data):
    reader = Reader(data)
    value = reader.value()
    if reader.at != len(data):
        raise ValueError("bytes follow the value")
    return value


# ---- The library ----------------------------------------------------------

u8p = ctypes.POINTER(ctypes.c_uint8)
u64 = ctypes.c_uint64
i32 = ctypes.c_int32
size_t = ctypes.c_size_t
# The host's embedding function, `engram_embed_callback`.
EMBED = ctypes.CFUNCTYPE(
    i32,
    ctypes.c_void_p,
    ctypes.POINTER(u8p),
    ctypes.POINTER(size_t),
    size_t,
    ctypes.POINTER(ctypes.c_float),
    size_t,
    u8p,
    size_t,
)


def load(path):
    lib = ctypes.CDLL(path)
    out_u64 = ctypes.POINTER(u64)
    out_text = [ctypes.POINTER(u8p), ctypes.POINTER(size_t)]
    signatures = {
        "engram_abi_version": (ctypes.c_uint32, []),
        "engram_library_version": (i32, out_text),
        "engram_library_live_handles": (i32, [out_u64]),
        "engram_status_name": (i32, [i32] + out_text),
        "engram_status_category": (i32, [i32, ctypes.POINTER(i32)]),
        "engram_error_category": (i32, [u64, ctypes.POINTER(i32)]),
        "engram_error_code": (i32, [u64, ctypes.POINTER(i32)]),
        "engram_error_message": (i32, [u64] + out_text),
        "engram_error_status": (i32, [u64] + out_text),
        "engram_error_free": (i32, [u64]),
        "engram_options_new": (i32, [out_u64, out_u64]),
        "engram_options_set": (i32, [u64, ctypes.c_char_p, size_t, ctypes.c_char_p, size_t, out_u64]),
        "engram_options_set_embedder": (
            i32,
            [u64, ctypes.c_char_p, size_t, ctypes.c_char_p, size_t, ctypes.c_uint32, EMBED, ctypes.c_void_p, out_u64],
        ),
        "engram_options_free": (i32, [u64]),
        "engram_database_open": (i32, [u64, out_u64, out_u64]),
        "engram_database_close": (i32, [u64, u64, out_u64]),
        "engram_session_open": (i32, [u64, out_u64, out_u64]),
        "engram_session_close": (i32, [u64]),
        "engram_session_run": (
            i32,
            [u64, ctypes.c_char_p, size_t, ctypes.c_char_p, size_t, ctypes.c_uint32, out_u64, out_u64],
        ),
        "engram_session_begin": (i32, [u64, ctypes.c_uint32, ctypes.c_char_p, size_t, out_u64]),
        "engram_session_commit": (i32, [u64] + out_text + [out_u64]),
        "engram_session_rollback": (i32, [u64, out_u64]),
        "engram_result_column_count": (i32, [u64, ctypes.POINTER(size_t), out_u64]),
        "engram_result_column_name": (i32, [u64, size_t] + out_text + [out_u64]),
        "engram_result_row_count": (i32, [u64, out_u64, out_u64]),
        "engram_result_set_encoding": (i32, [u64, ctypes.c_uint32, out_u64]),
        "engram_result_fetch": (i32, [u64, size_t, size_t] + out_text + [ctypes.POINTER(size_t), out_u64]),
        "engram_result_free": (i32, [u64]),
    }
    for name, (restype, argtypes) in signatures.items():
        function = getattr(lib, name)
        function.restype = restype
        function.argtypes = argtypes
    return lib


class Failed(Exception):
    def __init__(self, status, message, neo4j):
        Exception.__init__(self, "%d: %s" % (status, message))
        self.status = status
        self.message = message
        self.neo4j = neo4j


def text_of(lib, function, *arguments):
    at, length = u8p(), size_t()
    status = function(*arguments, ctypes.byref(at), ctypes.byref(length))
    if status != 0:
        raise Failed(status, "", "")
    check(at[length.value] == 0, "text handed out has a NUL after it")
    return ctypes.string_at(at, length.value).decode("utf-8")


def call(lib, function, *arguments):
    """Call a function whose last argument is `error_out`."""
    error = u64(0)
    status = function(*arguments, ctypes.byref(error))
    if status != 0:
        check(error.value != 0, "a call that failed handed back an error")
        message = text_of(lib, lib.engram_error_message, error)
        neo4j = text_of(lib, lib.engram_error_status, error)
        code = i32()
        check(lib.engram_error_code(error, ctypes.byref(code)) == 0, "an error has a code")
        check(code.value == status, "an error's code is its call's status")
        check(lib.engram_error_free(error) == 0, "an error is freed")
        raise Failed(status, message, neo4j)
    check(error.value == 0, "a call that succeeded set its error to 0")


def run(lib, session, statement, params=None):
    text = statement.encode("utf-8")
    encoded = bytearray()
    if params is not None:
        pack(params, encoded)
    result = u64()
    call(lib, lib.engram_session_run, session, text, len(text), bytes(encoded), len(encoded), 0, ctypes.byref(result))
    return result


def columns(lib, result):
    count = size_t()
    call(lib, lib.engram_result_column_count, result, ctypes.byref(count))
    names = []
    for index in range(count.value):
        at, length, error = u8p(), size_t(), u64()
        status = lib.engram_result_column_name(result, index, ctypes.byref(at), ctypes.byref(length), ctypes.byref(error))
        check(status == 0, "a column has a name")
        names.append(ctypes.string_at(at, length.value).decode("utf-8"))
    return names


def vector_of(value):
    """A vector's coordinates, decoded as engram.h lays a vector out.

    Structure 56 has two fields and BOTH are byte arrays: the type is a byte
    array of length 1 holding the coordinate type's marker, and the
    coordinates are a byte array packed at that type's width. A decoder that
    took the type for a bare byte would misread every vector, so the shape
    is checked here field by field rather than taken on trust.
    """
    check(isinstance(value, Structure) and value.tag == 0x56, "a vector is structure 56")
    check(len(value.fields) == 2, "of two fields")
    kind, packed = value.fields
    check(isinstance(kind, bytes) and len(kind) == 1, "its type is a byte array of length 1")
    check(isinstance(packed, bytes), "its coordinates are a byte array")
    width, code = {
        0xC8: (1, "b"),
        0xC9: (2, "h"),
        0xCA: (4, "i"),
        0xCB: (8, "q"),
        0xC6: (4, "f"),
        0xC1: (8, "d"),
    }[kind[0]]
    check(len(packed) % width == 0, "a whole number of coordinates")
    return list(struct.unpack(">%d%s" % (len(packed) // width, code), packed))


def rows(lib, result, encoding=0, max_rows=0, raw=None):
    """Every row of a result, decoded from its chunks, and the result freed.

    `raw`, when a list is passed, receives each chunk's own bytes.
    """
    call(lib, lib.engram_result_set_encoding, result, encoding)
    out = []
    chunks = 0
    while True:
        at, length, count = u8p(), size_t(), size_t()
        call(lib, lib.engram_result_fetch, result, max_rows, 0, ctypes.byref(at), ctypes.byref(length), ctypes.byref(count))
        if raw is not None:
            raw.append(ctypes.string_at(at, length.value))
        chunk = unpack(ctypes.string_at(at, length.value))
        check(isinstance(chunk, list) and len(chunk) == count.value, "a chunk is the list of rows it says it is")
        if count.value == 0:
            break
        out.extend(chunk)
        chunks += 1
    check(lib.engram_result_free(result) == 0, "a result is freed")
    return out, chunks


def embeds_in_python(lib):
    """`ai.text.embed` asks a function written in Python."""

    def embed(user, texts, lengths, count, vectors, vectors_len, message, message_len):
        # ctypes answers 0, a success, where a function of ours raises: so
        # nothing here may raise without being caught.
        try:
            for i in range(count):
                text = ctypes.string_at(texts[i], lengths[i]).decode("utf-8")
                if text == "no":
                    reason = b"it says no\x00"
                    ctypes.memmove(message, reason, len(reason))
                    return 2
                vectors[2 * i] = float(len(text))
                vectors[2 * i + 1] = 1.0
            return 0
        except Exception:
            return 2

    # Kept until the database is closed: the library calls it until then.
    callback = EMBED(embed)
    options, db, session = u64(), u64(), u64()
    call(lib, lib.engram_options_new, ctypes.byref(options))
    call(lib, lib.engram_options_set_embedder, options, b"mine", 4, b"lengths@1", 9, 2, callback, None)
    call(lib, lib.engram_database_open, options, ctypes.byref(db))
    check(lib.engram_options_free(options) == 0, "options are freed")
    call(lib, lib.engram_session_open, db, ctypes.byref(session))
    decoded, _ = rows(lib, run(lib, session, "CALL ai.text.embedBatch(['four', 'no more'], 'mine') YIELD vector RETURN vector"))
    check([vector_of(row[0]) for row in decoded] == [[4.0, 1.0], [7.0, 1.0]], "one vector for each text")
    try:
        run(lib, session, "RETURN ai.text.embed('no', 'mine')")
        check(False, "a text the function refused was embedded")
    except Failed as refused:
        check("it says no" in refused.message, "the function's own reason")
    check(lib.engram_session_close(session) == 0, "the session closes")
    call(lib, lib.engram_database_close, db, 5000)


def main():
    library_path, header_path = sys.argv[1], sys.argv[2]
    lib = load(library_path)

    # The version the library was built with is the header's.
    header = open(header_path, encoding="ascii").read()
    major = int(re.search(r"#define ENGRAM_ABI_MAJOR UINT32_C\((\d+)\)", header).group(1))
    minor = int(re.search(r"#define ENGRAM_ABI_MINOR UINT32_C\((\d+)\)", header).group(1))
    check(lib.engram_abi_version() == (major << 16) | minor, "the library's ABI version is the header's")
    check(re.fullmatch(r"\d+\.\d+\.\d+.*", text_of(lib, lib.engram_library_version)), "a version")
    check(text_of(lib, lib.engram_status_name, 1014) == "busy", "a status has a name")

    # A status's category is asked for. The header's numbers are read from
    # the header, and the two thousands that share a category are checked to.
    def defined(name):
        return int(re.search(r"#define %s \(?(-?\d+)\)?" % name, header).group(1))

    def category_of(status):
        category = i32(-1)
        got = lib.engram_status_category(status, ctypes.byref(category))
        return got, category.value

    check(category_of(defined("ENGRAM_ERR_BUSY")) == (0, defined("ENGRAM_CATEGORY_MISUSE")), "busy is misuse")
    transient = defined("ENGRAM_CATEGORY_TRANSIENT")
    check(category_of(defined("ENGRAM_ERR_CONFLICT")) == (0, transient), "a conflict is transient")
    check(category_of(defined("ENGRAM_ERR_RATE_LIMITED")) == (0, transient), "and so is a rate limit")
    check(category_of(0)[0] == defined("ENGRAM_ERR_INVALID_ARGUMENT"), "ENGRAM_OK has no category")

    live = u64(99)
    check(lib.engram_library_live_handles(ctypes.byref(live)) == 0 and live.value == 0, "nothing is live yet")

    # Open a database in memory.
    options, db, session = u64(), u64(), u64()
    call(lib, lib.engram_options_new, ctypes.byref(options))
    call(lib, lib.engram_options_set, options, b"workers", 7, b"2", 1)
    try:
        call(lib, lib.engram_options_set, options, b"grup_commit", 11, b"false", 5)
        check(False, "a misspelt option was accepted")
    except Failed as refused:
        check(refused.status == 1004 and "group_commit" in refused.message, "a misspelt option is refused by name")
    call(lib, lib.engram_database_open, options, ctypes.byref(db))
    check(lib.engram_options_free(options) == 0, "options are freed")
    call(lib, lib.engram_session_open, db, ctypes.byref(session))

    # Parameters in, a node and values out: encoded and decoded here.
    params = {
        "name": "Ada",
        "born": 1815,
        "tags": ["mathematics", "engines"],
        "ratio": 2.5,
        "yes": True,
        "nothing": None,
        "nested": {"deep": [1, {"deeper": "ü世界"}]},
        "when": Structure(0x44, [18295]),
        "big": -(2**62),
    }
    result = run(
        lib,
        session,
        "CREATE (p:Person:Pioneer {name: $name, born: $born}) "
        "RETURN p, $tags AS tags, $ratio AS ratio, $yes AS yes, $nothing AS nothing, $nested AS nested, "
        "$when AS d, $big AS big, 'a\x00b' AS nul",
        params,
    )
    check(columns(lib, result) == ["p", "tags", "ratio", "yes", "nothing", "nested", "d", "big", "nul"], "column names")
    count = u64()
    call(lib, lib.engram_result_row_count, result, ctypes.byref(count))
    check(count.value == 1, "one row")
    decoded, _ = rows(lib, result)
    row = decoded[0]
    node = row[0]
    check(isinstance(node, Structure) and node.tag == 0x4E and len(node.fields) == 4, "a node is structure 4E")
    node_id, labels, properties, element_id = node.fields
    check(sorted(labels) == ["Person", "Pioneer"], "the node's labels")
    check(properties == {"born": 1815, "name": "Ada"}, "the node's properties")
    check(element_id == "n:%d" % node_id, "the node's element id")
    check(row[1] == params["tags"] and row[2] == 2.5 and row[3] is True and row[4] is None, "scalars and a list")
    check(row[5] == params["nested"], "a nested map, with text that is not ASCII")
    check(isinstance(row[6], Structure) and row[6].tag == 0x44 and row[6].fields == [18295], "a date")
    check(row[7] == -(2**62), "a 64-bit integer")
    check(row[8] == "a\x00b", "a NUL inside text is a character")

    # Many rows, in chunks; and the two encodings of one vector.
    decoded, chunks = rows(lib, run(lib, session, "UNWIND range(1, 5000) AS i RETURN i, toString(i)"), max_rows=1000)
    check(len(decoded) == 5000 and chunks == 5, "5000 rows in five chunks")
    check(sum(r[0] for r in decoded) == 5000 * 5001 // 2 and decoded[41] == [42, "42"], "every row, once")
    raw = []
    full, _ = rows(lib, run(lib, session, "RETURN vector([0.5, -1.5], 2, FLOAT32) AS v"), encoding=0, raw=raw)
    check(vector_of(full[0][0]) == [0.5, -1.5], "a vector, decoded as the header lays it out")
    # The bytes themselves: structure 56 of two fields, the type as a byte
    # array of length 1 (CC 01 C6), then eight bytes of coordinates (CC 08).
    # The header gives this very sequence as its example.
    layout = b"\xB2\x56\xCC\x01\xC6\xCC\x08" + struct.pack(">2f", 0.5, -1.5)
    check(layout in raw[0], "a vector's bytes are B2 56 CC 01 <type> CC <length> <coordinates>")
    check("B2 56 CC 01 C6 CC 08" in header, "and the header says so")
    compat, _ = rows(lib, run(lib, session, "RETURN vector([0.5, -1.5], 2, FLOAT32) AS v"), encoding=1)
    check(compat[0][0] == [0.5, -1.5], "the same vector as a Bolt 5 driver is sent it: a list")

    # A statement that fails: a status, a message, and the status a driver
    # would have been sent.
    try:
        run(lib, session, "MATCH (n RETURN n")
        check(False, "a syntax error was accepted")
    except Failed as refused:
        check(refused.status == 2001, "a syntax error is ENGRAM_ERR_SYNTAX")
        check(refused.neo4j == "Neo.ClientError.Statement.SyntaxError", "and says what a driver would be told")
        check(len(refused.message) > 0, "and why")

    # A node in the parameters is refused, as a Bolt server refuses it.
    try:
        run(lib, session, "RETURN $n", {"n": node})
        check(False, "a node was accepted as a parameter")
    except Failed as refused:
        check(refused.status == 2005 and "parameter" in refused.message, "a node is no parameter")

    # A transaction that is rolled back leaves nothing.
    call(lib, lib.engram_session_begin, session, 0, b"", 0)
    check(lib.engram_result_free(run(lib, session, "CREATE (:Draft)")) == 0, "a statement in it")
    call(lib, lib.engram_session_rollback, session)
    decoded, _ = rows(lib, run(lib, session, "MATCH (d:Draft) RETURN count(d)"))
    check(decoded == [[0]], "a rolled-back transaction published nothing")
    call(lib, lib.engram_session_begin, session, 0, b"", 0)
    check(lib.engram_result_free(run(lib, session, "CREATE (:Draft)")) == 0, "a statement in it")
    check(len(text_of(lib, lambda *a: lib.engram_session_commit(*a, None), session)) > 0, "a commit names its point")

    # A freed handle is refused, not used.
    stale = run(lib, session, "RETURN 1")
    check(lib.engram_result_free(stale) == 0, "freed")
    check(lib.engram_result_free(stale) == 1011, "freed twice is ENGRAM_ERR_INVALID_HANDLE")
    try:
        rows(lib, stale)
        check(False, "a freed result was read")
    except Failed as refused:
        check(refused.status == 1011, "a freed result is refused")

    # An error made on one thread is read on another: nothing about a
    # failure is kept per thread.
    made = []

    def fail_elsewhere():
        error, result = u64(), u64()
        status = lib.engram_session_run(session, b"RETURN 1 / 0", 12, b"", 0, 0, ctypes.byref(result), ctypes.byref(error))
        made.append((status, error.value))

    worker = threading.Thread(target=fail_elsewhere)
    worker.start()
    worker.join()
    status, error = made[0]
    check(status == 2004 and error != 0, "a division by zero is ENGRAM_ERR_ARGUMENT")
    check(len(text_of(lib, lib.engram_error_message, error)) > 0, "its message, read on another thread")
    check(lib.engram_error_free(error) == 0, "and freed there")

    check(lib.engram_session_close(session) == 0, "the session closes")
    call(lib, lib.engram_database_close, db, 5000)
    embeds_in_python(lib)
    check(lib.engram_library_live_handles(ctypes.byref(live)) == 0 and live.value == 0, "every handle was freed")
    print("smoke: OK (%d checks)" % checks)


if __name__ == "__main__":
    main()
