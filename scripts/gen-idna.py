#!/usr/bin/env python3
"""Generate src/net/dns/idna/tables.rs, the tables of Unicode that IDNA
needs (UTS #46 and IDNA2008), from the files of the Unicode Character
Database of one version:

    scripts/gen-idna.py <dir>

where <dir> holds, of https://www.unicode.org/Public/<version>/:
idna/IdnaMappingTable.txt, idna/IdnaTestV2.txt, ucd/UnicodeData.txt,
ucd/DerivedNormalizationProps.txt, ucd/extracted/DerivedBidiClass.txt and
ucd/extracted/DerivedJoiningType.txt, all in the one directory. The
version is the one IdnaMappingTable.txt says.

The tables are only looked up for characters IDNA may keep: what the
mapping table maps, ignores or disallows never reaches the others, or is
refused whatever they say of it. Their ranges are made long by giving
those characters the value of their neighbours, which is what keeps the
source small.

It also writes tests/data/idna-test.txt, a part of IdnaTestV2.txt: lines
of each kind of result, which the tests of idna.rs go through.
"""
import pathlib
import re
import sys

MAX = 0x110000

# The kinds of a range of the mapping table, as idna.rs reads them.
VALID, DISALLOWED, IGNORED, MAPPED, OFFSET, ALTERNATE = range(6)

# The bidirectional classes RFC 5893 names; every other is OTHER.
BIDI = ["L", "R", "AL", "AN", "EN", "ES", "CS", "ET", "ON", "BN", "NSM"]
OTHER = len(BIDI)
# The joining types of RFC 5892, appendix A.1; every other is 0.
JOINING = {"L": 1, "D": 2, "R": 3, "T": 4}


def records(path):
    """The fields of each line that is not a comment, and the range of
    characters of the first."""
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        fields = [field.strip() for field in line.split(";")]
        first, _, last = fields[0].partition("..")
        yield range(int(first, 16), int(last or first, 16) + 1), fields[1:]


def ranges(values, dont_care):
    """`values` (one for each character) as runs: (start, value), where a
    character of `dont_care` takes the value of the one before it."""
    runs = []
    current = None
    for c in range(MAX):
        if c in dont_care:
            continue
        if values[c] != current:
            current = values[c]
            runs.append((c, current))
    # What comes before the first character that counts takes its value.
    runs[0] = (0, runs[0][1])
    return runs


def main() -> None:
    ucd = pathlib.Path(sys.argv[1])
    root = pathlib.Path(__file__).resolve().parent.parent
    out = root / "src/net/dns/idna/tables.rs"
    version = re.search(
        r"Version: (\S+)", (ucd / "IdnaMappingTable.txt").read_text()
    ).group(1)

    # The mapping table, nontransitional: a deviation is valid, and so
    # is what IDNA2008 leaves out (NV8, XV8).
    status = [None] * MAX
    target = [None] * MAX
    for chars, fields in records(ucd / "IdnaMappingTable.txt"):
        kind = fields[0]
        for c in chars:
            if kind in ("valid", "deviation"):
                status[c] = VALID
            elif kind == "disallowed":
                status[c] = DISALLOWED
            elif kind == "ignored":
                status[c] = IGNORED
            elif kind == "mapped":
                status[c] = MAPPED
                target[c] = "".join(chr(int(x, 16)) for x in fields[1].split())
            else:
                raise ValueError(kind)
    assert None not in status

    # Ranges of the mapping table: (start, kind, payload).
    data = ""
    entries = []

    def string(text):
        nonlocal data
        at = data.find(text)
        if at < 0:
            at = len(data)
            data += text
        start = len(data[:at].encode())
        length = len(text.encode())
        assert start < 1 << 16 and length < 1 << 8
        return start << 8 | length

    c = 0
    while c < MAX:
        kind = status[c]
        if kind != MAPPED:
            end = c
            while end < MAX and status[end] == kind:
                end += 1
            entries.append((c, kind, 0))
            c = end
            continue
        text = target[c]
        single = len(text) == 1
        delta = ord(text) - c if single else None

        def offset_at(x):
            return status[x] == MAPPED and len(target[x]) == 1 and ord(target[x]) - x == delta

        # A run of characters mapped each to one, the same distance away.
        end = c + 1
        while single and end < MAX and offset_at(end):
            end += 1
        # A run where one in two is so mapped, and the others valid: the
        # capitals and small letters of many alphabets.
        alt = c
        while single and alt + 1 < MAX and status[alt + 1] == VALID and alt + 2 < MAX and offset_at(alt + 2):
            alt += 2
        if alt - c >= 4 and alt - c + 2 > end - c:
            entries.append((c, ALTERNATE, delta & 0xFFFFFFFF))
            # The valid one after the last mapped is a range of its own.
            c = alt + 1
            continue
        if end - c > 1:
            entries.append((c, OFFSET, delta & 0xFFFFFFFF))
            c = end
            continue
        # Mapped to a string: as long as the next ones are mapped to the
        # same.
        end = c + 1
        while end < MAX and status[end] == MAPPED and target[end] == text:
            end += 1
        entries.append((c, MAPPED, string(text)))
        c = end

    # Merge what follows a range of the same kind and payload (an
    # alternate range ends on a mapped character: what follows is valid,
    # and is its own range).
    merged = []
    for entry in entries:
        if merged and merged[-1][1:] == entry[1:] and entry[1] in (VALID, DISALLOWED, IGNORED, MAPPED):
            continue
        merged.append(entry)
    entries = merged

    # What IDNA may keep: valid characters. The other tables need be right
    # only for those, and for what takes part in a canonical
    # decomposition, which normalisation sees.
    keep = {c for c in range(MAX) if status[c] == VALID}

    # Normalisation: canonical combining classes, and canonical
    # decompositions.
    ccc = [0] * MAX
    decomposition = {}
    mark = [0] * MAX
    rows = []
    for line in (ucd / "UnicodeData.txt").read_text().splitlines():
        fields = line.split(";")
        rows.append((int(fields[0], 16), fields))
    for i, (code, fields) in enumerate(rows):
        span = [code]
        if fields[1].endswith(", First>"):
            span = range(code, rows[i + 1][0] + 1)
        elif fields[1].endswith(", Last>"):
            continue
        for c in span:
            ccc[c] = int(fields[3])
            mark[c] = int(fields[2].startswith("M"))
            if fields[5] and not fields[5].startswith("<"):
                decomposition[c] = [int(x, 16) for x in fields[5].split()]
    excluded = set()
    for chars, fields in records(ucd / "DerivedNormalizationProps.txt"):
        if fields[0] == "Full_Composition_Exclusion":
            excluded.update(chars)
    # A character the mapping table maps or ignores is gone before
    # normalisation, and refused where it is not: its decomposition is
    # needed only when it is part of another's.
    parts = {part for c in decomposition for part in decomposition[c]}
    for c in list(decomposition):
        composes = len(decomposition[c]) == 2 and c not in excluded
        if status[c] in (MAPPED, IGNORED) and not composes and c not in parts:
            del decomposition[c]
    for c, chars in decomposition.items():
        keep.add(c)
        keep.update(chars)

    def full(c):
        if c not in decomposition:
            return [c]
        return [x for part in decomposition[c] for x in full(part)]

    longest = max(len(full(c)) for c in decomposition)

    bidi = [OTHER] * MAX
    for chars, fields in records(ucd / "DerivedBidiClass.txt"):
        value = BIDI.index(fields[0]) if fields[0] in BIDI else OTHER
        for c in chars:
            bidi[c] = value
    joining = [0] * MAX
    for chars, fields in records(ucd / "DerivedJoiningType.txt"):
        for c in chars:
            joining[c] = JOINING.get(fields[0], 0)

    dont_care = set(range(MAX)) - keep
    # The combining class, the joining type and whether a character is a
    # mark (General_Category M), in one table; the class as its place in
    # a list of those there are.
    classes = sorted(set(ccc))
    assert len(classes) <= 64
    props = [classes.index(ccc[c]) | joining[c] << 6 | mark[c] << 9 for c in range(MAX)]
    prop_runs = ranges(props, dont_care)
    bidi_runs = ranges(bidi, dont_care)

    # The decompositions, one step at a time: the character, and the one
    # or two it is made of; whether a pair composes back is a bit.
    decomp = []
    for c in sorted(decomposition):
        parts = decomposition[c] + [0]
        composes = len(decomposition[c]) == 2 and c not in excluded
        decomp.append(c << 43 | parts[0] << 22 | parts[1] << 1 | int(composes))
    composing = sorted(
        (i for i, entry in enumerate(decomp) if entry & 1),
        key=lambda i: ((decomp[i] >> 22) & 0x1FFFFF, (decomp[i] >> 1) & 0x1FFFFF),
    )

    def escape(text):
        out = []
        for ch in text:
            if 0x20 <= ord(ch) < 0x7F and ch not in '"\\':
                out.append(ch)
            else:
                out.append(f"\\u{{{ord(ch):x}}}")
        return "".join(out)

    def array(name, kind, values, doc):
        lines = [f"{doc}", "#[rustfmt::skip]", f"pub(super) static {name}: [{kind}; {len(values)}] = ["]
        row = ""
        for value in values:
            item = f"{value:#x},"
            if len(row) + len(item) + 1 > 99:
                lines.append(row)
                row = ""
            row += (" " if row else "") + item
        if row:
            lines.append(row)
        lines.append("];")
        return "\n".join(lines)

    chunks = []
    row = ""
    for ch in data:
        if len(row) + len(escape(ch)) > 88:
            chunks.append(f'    "{row}",')
            row = ""
        row += escape(ch)
    chunks.append(f'    "{row}",')
    text = [
        f"//! The tables of Unicode {version} that IDNA needs: the mapping of",
        "//! UTS #46, canonical decompositions, combining classes, joining types",
        "//! and bidirectional classes.",
        "//!",
        "//! Generated by `scripts/gen-idna.py`: do not edit.",
        "",
        f"/// The most characters a canonical decomposition has.",
        f"pub(super) const MAX_DECOMPOSITION: usize = {longest};",
        "",
        array(
            "MAPPING",
            "u64",
            [start << 43 | kind << 40 | payload for start, kind, payload in entries],
            "/// The mapping of UTS #46, as ranges: the first character (from bit 43),\n"
            "/// the kind (3 bits, from bit 40), and what the kind needs: an offset\n"
            "/// and a length in `MAPPED` (16 and 8 bits), or a distance (32 bits).",
        ),
        "",
        "/// What characters are mapped to, one after the other.",
        "#[rustfmt::skip]",
        "pub(super) static MAPPED: &str = concat!(",
        *chunks,
        ");",
        "",
        array(
            "PROPERTIES",
            "u32",
            [start << 10 | value for start, value in prop_runs],
            "/// As ranges (the first character from bit 10): whether a character\n"
            "/// is a mark (bit 9), its joining type (bits 6 to 8: none, `L`, `D`,\n"
            "/// `R`, `T`) and its canonical combining class (bits 0 to 5, its\n"
            "/// place in `CLASSES`).",
        ),
        "",
        array("CLASSES", "u8", classes, "/// The canonical combining classes there are."),
        "",
        array(
            "BIDI",
            "u32",
            [start << 4 | value for start, value in bidi_runs],
            "/// As ranges (the first character from bit 4): the bidirectional\n"
            "/// class, the place in `L R AL AN EN ES CS ET ON BN NSM`, or 11 for\n"
            "/// another.",
        ),
        "",
        array(
            "DECOMPOSITIONS",
            "u64",
            decomp,
            "/// The canonical decompositions, one step: the character (from bit\n"
            "/// 43), the first (from bit 22) and the second (from bit 1, 0 for none)\n"
            "/// it is made of, and whether the two compose back (bit 0).",
        ),
        "",
        array(
            "COMPOSITIONS",
            "u16",
            composing,
            "/// The places in `DECOMPOSITIONS` of the pairs that compose, in the\n"
            "/// order of the pairs.",
        ),
    ]
    source = "\n".join(text) + "\n"
    out.write_text(source)
    print(
        f"Unicode {version}: {len(entries)} mapping ranges, {len(data.encode())} bytes mapped to, "
        f"{len(prop_runs)} property ranges, {len(bidi_runs)} bidi ranges, "
        f"{len(decomp)} decompositions, {len(composing)} compositions; "
        f"{len(source.encode())} bytes of source"
    )

    tests(ucd / "IdnaTestV2.txt", root / "tests/data/idna-test.txt")


def tests(source, out):
    """A part of the conformance tests: for each error, the first lines
    that have it, the first that have none, and one line in 50 of the
    rest."""
    header = []
    kept = []
    seen = {}
    count = 0
    for line in source.read_text(encoding="utf-8").splitlines():
        if line.startswith("#") or not line.strip():
            if not count and line.startswith("#") and "=====" not in line:
                header.append(line)
            continue
        count += 1
        columns = [column.strip() for column in line.split("#")[0].split(";")]
        errors = set(re.findall(r"[A-Z][0-9_]+", " ".join(columns[2:]))) or {""}
        wanted = count % 50 == 0
        for error in errors:
            seen[error] = seen.get(error, 0) + 1
            wanted |= seen[error] <= (40 if error == "" else 8)
        if wanted:
            kept.append(line.split("#")[0].rstrip())
    text = "\n".join(header + ["#", f"# {len(kept)} of {count} lines.", *kept]) + "\n"
    out.write_text(text, encoding="utf-8")
    print(f"{len(kept)} of {count} test lines, {len(text.encode())} bytes")


if __name__ == "__main__":
    main()
