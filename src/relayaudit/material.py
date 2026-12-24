"""Things to put in front of a model: stock records, a picture, a PDF.

Long filler reads like an ordinary stock ledger on purpose. Strings of random
words get refused by safety checks on some models, and a refusal can take the
whole key down with it.
"""

import struct
import zlib

SITES = ("harbour", "north gate", "river road", "hill street", "station", "west yard", "old mill", "park lane")
GOODS = ("paper towels", "garden chairs", "steel brackets", "desk lamps", "coffee filters", "work gloves",
         "storage boxes", "door handles", "wool blankets", "glass jars", "bicycle pumps", "picture frames")
NOTES = ("The count was checked by the morning team.", "The rest will follow next week.",
         "Two boxes were wet and went back to the supplier.", "Nothing was missing from the delivery.",
         "The driver asked for a signed copy.", "The shelf label still has to be changed.")

_GLYPHS = {
    "0": "01110 10001 10011 10101 11001 10001 01110", "1": "00100 01100 00100 00100 00100 00100 01110",
    "2": "01110 10001 00001 00010 00100 01000 11111", "3": "11111 00010 00100 00010 00001 10001 01110",
    "4": "00010 00110 01010 10010 11111 00010 00010", "5": "11111 10000 11110 00001 00001 10001 01110",
    "6": "00110 01000 10000 11110 10001 10001 01110", "7": "11111 00001 00010 00100 01000 01000 01000",
    "8": "01110 10001 10001 01110 10001 10001 01110", "9": "01110 10001 10001 01111 00001 00010 01100",
}
GLYPHS = {digit: rows.split() for digit, rows in _GLYPHS.items()}
SCALE, MARGIN = 10, 30


def record(rng) -> str:
    """One line of about 25 words."""
    return (f"On day {rng.randrange(1, 366)} the {rng.choice(SITES)} store took in {rng.randrange(20, 900)} "
            f"{rng.choice(GOODS)} and sent out {rng.randrange(2, 90)} {rng.choice(GOODS)}. {rng.choice(NOTES)}")


def ledger(rng, words: int, title: str) -> str:
    """Records adding up to about `words` words. The title comes first, so a
    fresh one makes the whole text new to any cache."""
    lines, count = [f"Stock notes {title}"], 0
    while count < words:
        lines.append(record(rng))
        count += len(lines[-1].split())
    return "\n".join(lines)


def digits_png(digits: str) -> bytes:
    """Black digits on white, large enough for any vision model."""
    rows = []
    for y in range(7):
        bits = "0".join(GLYPHS[d][y] for d in digits)
        line = b"\xff" * MARGIN + b"".join((b"\x00" if b == "1" else b"\xff") * SCALE for b in bits) + b"\xff" * MARGIN
        rows += [line] * SCALE
    blank = b"\xff" * len(rows[0])
    rows = [blank] * MARGIN + rows + [blank] * MARGIN

    def chunk(kind: bytes, data: bytes) -> bytes:
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))

    header = struct.pack(">IIBBBBB", len(rows[0]), len(rows), 8, 0, 0, 0, 0)
    pixels = zlib.compress(b"".join(b"\x00" + row for row in rows))
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", header) + chunk(b"IDAT", pixels) + chunk(b"IEND", b"")


def text_pdf(lines: list[str]) -> bytes:
    """A one-page PDF. ASCII text without brackets or backslashes only."""
    page = "BT /F1 18 Tf 72 720 Td 28 TL " + " ".join(f"({line}) Tj T*" for line in lines) + " ET"
    objects = [
        "<< /Type /Catalog /Pages 2 0 R >>", "<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R "
        "/Resources << /Font << /F1 5 0 R >> >> >>",
        f"<< /Length {len(page)} >>\nstream\n{page}\nendstream",
        "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
    ]
    out, offsets = "%PDF-1.4\n", []
    for number, body in enumerate(objects, 1):
        offsets.append(len(out))
        out += f"{number} 0 obj\n{body}\nendobj\n"
    table = "".join(f"{offset:010d} 00000 n \n" for offset in offsets)
    size = len(objects) + 1
    return (out + f"xref\n0 {size}\n0000000000 65535 f \n{table}trailer\n<< /Size {size} /Root 1 0 R >>\n"
            f"startxref\n{len(out)}\n%%EOF\n").encode("ascii")
