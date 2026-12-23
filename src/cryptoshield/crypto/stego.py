"""LSB message hiding for PNG images. Hiding is not encryption."""
import struct
from PIL import Image

MAGIC = b"CSST"
HEADER_BYTES = 8
HEADER_BITS = HEADER_BYTES * 8


def _has_alpha(image: Image.Image) -> bool:
    return image.mode in ("RGBA", "LA", "PA") or "transparency" in image.info


def hide_message(input_path: str, output_path: str, message: str) -> None:
    with Image.open(input_path) as src:
        preserve_alpha = _has_alpha(src)
        image = src.convert("RGBA" if preserve_alpha else "RGB")

    raw = message.encode("utf-8")
    payload = MAGIC + struct.pack(">I", len(raw)) + raw
    total_bits = len(payload) * 8

    pixels = list(image.getdata())
    if total_bits > len(pixels) * 3:
        raise ValueError("Mesaj bu görüntüye sığmıyor. Daha büyük bir PNG seçin.")

    bit_iter = (
        (byte >> shift) & 1
        for byte in payload
        for shift in range(7, -1, -1)
    )

    new_pixels = []
    exhausted = False
    for pixel in pixels:
        if exhausted:
            new_pixels.append(pixel)
            continue
        channels = list(pixel)
        for c in range(3):
            bit = next(bit_iter, None)
            if bit is None:
                exhausted = True
                break
            channels[c] = (channels[c] & 0xFE) | bit
        new_pixels.append(tuple(channels))

    image.putdata(new_pixels)
    image.save(output_path, format="PNG")


def extract_message(input_path: str) -> str:
    with Image.open(input_path) as src:
        image = src.convert("RGBA" if _has_alpha(src) else "RGB")
        total_capacity_bits = image.width * image.height * 3
        if total_capacity_bits < HEADER_BITS:
            raise ValueError("Görüntü CryptoShield başlığı için çok küçük.")

        channel_bits = (
            channel & 1
            for pixel in image.getdata()
            for channel in pixel[:3]
        )

        def read_bytes(count: int) -> bytes:
            out = bytearray()
            for _ in range(count):
                val = 0
                for _ in range(8):
                    val = (val << 1) | next(channel_bits)
                out.append(val)
            return bytes(out)

        header = read_bytes(HEADER_BYTES)
        if header[:4] != MAGIC:
            raise ValueError("Bu görüntüde CryptoShield steganografi mesajı bulunamadı.")

        length = struct.unpack(">I", header[4:])[0]
        if HEADER_BITS + length * 8 > total_capacity_bits:
            raise ValueError("Gizli mesaj verisi eksik veya bozulmuş.")

        raw = read_bytes(length)

    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError("Çıkarılan veri geçerli UTF-8 metni değil.") from exc
