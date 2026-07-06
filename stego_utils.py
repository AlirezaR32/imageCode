"""
stego_utils.py

Least-significant-bit (LSB) image steganography.

Every pixel channel byte (R, G, B) has its lowest bit overwritten with one
bit of our payload. Changing the lowest bit shifts a color value by at most
1/255 -- invisible to the eye, but recoverable by reading those bits back
in the same order.

Payload layout written into the image:
    [ 4-byte big-endian length header ][ payload bytes ]

The output image MUST be saved as PNG (or another lossless format). JPEG's
compression rewrites pixel values and would destroy the hidden bits.
"""

from PIL import Image

HEADER_BITS = 32  # 4-byte big-endian length prefix


def _bytes_to_bits(data: bytes):
    for byte in data:
        for i in range(7, -1, -1):
            yield (byte >> i) & 1


def _bits_to_bytes(bits) -> bytes:
    bits = list(bits)
    out = bytearray()
    for i in range(0, len(bits), 8):
        chunk = bits[i:i + 8]
        value = 0
        for bit in chunk:
            value = (value << 1) | bit
        out.append(value)
    return bytes(out)


def capacity_bytes(image_path: str) -> int:
    """Max payload (in bytes, after the length header) this image can hold."""
    with Image.open(image_path) as img:
        width, height = img.size
        channels = 3  # we always normalize to RGB before embedding
    total_bits = width * height * channels
    return max(0, (total_bits - HEADER_BITS) // 8)


def encode_data_into_image(image_path: str, data: bytes, output_path: str) -> None:
    """Hide `data` inside the image and save the result as a lossless PNG."""
    img = Image.open(image_path).convert("RGB")
    pixels = bytearray(img.tobytes())

    payload = len(data).to_bytes(4, "big") + data
    needed_bits = len(payload) * 8

    if needed_bits > len(pixels):
        raise ValueError(
            f"Message too large for this image. Capacity is "
            f"{(len(pixels) - HEADER_BITS) // 8} bytes, message needs {len(data)} bytes. "
            f"Use a larger image or a shorter message."
        )

    for i, bit in enumerate(_bytes_to_bits(payload)):
        pixels[i] = (pixels[i] & 0xFE) | bit

    Image.frombytes("RGB", img.size, bytes(pixels)).save(output_path, format="PNG")


def decode_data_from_image(image_path: str) -> bytes:
    """Extract hidden bytes previously written by encode_data_into_image()."""
    img = Image.open(image_path).convert("RGB")
    pixels = img.tobytes()

    if len(pixels) < HEADER_BITS:
        raise ValueError("Image is too small to contain a hidden message.")

    header_bits = (byte & 1 for byte in pixels[:HEADER_BITS])
    length = int.from_bytes(_bits_to_bytes(header_bits), "big")

    start, end = HEADER_BITS, HEADER_BITS + length * 8
    if length < 0 or end > len(pixels):
        raise ValueError(
            "Declared message length is impossible for this image's size -- "
            "this image probably has no hidden message, or it was re-compressed "
            "(e.g. saved as JPEG) after encoding, which destroys the data."
        )

    return _bits_to_bytes(byte & 1 for byte in pixels[start:end])
