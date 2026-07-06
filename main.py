"""
main.py -- CLI for hiding/revealing an encrypted message inside a photo.

Examples:
    # Hide a message
    python main.py encode -i cover.jpg -o secret.png -m "meet at 9pm" -p "our-password"

    # Hide the contents of a text file instead
    python main.py encode -i cover.jpg -o secret.png -f note.txt -p "our-password"

    # Reveal it again (on the other person's machine, with the same password)
    python main.py decode -i secret.png -p "our-password"

    # Check how much text an image can hold before encoding
    python main.py capacity -i cover.jpg
"""

import argparse
import sys

from crypto_utils import encrypt_message, decrypt_message
from stego_utils import encode_data_into_image, decode_data_from_image, capacity_bytes


def cmd_encode(args):
    if args.file:
        with open(args.file, "r", encoding="utf-8") as f:
            message = f.read()
    else:
        message = args.message

    if not message:
        sys.exit("Error: provide a message with -m \"text\" or a file with -f path.txt")

    encrypted = encrypt_message(message, args.password)

    cap = capacity_bytes(args.input)
    if len(encrypted) > cap:
        sys.exit(
            f"Error: message too large for this image "
            f"(needs {len(encrypted)} bytes, image holds {cap} bytes). "
            f"Use a bigger image or a shorter message."
        )

    output_path = args.output
    if not output_path.lower().endswith(".png"):
        output_path += ".png"
        print(f"Note: hidden data must stay lossless, so saving as '{output_path}' (PNG).")

    encode_data_into_image(args.input, encrypted, output_path)
    print(f"Done. Encrypted message hidden in '{output_path}'.")
    print("Send this exact PNG file -- don't let it get re-saved as JPEG or")
    print("re-compressed by a messaging app's 'photo' mode (use 'send as file'/'document').")


def cmd_decode(args):
    try:
        payload = decode_data_from_image(args.input)
        message = decrypt_message(payload, args.password)
    except ValueError as e:
        sys.exit(f"Error: {e}")

    print("Recovered message:")
    print(message)


def cmd_capacity(args):
    cap = capacity_bytes(args.input)
    print(f"'{args.input}' can hide up to ~{cap} bytes of encrypted payload "
          f"(roughly {max(cap - 100, 0)} characters of plain text, after encryption overhead).")


def build_parser():
    parser = argparse.ArgumentParser(description="Hide/reveal an encrypted message inside a photo.")
    sub = parser.add_subparsers(dest="command", required=True)

    enc = sub.add_parser("encode", help="Encrypt a message and hide it in an image")
    enc.add_argument("-i", "--input", required=True, help="Path to the cover image (jpg/png/bmp)")
    enc.add_argument("-o", "--output", required=True, help="Path to save the resulting image (.png)")
    enc.add_argument("-m", "--message", help="Message text to hide")
    enc.add_argument("-f", "--file", help="Path to a text file whose contents will be hidden")
    enc.add_argument("-p", "--password", required=True, help="Shared passphrase")
    enc.set_defaults(func=cmd_encode)

    dec = sub.add_parser("decode", help="Reveal and decrypt a message hidden in an image")
    dec.add_argument("-i", "--input", required=True, help="Path to the image containing a hidden message")
    dec.add_argument("-p", "--password", required=True, help="Shared passphrase")
    dec.set_defaults(func=cmd_decode)

    cap = sub.add_parser("capacity", help="Check how much text an image can hold")
    cap.add_argument("-i", "--input", required=True, help="Path to the image to check")
    cap.set_defaults(func=cmd_capacity)

    return parser


if __name__ == "__main__":
    args = build_parser().parse_args()
    args.func(args)
