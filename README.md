# imageCode — encrypted messages hidden in photos

Send a secret message by hiding it inside an ordinary-looking photo.
The message is encrypted first, then the encrypted bytes are hidden in the
image's pixels (LSB steganography). Only someone with the photo **and** the
shared password can recover it.

## How it works

1. **`crypto_utils.py`** — encrypts your text with a password (PBKDF2 key
   derivation + Fernet/AES). Wrong password = clear error, never garbage text.
2. **`stego_utils.py`** — hides those encrypted bytes inside a PNG image by
   overwriting each pixel channel's least-significant bit. Changes are
   invisible to the eye (max color shift: 1/255).
3. **`main.py`** — command-line tool that ties both together.

## Setup

```bash
pip install -r requirements.txt
```

## Usage

**Hide a message:**
```bash
python main.py encode -i cover.jpg -o secret.png -m "meet at 9pm" -p "shared-password"
```

**Hide a text file's contents instead:**
```bash
python main.py encode -i cover.jpg -o secret.png -f note.txt -p "shared-password"
```

**Reveal a message** (recipient runs this with the same password):
```bash
python main.py decode -i secret.png -p "shared-password"
```

**Check how much text an image can hold:**
```bash
python main.py capacity -i cover.jpg
```

## Important rules

- **Output is always PNG.** JPEG (and most "send as photo" options in chat
  apps) re-compresses the image and destroys the hidden bits. Send the file
  as a **document/file attachment**, not as a "photo."
- **Share the password out-of-band** — e.g. tell it to the recipient in
  person or over a different channel, not inside the photo's caption.
- A photo can hold roughly `(width × height × 3 − 4) / 8` bytes. `main.py
  capacity` calculates this for any specific image.

## Using it as a module in your own code

```python
from crypto_utils import encrypt_message, decrypt_message
from stego_utils import encode_data_into_image, decode_data_from_image

payload = encrypt_message("hello there", "my-password")
encode_data_into_image("cover.png", payload, "out.png")

recovered_payload = decode_data_from_image("out.png")
print(decrypt_message(recovered_payload, "my-password"))  # "hello there"
```

## Possible extensions (not implemented here)

- Scatter bits across the image using a password-seeded shuffle instead of
  filling from the top-left, to make the presence of hidden data less
  obvious to automated stego-detection tools.
- Support hiding small binary files (not just text) — the plumbing already
  works on raw bytes, so this mainly needs a small CLI flag.
