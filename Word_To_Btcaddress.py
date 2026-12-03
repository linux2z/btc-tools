from datetime import datetime
import hashlib
import os
import tkinter as tk
from tkinter import filedialog

import base58
import ecdsa
from ecdsa import SECP256k1

# ============================================================
# CONFIGURATION
# ============================================================

# True  -> print every word, derived BTC address, and private key as it runs
# False -> print summary milestones every PROGRESS_EVERY words
VERBOSE = True
PROGRESS_EVERY = 10


# ============================================================
# FILE HELPERS
# ============================================================

def select_input_file() -> str:
    root = tk.Tk()
    root.withdraw()
    file_path = filedialog.askopenfilename(
        title="Select Your Word File",
        filetypes=[
            ("Text Files", "*.txt"),
            ("All Files", "*.*"),
        ],
    )
    root.destroy()
    return file_path


def load_words_with_stats(file_path: str) -> dict:
    seen = set()
    unique_words = []
    raw_lines = 0
    blank_lines = 0
    duplicate_lines = 0

    with open(file_path, "r", encoding="utf-8", errors="replace") as file:
        for line in file:
            raw_lines += 1
            word = line.strip()
            if not word:
                blank_lines += 1
                continue
            if word in seen:
                duplicate_lines += 1
                continue
            seen.add(word)
            unique_words.append(word)

    return {
        "words": unique_words,
        "raw_lines": raw_lines,
        "blank_lines": blank_lines,
        "duplicate_lines": duplicate_lines,
    }


def build_timestamped_output_file(input_file_path: str) -> str:
    abs_path = os.path.abspath(input_file_path)
    folder = os.path.dirname(abs_path)
    base_name = os.path.basename(abs_path)
    stem, ext = os.path.splitext(base_name)
    if not ext:
        ext = ".txt"
    timestamp = datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
    return os.path.join(folder, f"{stem}_{timestamp}{ext}")


def count_output_lines(output_path: str) -> int:
    with open(output_path, "r", encoding="utf-8") as file:
        return sum(1 for _ in file)


# ============================================================
# CRYPTOGRAPHIC DERIVATION (LEGACY P2PKH)
# ============================================================

def derive_pair_from_word(word: str) -> tuple[str, str]:
    utf8_data = word.encode("utf-8")
    private_key = hashlib.sha256(utf8_data).digest()
    private_int = int.from_bytes(private_key, "big")

    if not (1 <= private_int < SECP256k1.order):
        raise ValueError("Private key integer outside valid secp256k1 range.")

    signing_key = ecdsa.SigningKey.from_string(private_key, curve=SECP256k1)
    x = signing_key.verifying_key.pubkey.point.x()
    y = signing_key.verifying_key.pubkey.point.y()

    prefix = "02" if y % 2 == 0 else "03"
    compressed_public_key = prefix + format(x, "064x")

    public_sha256 = hashlib.sha256(bytes.fromhex(compressed_public_key)).digest()
    public_hash = hashlib.new("ripemd160", public_sha256).digest()
    versioned_hash = b"\x00" + public_hash
    checksum = hashlib.sha256(hashlib.sha256(versioned_hash).digest()).digest()[:4]
    bitcoin_address = base58.b58encode(versioned_hash + checksum).decode("ascii")

    return bitcoin_address, private_key.hex()


# ============================================================
# MAIN EXECUTION
# ============================================================

def main() -> None:
    file_path = select_input_file()
    if not file_path:
        print("No file selected.")
        return

    stats = load_words_with_stats(file_path)
    words = stats["words"]

    output_file = build_timestamped_output_file(file_path)

    converted_count = 0
    error_count = 0
    total = len(words)

    print("\nWORD TO BTC ADDRESS & PRIVATE KEY CONVERTER")
    print("=" * 65)
    print("Input File:      ", file_path)
    print("Raw Lines Read:  ", stats["raw_lines"])
    print("Blank Skipped:   ", stats["blank_lines"])
    print("Duplicates Skip: ", stats["duplicate_lines"])
    print("Unique Words:    ", total)
    print("Output File:     ", output_file)
    print("=" * 65, flush=True)

    if total == 0:
        print("No non-empty unique words found to convert.")
        return

    with open(output_file, "w", encoding="utf-8") as out:
        for index, word in enumerate(words, start=1):
            try:
                address, priv_hex = derive_pair_from_word(word)
                out.write(f"{address}\n{priv_hex}\n")
                out.flush()
                converted_count += 1

                if VERBOSE:
                    print(f"[{index}/{total}] {word!r}", flush=True)
                    print(f"  Address: {address}", flush=True)
                    print(f"  PrivKey: {priv_hex}", flush=True)
                elif index % PROGRESS_EVERY == 0 or index == total:
                    print(f"Progress: [{index}/{total}] converted.", flush=True)

            except Exception as err:
                error_count += 1
                print(
                    f"[{index}/{total}] ERROR on {word!r}: {type(err).__name__}: {err}",
                    flush=True,
                )

    expected_lines = converted_count * 2
    written_lines = count_output_lines(output_file)
    verified = (written_lines == expected_lines) and (error_count == 0)

    print("\n" + "=" * 65)
    print("CONVERSION & VERIFICATION SUMMARY")
    print("=" * 65)
    print("Unique Words:        ", total)
    print("Converted Pairs:     ", converted_count)
    print("Expected File Lines: ", expected_lines)
    print("Output Lines Written:", written_lines)
    print("Errors:              ", error_count)
    print("All Words Verified:  ", "YES" if verified else "CHECK DETAILS")
    print("Saved At:            ", output_file)
    print("=" * 65)


if __name__ == "__main__":
    main()