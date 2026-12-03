import hashlib
import os
import time
import tkinter as tk
from tkinter import filedialog

import base58
import ecdsa
import requests
from ecdsa import SECP256k1

# ============================================================
# CONFIGURATION
# ============================================================

BASE_URL = "https://mempool.space/api"
SATOSHIS = 100_000_000

OUTPUT_FILE_NAME = "btc_utxo_results.txt"
REQUEST_DELAY = 0.25
MAX_RETRIES = 3
CONNECT_TIMEOUT = 5
READ_TIMEOUT = 15

DEFAULT_HEADERS = {
    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) BTCUtxoChecker/1.0",
    "Accept": "application/json",
}

RED = "\033[91m"
RESET = "\033[0m"


# ============================================================
# FILE SELECTION & LOADING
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


def load_unique_words(file_path: str) -> list[str]:
    seen = set()
    unique_words = []
    with open(file_path, "r", encoding="utf-8") as file:
        for line in file:
            word = line.strip()
            if word and word not in seen:
                seen.add(word)
                unique_words.append(word)
    return unique_words


# ============================================================
# CRYPTOGRAPHIC DERIVATION (LEGACY P2PKH)
# ============================================================

def derive_legacy_p2pkh_from_word(word: str) -> tuple[str, str, str]:
    private_key = hashlib.sha256(word.encode("utf-8")).digest()
    private_int = int.from_bytes(private_key, "big")

    if not (1 <= private_int < SECP256k1.order):
        raise ValueError("Private key integer outside valid secp256k1 range.")

    signing_key = ecdsa.SigningKey.from_string(private_key, curve=SECP256k1)
    point = signing_key.verifying_key.pubkey.point
    x, y = point.x(), point.y()

    prefix = b"\x02" if y % 2 == 0 else b"\x03"
    compressed_pub = prefix + x.to_bytes(32, "big")

    pub_hash160 = hashlib.new(
        "ripemd160", hashlib.sha256(compressed_pub).digest()
    ).digest()
    versioned_pub = b"\x00" + pub_hash160
    pub_checksum = hashlib.sha256(hashlib.sha256(versioned_pub).digest()).digest()[:4]
    bitcoin_address = base58.b58encode(versioned_pub + pub_checksum).decode("ascii")

    extended_priv = b"\x80" + private_key + b"\x01"
    priv_checksum = hashlib.sha256(hashlib.sha256(extended_priv).digest()).digest()[:4]
    private_key_wif = base58.b58encode(extended_priv + priv_checksum).decode("ascii")

    return bitcoin_address, private_key.hex(), private_key_wif


# ============================================================
# NETWORK HELPERS WITH RETRY & SESSION RESET
# ============================================================

def reset_session(current_session: requests.Session | None) -> requests.Session:
    if current_session is not None:
        try:
            current_session.close()
        except Exception:
            pass
    new_session = requests.Session()
    new_session.headers.update(DEFAULT_HEADERS)
    return new_session


def fetch_json_with_retry(
    session_box: list[requests.Session], url: str
) -> list:
    for attempt in range(1, MAX_RETRIES + 1):
        session = session_box[0]
        try:
            response = session.get(
                url, timeout=(CONNECT_TIMEOUT, READ_TIMEOUT)
            )
            if response.status_code == 429 or response.status_code >= 500:
                retry_after = float(
                    response.headers.get("Retry-After", attempt * 2.0)
                )
                time.sleep(retry_after)
                if response.status_code == 429:
                    session_box[0] = reset_session(session)
                continue
            response.raise_for_status()
            data = response.json()
            return data if isinstance(data, list) else []
        except (requests.ConnectionError, requests.Timeout) as err:
            session_box[0] = reset_session(session)
            if attempt == MAX_RETRIES:
                raise err
            time.sleep(attempt * 1.5)
        except requests.RequestException:
            if attempt == MAX_RETRIES:
                raise
            time.sleep(attempt * 1.0)
    raise RuntimeError("Unreachable retry loop exit.")


def btc(value: int) -> float:
    return value / SATOSHIS


# ============================================================
# MAIN EXECUTION
# ============================================================

def main() -> None:
    file_path = select_input_file()
    if not file_path:
        print("No file selected.")
        return

    input_folder = os.path.dirname(os.path.abspath(file_path))
    output_file = os.path.join(input_folder, OUTPUT_FILE_NAME)
    words = load_unique_words(file_path)

    with open(output_file, "w", encoding="utf-8") as f:
        f.write("BITCOIN UTXO RESULTS\n")
        f.write("=" * 65 + "\n\n")

    print("\nBITCOIN UTXO CHECKER")
    print("=" * 65)
    print("Input File:", file_path)
    print("Unique Words:", len(words))
    print("Output File:", output_file)
    print("=" * 65, flush=True)

    utxo_hits_count = 0
    checked_count = 0
    error_count = 0

    session_box = [reset_session(None)]

    try:
        for index, word in enumerate(words, start=1):
            try:
                bitcoin_address, priv_hex, private_key_wif = (
                    derive_legacy_p2pkh_from_word(word)
                )

                utxos = fetch_json_with_retry(
                    session_box, f"{BASE_URL}/address/{bitcoin_address}/utxo"
                )
                checked_count += 1

                if utxos:
                    utxo_hits_count += 1
                    balance_sats = sum(int(u.get("value", 0)) for u in utxos)

                    result = (
                        "\nUTXO FOUND\n\n"
                        f"Word: {word}\n"
                        f"Bitcoin Address: {bitcoin_address}\n"
                        f"Private Key: {priv_hex}\n"
                        f"Private Key WIF: {private_key_wif}\n"
                        + "-" * 65
                        + "\n"
                        f"UTXO Balance: {btc(balance_sats):.8f} BTC\n"
                        f"UTXOs:        {len(utxos)}\n"
                        + "-" * 65
                        + "\n"
                    )

                    with open(output_file, "a", encoding="utf-8") as f:
                        f.write(result + "\n")

                    balance_line = f"UTXO Balance: {btc(balance_sats):.8f} BTC"
                    print("\nUTXO FOUND")
                    print("Word:", word)
                    print("Bitcoin Address:", bitcoin_address)
                    print("Private Key:", priv_hex)
                    print("Private Key WIF:", private_key_wif)
                    print("-" * 65)
                    print(RED + balance_line + RESET)
                    print("UTXOs:       ", len(utxos))
                    print("-" * 65, flush=True)
                else:
                    print(
                        f"[{index}/{len(words)}] No UTXOs - skipped.",
                        flush=True,
                    )

                time.sleep(REQUEST_DELAY)

            except Exception as error:
                error_count += 1
                print(f"\n[{index}/{len(words)}] ERROR")
                print(type(error).__name__, error, flush=True)

    finally:
        try:
            session_box[0].close()
        except Exception:
            pass

    print("\n")
    print("=" * 65)
    print("PROCESSING COMPLETED")
    print("=" * 65)
    print("Unique Words:", len(words))
    print("Successfully Checked:", checked_count)
    print("Addresses With UTXOs:", utxo_hits_count)
    print("Errors:", error_count)
    print("\nResults saved at:")
    print(output_file)
    print("=" * 65)


if __name__ == "__main__":
    main()