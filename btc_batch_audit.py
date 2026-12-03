from datetime import datetime  # Used to stamp output filenames with date and time
import hashlib  # Used for SHA-256 hashing when computing WIF checksums
import os  # Used to build file paths and inspect output directories
import re  # Used for regex pattern matching on BTC addresses and private keys
import time  # Used for rate-limit delays and retry backoff sleeps
import tkinter as tk  # Standard GUI toolkit used to open the file selection dialog
from tkinter import filedialog  # Provides the file picker window

import base58  # Used to Base58Check-encode WIF private keys
import requests  # Used to query blockchain REST APIs over HTTP

# ============================================================
# CONFIGURATION
# ============================================================

# 1-based address index to start from; set to None to prompt in the console
START_FROM_ADDRESS: int | None = 1

# Minimum fraction of address-slot lines that must match valid BTC addresses
MIN_VALID_ADDRESS_RATIO = 0.8

# Fast free batch endpoint (supports pipe-separated addresses in one request)
BATCH_API_URL = "https://blockchain.info/balance"

# Number of addresses to query per batch request (50-100 is safest for URL limits)
BATCH_SIZE = 80

# Pause (in seconds) between batch requests to stay under free rate limits
BATCH_DELAY = 1.0

# Fallback single-address endpoints used automatically if a batch request fails
FALLBACK_API_BASE_URLS = [
    "https://mempool.space/api",
    "https://blockstream.info/api",
]

# Pause (in seconds) between single-address fallback requests
FALLBACK_REQUEST_DELAY = 0.5

# Number of satoshis in 1 whole Bitcoin (BTC)
SATOSHIS = 100_000_000

# Number of retry attempts per endpoint on transient failures
MAX_RETRIES = 2

# TCP connection timeout and HTTP read timeout (in seconds)
CONNECT_TIMEOUT = 5
READ_TIMEOUT = 20

# Print skipped zero-history addresses in the terminal when True
VERBOSE = True

# Default HTTP headers sent with API requests
DEFAULT_HEADERS = {
    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) BTCAddressBalanceChecker/2.0",
    "Accept": "application/json",
}

# ANSI escape codes to highlight positive balances in red in supporting terminals
RED = "\033[91m"
RESET = "\033[0m"

# Regex patterns for validating legacy/SegWit addresses and hex/WIF private keys
BASE58_ADDR_RE = re.compile(r"^[13][1-9A-HJ-NP-Za-km-z]{24,33}$")
BECH32_ADDR_RE = re.compile(r"^(?:bc1|BC1)[02-9ac-hj-np-zAC-HJ-NP-Z]{11,87}$")
HEX_PRIVKEY_RE = re.compile(r"^[0-9a-fA-F]{64}$")
WIF_PRIVKEY_RE = re.compile(r"^[5KL][1-9A-HJ-NP-Za-km-z]{50,51}$")


# ============================================================
# ADDRESS, WIF & FILE VALIDATION HELPERS
# ============================================================

def is_valid_btc_address(value: str) -> bool:
    # Reject empty strings or values containing any whitespace
    if not value or any(ch.isspace() for ch in value):
        return False

    # Check against Base58 legacy (1...) and P2SH (3...) address format
    if BASE58_ADDR_RE.match(value):
        return True

    # Check against Bech32/Bech32m (bc1...) format and reject mixed upper/lower case
    if BECH32_ADDR_RE.match(value):
        has_lower = any(ch.islower() for ch in value)
        has_upper = any(ch.isupper() for ch in value)
        return not (has_lower and has_upper)

    # Return False if the string does not match any supported address format
    return False


def is_likely_private_key(value: str) -> bool:
    # Reject empty strings or values containing whitespace
    if not value or any(ch.isspace() for ch in value):
        return False

    # Return True if value matches either a 64-char hex key or WIF private key
    return bool(HEX_PRIVKEY_RE.match(value) or WIF_PRIVKEY_RE.match(value))


def hex_privkey_to_wif(priv_key_str: str, compressed: bool = True) -> str | None:
    # Strip surrounding whitespace and verify it is a valid 64-hex private key
    cleaned = priv_key_str.strip()
    if not HEX_PRIVKEY_RE.match(cleaned):
        return None

    # Convert hex string into raw 32-byte private key bytes
    priv_bytes = bytes.fromhex(cleaned)

    # Prepend 0x80 mainnet byte; append 0x01 if deriving compressed WIF
    extended = b"\x80" + priv_bytes + (b"\x01" if compressed else b"")

    # Compute double SHA-256 and take first 4 bytes as checksum
    checksum = hashlib.sha256(hashlib.sha256(extended).digest()).digest()[:4]

    # Base58-encode payload + checksum and decode to ASCII string
    return base58.b58encode(extended + checksum).decode("ascii")


def open_file_dialog() -> str:
    # Create root Tk instance and hide the blank main window
    root = tk.Tk()
    root.withdraw()

    # Keep the file picker above other windows when opened
    root.attributes("-topmost", True)

    # Prompt user to choose an input text file and close Tk cleanly
    file_path = filedialog.askopenfilename(
        title="Select Your Bitcoin Address File (NOT a Word File)",
        filetypes=[
            ("Text Files", "*.txt"),
            ("All Files", "*.*"),
        ],
    )
    root.destroy()
    return file_path


def inspect_address_file(file_path: str) -> tuple[bool, str, list[tuple[str, str | None]]]:
    # Collect all non-empty trimmed lines from the selected file
    non_empty_lines = []
    with open(file_path, "r", encoding="utf-8", errors="replace") as file:
        for line in file:
            entry = line.strip()
            if entry:
                non_empty_lines.append(entry)

    # Reject empty files immediately
    if not non_empty_lines:
        return False, "File has no non-empty lines.", []

    # Track address slots, valid addresses, skipped private keys, and samples
    address_slots = 0
    valid_slots = 0
    skipped_privkeys = 0
    invalid_samples = []
    pairs: list[tuple[str, str | None]] = []

    # Walk lines sequentially so a paired private key line is consumed with its address
    i = 0
    n = len(non_empty_lines)
    while i < n:
        entry = non_empty_lines[i]
        address_slots += 1

        if is_valid_btc_address(entry):
            # Count valid address slot and check if the next line is a private key
            valid_slots += 1
            priv_key: str | None = None
            if i + 1 < n and is_likely_private_key(non_empty_lines[i + 1]):
                priv_key = non_empty_lines[i + 1]
                skipped_privkeys += 1
                i += 1
            pairs.append((entry, priv_key))
        else:
            # Record sample invalid lines (such as plain words) for error reporting
            if len(invalid_samples) < 5:
                invalid_samples.append(entry)

            # Still step over an adjacent private key line if one follows an invalid entry
            if i + 1 < n and is_likely_private_key(non_empty_lines[i + 1]):
                skipped_privkeys += 1
                i += 1

        i += 1

    # Reject files that contain no address slots at all
    if address_slots == 0:
        return False, "File contains only private keys and no BTC addresses.", []

    # Reject files if the share of valid addresses falls below the threshold
    ratio = valid_slots / address_slots
    if ratio < MIN_VALID_ADDRESS_RATIO:
        sample_text = ", ".join(repr(s) for s in invalid_samples)
        reason = (
            f"Looks like a word/invalid file: only {valid_slots}/{address_slots} "
            f"({ratio * 100:.1f}%) address entries are valid BTC addresses. "
            f"Sample non-addresses: {sample_text}"
        )
        return False, reason, []

    # Deduplicate addresses while preserving order and paired private keys
    seen = set()
    unique_pairs: list[tuple[str, str | None]] = []
    for addr, priv in pairs:
        if addr not in seen:
            seen.add(addr)
            unique_pairs.append((addr, priv))

    message = (
        f"Valid BTC address file ({len(unique_pairs)} unique addresses, "
        f"{skipped_privkeys} private key lines skipped)."
    )
    return True, message, unique_pairs


def select_validated_address_file() -> tuple[str, list[tuple[str, str | None]]] | None:
    # Loop until a valid address file is accepted or the user cancels the dialog
    while True:
        file_path = open_file_dialog()
        if not file_path:
            print("File selection cancelled.")
            return None

        # Accept valid files and return path + parsed pairs
        ok, message, unique_pairs = inspect_address_file(file_path)
        if ok:
            print(f"Accepted: {message}")
            return file_path, unique_pairs

        # Print rejection reason and loop back to let the user pick another file
        print("\nREJECTED FILE:", file_path)
        print("Reason:", message)
        print("Please select a valid Bitcoin address file and retry...\n", flush=True)


def resolve_start_index(total_addresses: int) -> int:
    # Validate and use configured START_FROM_ADDRESS when specified
    if START_FROM_ADDRESS is not None:
        if not isinstance(START_FROM_ADDRESS, int) or isinstance(START_FROM_ADDRESS, bool):
            raise ValueError("START_FROM_ADDRESS must be an integer or None.")
        if not (1 <= START_FROM_ADDRESS <= total_addresses):
            raise ValueError(
                f"START_FROM_ADDRESS ({START_FROM_ADDRESS}) must be between 1 and {total_addresses}."
            )
        return START_FROM_ADDRESS

    # Otherwise prompt interactively in the terminal until a valid index is entered
    while True:
        raw = input(
            f"Start from address number [1-{total_addresses}] (press Enter for 1): "
        ).strip()
        if raw == "":
            return 1
        if raw.isdigit():
            start_idx = int(raw)
            if 1 <= start_idx <= total_addresses:
                return start_idx
        print(f"Please enter a valid number between 1 and {total_addresses}.")


def build_timestamped_output_file(input_file_path: str) -> str:
    # Resolve absolute path and extract folder, filename stem, and extension
    abs_path = os.path.abspath(input_file_path)
    folder = os.path.dirname(abs_path)
    base_name = os.path.basename(abs_path)
    stem, ext = os.path.splitext(base_name)

    # Default to .txt if the selected file has no extension
    if not ext:
        ext = ".txt"

    # Build audit_results_<input_filename>_YYYY-MM-DD_HH-MM-SS<ext>
    timestamp = datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
    return os.path.join(folder, f"audit_results_{stem}_{timestamp}{ext}")


# ============================================================
# NETWORK HELPERS (FAST BATCH + SINGLE-ADDRESS FAILOVER)
# ============================================================

def reset_session(current_session: requests.Session | None) -> requests.Session:
    # Close existing HTTP session safely before creating a fresh one
    if current_session is not None:
        try:
            current_session.close()
        except Exception:
            pass

    # Initialize a new persistent HTTP keep-alive session with default headers
    new_session = requests.Session()
    new_session.headers.update(DEFAULT_HEADERS)
    return new_session


def fetch_batch_balances(
    session_box: list[requests.Session],
    addresses: list[str],
) -> dict[str, tuple[int, int, int, int]]:
    # Join all addresses in this chunk with "|" for blockchain.info batch lookup
    joined = "|".join(addresses)
    last_error: Exception | None = None

    # Retry transient failures or rate-limit responses on the batch endpoint
    for attempt in range(1, MAX_RETRIES + 1):
        session = session_box[0]
        try:
            # Query all addresses in the batch with one HTTP GET request
            response = session.get(
                BATCH_API_URL,
                params={"active": joined},
                timeout=(CONNECT_TIMEOUT, READ_TIMEOUT),
            )

            # Back off and reset session if rate limited (429) or server error (5xx)
            if response.status_code == 429 or response.status_code >= 500:
                retry_after = float(response.headers.get("Retry-After", attempt * 2.0))
                time.sleep(min(retry_after, 6.0))
                session_box[0] = reset_session(session)
                last_error = requests.HTTPError(
                    f"Batch HTTP {response.status_code} from {BATCH_API_URL}"
                )
                continue

            # Raise on unexpected 4xx responses and parse returned JSON mapping
            response.raise_for_status()
            raw_data = response.json()

            # Normalize each address into (total_received, total_sent, current_balance, tx_count)
            results: dict[str, tuple[int, int, int, int]] = {}
            for addr in addresses:
                info = raw_data.get(addr)
                if not isinstance(info, dict):
                    continue
                total_received = int(info.get("total_received", 0))
                current_balance = int(info.get("final_balance", 0))
                total_sent = max(0, total_received - current_balance)
                tx_count = int(info.get("n_tx", 0))
                results[addr] = (total_received, total_sent, current_balance, tx_count)

            return results

        except requests.RequestException as err:
            # Reset session on network/timeout errors and retry
            last_error = err
            session_box[0] = reset_session(session)
            time.sleep(attempt * 1.5)

    # Bubble up error so caller can fall back to single-address endpoints
    if last_error is not None:
        raise last_error
    raise RuntimeError("Batch API lookup failed.")


def fetch_single_address_fallback(
    session_box: list[requests.Session],
    address: str,
    base_url_index_box: list[int],
) -> tuple[int, int, int, int]:
    num_bases = len(FALLBACK_API_BASE_URLS)
    last_error: Exception | None = None

    # Rotate across mempool.space and blockstream.info starting from last working one
    for base_offset in range(num_bases):
        current_idx = (base_url_index_box[0] + base_offset) % num_bases
        base_url = FALLBACK_API_BASE_URLS[current_idx]
        url = f"{base_url}/address/{address}"

        # Retry transient errors on the current fallback endpoint
        for attempt in range(1, MAX_RETRIES + 1):
            session = session_box[0]
            try:
                response = session.get(url, timeout=(CONNECT_TIMEOUT, READ_TIMEOUT))

                # Back off and reset session if rate limited (429) or server error (5xx)
                if response.status_code == 429 or response.status_code >= 500:
                    retry_after = float(response.headers.get("Retry-After", attempt * 1.5))
                    time.sleep(min(retry_after, 5.0))
                    if response.status_code == 429:
                        session_box[0] = reset_session(session)
                    last_error = requests.HTTPError(
                        f"HTTP {response.status_code} from {base_url}"
                    )
                    continue

                # Parse chain + mempool stats into the same 4-value tuple as batch API
                response.raise_for_status()
                base_url_index_box[0] = current_idx
                data = response.json()
                chain = data["chain_stats"]
                mempool = data["mempool_stats"]
                total_received = int(chain["funded_txo_sum"]) + int(mempool["funded_txo_sum"])
                total_sent = int(chain["spent_txo_sum"]) + int(mempool["spent_txo_sum"])
                current_balance = total_received - total_sent
                tx_count = int(chain["tx_count"]) + int(mempool["tx_count"])
                return total_received, total_sent, current_balance, tx_count

            except requests.RequestException as err:
                # Reset session on network/timeout errors and retry
                last_error = err
                session_box[0] = reset_session(session)
                time.sleep(attempt * 1.0)

    if last_error is not None:
        raise last_error
    raise RuntimeError("All fallback API endpoints failed.")


def btc(value: int) -> float:
    # Convert satoshi integer amount to BTC float
    return value / SATOSHIS


def record_and_print_result(
    index: int,
    total: int,
    address: str,
    priv_key: str | None,
    stats: tuple[int, int, int, int],
    output_file: str,
) -> tuple[bool, bool]:
    # Unpack normalized balance tuple
    total_received, total_sent, current_balance, transactions = stats

    # If address never received BTC, optionally log and skip writing to file
    if total_received <= 0:
        if VERBOSE:
            print(
                f"[{index}/{total}] {address} -> Never received BTC (skipped)",
                flush=True,
            )
        return False, False

    # Derive compressed WIF locally when a hex private key is paired
    wif_key = hex_privkey_to_wif(priv_key, compressed=True) if priv_key else None

    # Format optional private key and WIF lines for the output file
    priv_line = f"Private Key:      {priv_key}\n" if priv_key else ""
    wif_line = f"Private Key WIF:  {wif_key}\n" if wif_key else ""

    # Build detailed output record for this active address
    record = (
        f"Bitcoin Address:  {address}\n"
        f"{priv_line}"
        f"{wif_line}"
        f"Total Received:   {btc(total_received):.8f} BTC\n"
        f"Total Sent:       {btc(total_sent):.8f} BTC\n"
        f"Current Balance:  {btc(current_balance):.8f} BTC\n"
        f"Transactions:     {transactions}\n"
        + "-" * 65
        + "\n"
    )

    # Append immediately so matches are saved even if script is interrupted
    with open(output_file, "a", encoding="utf-8") as f:
        f.write(record + "\n")

    # Print matching address details to console (red highlight if balance > 0)
    current_line = f"Current Balance:  {btc(current_balance):.8f} BTC"
    print(f"\n[{index}/{total}] ACTIVITY FOUND")
    print(f"Bitcoin Address:  {address}")
    if priv_key:
        print(f"Private Key:      {priv_key}")
    if wif_key:
        print(f"Private Key WIF:  {wif_key}")
    print(f"Total Received:   {btc(total_received):.8f} BTC")
    print(f"Total Sent:       {btc(total_sent):.8f} BTC")
    if current_balance > 0:
        print(RED + current_line + RESET)
    else:
        print(current_line)
    print(f"Transactions:     {transactions}")
    print("-" * 65, flush=True)

    return True, current_balance > 0


# ============================================================
# MAIN EXECUTION
# ============================================================

def main() -> None:
    # Select and validate the address file; exit if cancelled
    selection = select_validated_address_file()
    if selection is None:
        return

    # Unpack validated pairs and slice from the chosen start index (1-based)
    file_path, address_pairs = selection
    start_index = resolve_start_index(len(address_pairs))
    pairs_to_process = address_pairs[start_index - 1 :]

    # Create timestamped output report file: audit_results_<input_filename>_YYYY-MM-DD_HH-MM-SS<ext>
    output_file = build_timestamped_output_file(file_path)

    # Write report header
    with open(output_file, "w", encoding="utf-8") as f:
        f.write("BITCOIN ADDRESS BALANCE REPORT\n")
        f.write("=" * 65 + "\n\n")

    # Initialize run counters
    total = len(address_pairs)
    checked_count = 0
    matched_count = 0
    positive_balance_count = 0
    error_count = 0

    # Print startup summary banner
    print("\nBITCOIN ADDRESS BALANCE CHECKER (FAST BATCH MODE)")
    print("=" * 65)
    print("Input File:         ", file_path)
    print("Unique Addresses:   ", total)
    print("Starting Address #: ", start_index)
    print("Addresses In Run:   ", len(pairs_to_process))
    print("Batch Size:         ", BATCH_SIZE)
    print("Primary Batch API:  ", BATCH_API_URL)
    print("Fallback APIs:      ", ", ".join(FALLBACK_API_BASE_URLS))
    print("Output File:        ", output_file)
    print("=" * 65, flush=True)

    # Hold mutable session and active fallback index inside single-element lists
    session_box = [reset_session(None)]
    base_url_index_box = [0]

    try:
        # Process addresses in chunks of BATCH_SIZE for high throughput
        for chunk_offset in range(0, len(pairs_to_process), BATCH_SIZE):
            chunk = pairs_to_process[chunk_offset : chunk_offset + BATCH_SIZE]
            chunk_addresses = [addr for addr, _ in chunk]

            # Try fast batch query first; fall back per-address if batch fails
            batch_results: dict[str, tuple[int, int, int, int]] = {}
            batch_failed = False
            try:
                batch_results = fetch_batch_balances(session_box, chunk_addresses)
            except Exception as batch_err:
                batch_failed = True
                print(
                    f"\n[Batch fallback triggered] {type(batch_err).__name__}: {batch_err}",
                    flush=True,
                )

            # Evaluate every address in the current chunk
            for local_i, (address, priv_key) in enumerate(chunk):
                global_index = start_index + chunk_offset + local_i
                stats = batch_results.get(address)

                # If batch failed or omitted an address (e.g. some edge cases), use fallback
                if stats is None:
                    try:
                        stats = fetch_single_address_fallback(
                            session_box, address, base_url_index_box
                        )
                        time.sleep(FALLBACK_REQUEST_DELAY)
                    except Exception as error:
                        error_count += 1
                        print(
                            f"\n[{global_index}/{total}] ERROR ({address}): "
                            f"{type(error).__name__}: {error}",
                            flush=True,
                        )
                        continue

                # Record counts and print/save if activity was found
                checked_count += 1
                matched, has_balance = record_and_print_result(
                    global_index, total, address, priv_key, stats, output_file
                )
                if matched:
                    matched_count += 1
                if has_balance:
                    positive_balance_count += 1

            # Pause briefly between batches when batch mode succeeded
            if not batch_failed and (chunk_offset + BATCH_SIZE) < len(pairs_to_process):
                time.sleep(BATCH_DELAY)

    finally:
        # Ensure underlying HTTP session sockets are closed on exit
        try:
            session_box[0].close()
        except Exception:
            pass

    # Print final summary statistics
    print("\n" + "=" * 65)
    print("CHECK COMPLETED")
    print("=" * 65)
    print("Unique Addresses:           ", total)
    print("Successfully Checked:       ", checked_count)
    print("Addresses With Received BTC:", matched_count)
    print("Positive Current Balance:   ", positive_balance_count)
    print("Errors:                     ", error_count)
    print("Saved At:                   ", output_file)
    print("=" * 65)


if __name__ == "__main__":
    # Run main entry point only when executed directly
    main()