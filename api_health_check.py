"""Check the health, latency, and JSON structure of the Bitcoin balance APIs."""

import time

import requests

# ============================================================
# CONFIGURATION
# ============================================================

# Known historical Bitcoin genesis address used for non-intrusive read checks
TEST_ADDRESS = "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"

# Primary batch endpoint supporting pipe-separated addresses
BATCH_API_URL = "https://blockchain.info/balance"

# Ordered single-address Esplora-compatible fallback endpoints
FALLBACK_ENDPOINTS = [
    ("mempool.space", "https://mempool.space/api"),
    ("blockstream.info", "https://blockstream.info/api"),
]

# TCP connection timeout and HTTP read timeout (in seconds)
CONNECT_TIMEOUT = 5
READ_TIMEOUT = 15

# Default HTTP headers sent with every health-check request
HEADERS = {
    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) BTCAPIHealthCheck/1.0",
    "Accept": "application/json",
}

# Number of satoshis in 1 whole Bitcoin (BTC)
SATOSHIS = 100_000_000


# ============================================================
# HELPER & ENDPOINT CHECK FUNCTIONS
# ============================================================

def _sat_to_btc(satoshis: int) -> float:
    """Convert an integer satoshi amount into BTC."""
    return satoshis / SATOSHIS


def _validate_esplora_section(section: object, section_name: str) -> tuple[int, int, int]:
    """Validate and extract (funded, spent, tx_count) integers from an Esplora stats block."""
    # Ensure the stats block is a JSON object before indexing keys
    if not isinstance(section, dict):
        raise ValueError(f"'{section_name}' is missing or not a JSON object.")

    # Verify all required numeric fields exist and convert cleanly to int
    required_keys = ("funded_txo_sum", "spent_txo_sum", "tx_count")
    for key in required_keys:
        if key not in section or isinstance(section[key], bool):
            raise ValueError(f"'{section_name}.{key}' is missing or invalid.")

    return (
        int(section["funded_txo_sum"]),
        int(section["spent_txo_sum"]),
        int(section["tx_count"]),
    )


def check_blockchain_info_batch(
    session: requests.Session,
    address: str,
) -> tuple[bool, str]:
    """Verify the blockchain.info batch balance endpoint, latency, and JSON schema."""
    # Record high-resolution start time before sending the HTTP request
    start_time = time.perf_counter()

    try:
        # Query the batch endpoint with the test address
        response = session.get(
            BATCH_API_URL,
            params={"active": address},
            timeout=(CONNECT_TIMEOUT, READ_TIMEOUT),
        )
        # Measure round-trip latency in milliseconds
        latency_ms = (time.perf_counter() - start_time) * 1000.0

        # Raise an exception for HTTP 4xx/5xx responses
        response.raise_for_status()

        # Parse JSON response and verify top-level mapping and address entry
        payload = response.json()
        if not isinstance(payload, dict) or not isinstance(payload.get(address), dict):
            return (
                False,
                f"blockchain.info ({latency_ms:.0f} ms) -> Unexpected JSON structure for {address}.",
            )

        # Validate required numeric fields inside the address entry
        info = payload[address]
        required_keys = ("final_balance", "total_received", "n_tx")
        for key in required_keys:
            if key not in info or isinstance(info[key], bool):
                return (
                    False,
                    f"blockchain.info ({latency_ms:.0f} ms) -> Missing or invalid field '{key}'.",
                )

        # Extract integer stats and derive total sent satoshis
        current_balance = int(info["final_balance"])
        total_received = int(info["total_received"])
        total_sent = max(0, total_received - current_balance)
        tx_count = int(info["n_tx"])

        # Format concise human-readable health summary
        message = (
            f"blockchain.info | {latency_ms:.0f} ms | HTTP {response.status_code} | "
            f"Received: {_sat_to_btc(total_received):.8f} BTC | "
            f"Sent: {_sat_to_btc(total_sent):.8f} BTC | "
            f"Current: {_sat_to_btc(current_balance):.8f} BTC | "
            f"Txs: {tx_count}"
        )
        return True, message

    except (requests.RequestException, ValueError, TypeError, KeyError) as err:
        # Compute elapsed latency even on failure and return error details safely
        latency_ms = (time.perf_counter() - start_time) * 1000.0
        return (
            False,
            f"blockchain.info | {latency_ms:.0f} ms | ERROR: {type(err).__name__}: {err}",
        )


def check_esplora_endpoint(
    session: requests.Session,
    name: str,
    base_url: str,
    address: str,
) -> tuple[bool, str]:
    """Verify an Esplora single-address endpoint, latency, and chain/mempool stats."""
    # Construct single-address URL and record start time
    url = f"{base_url.rstrip('/')}/address/{address}"
    start_time = time.perf_counter()

    try:
        # Send HTTP GET request with configured connect and read timeouts
        response = session.get(url, timeout=(CONNECT_TIMEOUT, READ_TIMEOUT))
        latency_ms = (time.perf_counter() - start_time) * 1000.0

        # Raise an exception for HTTP 4xx/5xx responses
        response.raise_for_status()

        # Parse JSON payload and verify it is a dictionary
        data = response.json()
        if not isinstance(data, dict):
            return False, f"{name} ({latency_ms:.0f} ms) -> Response JSON is not an object."

        # Validate both confirmed (chain_stats) and unconfirmed (mempool_stats) blocks
        chain_funded, chain_spent, chain_txs = _validate_esplora_section(
            data.get("chain_stats"), "chain_stats"
        )
        mempool_funded, mempool_spent, mempool_txs = _validate_esplora_section(
            data.get("mempool_stats"), "mempool_stats"
        )

        # Combine chain and mempool stats to compute full address balances
        total_received = chain_funded + mempool_funded
        total_sent = chain_spent + mempool_spent
        current_balance = total_received - total_sent
        tx_count = chain_txs + mempool_txs

        # Format concise human-readable health summary
        message = (
            f"{name} | {latency_ms:.0f} ms | HTTP {response.status_code} | "
            f"Received: {_sat_to_btc(total_received):.8f} BTC | "
            f"Sent: {_sat_to_btc(total_sent):.8f} BTC | "
            f"Current: {_sat_to_btc(current_balance):.8f} BTC | "
            f"Txs: {tx_count}"
        )
        return True, message

    except (requests.RequestException, ValueError, TypeError, KeyError) as err:
        # Compute elapsed latency on failure and return error details safely
        latency_ms = (time.perf_counter() - start_time) * 1000.0
        return (
            False,
            f"{name} | {latency_ms:.0f} ms | ERROR: {type(err).__name__}: {err}",
        )


# ============================================================
# MAIN EXECUTION
# ============================================================

def main() -> None:
    """Run health checks against the primary batch API and all fallback endpoints."""
    # Print header banner before starting network checks
    print("\nBITCOIN BALANCE API HEALTH CHECK")
    print("=" * 72)
    print(f"Test Address: {TEST_ADDRESS}")
    print(f"Timeouts:     connect={CONNECT_TIMEOUT}s, read={READ_TIMEOUT}s")
    print("=" * 72, flush=True)

    total_apis = 1 + len(FALLBACK_ENDPOINTS)
    working_count = 0
    fallback_working_count = 0

    # Reuse a single HTTP session with default headers across all checks
    with requests.Session() as session:
        session.headers.update(HEADERS)

        # 1. Check the primary blockchain.info batch endpoint
        batch_ok, batch_msg = check_blockchain_info_batch(session, TEST_ADDRESS)
        print(f"[{'OK' if batch_ok else 'FAIL'}] Primary Batch -> {batch_msg}", flush=True)
        if batch_ok:
            working_count += 1

        # 2. Check each Esplora single-address fallback endpoint
        for name, base_url in FALLBACK_ENDPOINTS:
            fb_ok, fb_msg = check_esplora_endpoint(session, name, base_url, TEST_ADDRESS)
            print(f"[{'OK' if fb_ok else 'FAIL'}] Fallback      -> {fb_msg}", flush=True)
            if fb_ok:
                working_count += 1
                fallback_working_count += 1

    # Print final summary and actionable guidance based on check results
    print("=" * 72)
    print(f"SUMMARY: {working_count}/{total_apis} APIs healthy")
    if working_count == 0:
        print(
            "Status: No APIs are reachable. Check your internet connection, DNS, "
            "proxy/VPN, or firewall before running the balance checker."
        )
    elif not batch_ok and fallback_working_count > 0:
        print(
            "Status: Primary batch API (blockchain.info) is down/rate-limited, "
            f"but {fallback_working_count} fallback endpoint(s) work. "
            "fastbtcaddressfinder.py will still work using slower single-address failover."
        )
    elif batch_ok and fallback_working_count == 0:
        print(
            "Status: Primary batch API is healthy, but all fallback endpoints failed. "
            "Batch mode will work while rate limits allow."
        )
    elif batch_ok and fallback_working_count < len(FALLBACK_ENDPOINTS):
        print(
            "Status: Primary batch API is healthy, and "
            f"{fallback_working_count}/{len(FALLBACK_ENDPOINTS)} fallback endpoint(s) are healthy."
        )
    else:
        print("Status: All configured primary and fallback APIs are healthy and ready.")
    print("=" * 72)


if __name__ == "__main__":
    # Run health checks only when executed directly
    main()
