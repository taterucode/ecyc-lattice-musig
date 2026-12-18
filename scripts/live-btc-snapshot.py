#!/usr/bin/env python3
"""Live Bitcoin chain-data snapshot harness (ECyc-SIS port measurement).

Fetches a timestamped snapshot of chain state from public endpoints this
sandbox can reach (blockchain.info JSON + blockchair stats + git
ls-remote for the Bitcoin Core pin) and records it verbatim to
verification-logs/. Endpoints that are unreachable from here
(mempool.space, coingecko, api.github.com REST) are noted; every datum
below is fetched, never hand-entered.

Output: verification-logs/live-btc-snapshot-<UTC>.json (+ .summary.txt)
"""
import json
import subprocess
import time
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

LOGS = Path("/home/z/my-project/ecyc-sis/verification-logs")


def get(url, timeout=25):
    req = urllib.request.Request(url, headers={"User-Agent": "ecyc-sis-port/1.0"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read())


def main():
    now = time.time()
    stamp = datetime.fromtimestamp(now, timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    snap = {"fetched_at_utc": stamp, "fetched_at_epoch": now, "sources": {}}

    # --- blockchain.info: tip, raw tip block, ticker, UTXO chart ----------
    latest = get("https://blockchain.info/latestblock")
    snap["tip_height"] = latest["height"]
    snap["tip_hash"] = latest["hash"]
    snap["tip_time"] = latest["time"]

    raw = get(f"https://blockchain.info/rawblock/{latest['hash']}")
    txs = raw["tx"]
    fees, sizes = [], []
    for t in txs[1:]:
        s = t.get("size", 0)
        if s:
            fees.append(t.get("fee", 0))
            sizes.append(s)
    rates = sorted(f / s for f, s in zip(fees, sizes))
    n = len(rates)
    snap["tip_block"] = {
        "height": raw["height"], "size_bytes": raw["size"],
        "tx_count": len(txs),
        "fee_total_sats": sum(fees),
        "tx_size_mean_bytes": sum(sizes) / len(sizes),
        "tx_size_median_bytes": sorted(sizes)[n // 2],
        "fee_rate_mean_sat_per_b": sum(rates) / n,
        "fee_rate_median_sat_per_b": rates[n // 2],
        "fee_rate_p10_sat_per_b": rates[n // 10],
        "fee_rate_p90_sat_per_b": rates[(9 * n) // 10],
        # NOTE: per-tx weight is not exposed by this endpoint; fee rates
        # are per raw byte, a close proxy for vB for segwit-typical mixes.
    }
    snap["sources"]["blockchain.info/rawblock"] = "tip block detail"

    ticker = get("https://blockchain.info/ticker")
    snap["price_usd_blockchain_info"] = ticker["USD"]["last"]

    chart = get("https://api.blockchain.info/charts/utxo-count"
                "?timespan=2days&format=json&sampled=false")
    snap["utxo_set_size"] = chart["values"][-1]["y"]
    snap["utxo_asof_epoch"] = chart["values"][-1]["x"]

    chart_supply = get("https://api.blockchain.info/charts/"
                       "total-bitcoins?timespan=1days&format=json&sampled=false")
    snap["total_supply_btc"] = chart_supply["values"][-1]["y"]

    # --- blockchair: aggregate stats (one call; endpoint throttles) -------
    try:
        bc = get("https://api.blockchair.com/bitcoin/stats")["data"]
        snap["blockchair"] = {
            "best_height": bc.get("best_height"),
            "difficulty": bc.get("difficulty"),
            "hashrate_24h": bc.get("hashrate_24h"),
            "mempool_transactions": bc.get("mempool_transactions"),
            "mempool_size_bytes": bc.get("mempool_size"),
            "market_price_usd": bc.get("market_price_usd"),
            "median_tx_fee_24h_sats": bc.get("median_transaction_fee_24h"),
            "avg_tx_fee_24h_sats": bc.get("average_transaction_fee_24h"),
        }
        snap["sources"]["blockchair"] = "aggregate stats"
    except Exception as ex:  # noqa: BLE001
        snap["blockchair"] = {"error": repr(ex)}

    # --- bitcoin core pin (git smart protocol; REST API is 403 here) ------
    pin = subprocess.run(
        ["git", "ls-remote", "https://github.com/bitcoin/bitcoin.git",
         "master"], capture_output=True, text=True, timeout=60)
    snap["bitcoin_core_master_sha"] = pin.stdout.split()[0]

    # --- endpoints unreachable from this sandbox (recorded honestly) ------
    snap["unreachable_endpoints"] = [
        "mempool.space/api/* (connection fails)",
        "api.coingecko.com (no response)",
        "api.github.com REST (403)",
        "statoshi.info (no response)",
    ]

    out = LOGS / f"live-btc-snapshot-{stamp}.json"
    out.write_text(json.dumps(snap, indent=1))

    lines = [
        f"== live Bitcoin chain snapshot ({stamp}) ==",
        f"tip: {snap['tip_height']}  {snap['tip_hash']}",
        f"tip block: {snap['tip_block']['size_bytes']} B, "
        f"{snap['tip_block']['tx_count']} txs, "
        f"fees {snap['tip_block']['fee_total_sats']} sats",
        f"fee rate (sat/B): median {snap['tip_block']['fee_rate_median_sat_per_b']:.2f}"
        f" | mean {snap['tip_block']['fee_rate_mean_sat_per_b']:.2f}"
        f" | p10 {snap['tip_block']['fee_rate_p10_sat_per_b']:.2f}"
        f" | p90 {snap['tip_block']['fee_rate_p90_sat_per_b']:.2f}",
        f"tx size: median {snap['tip_block']['tx_size_median_bytes']} B"
        f" | mean {snap['tip_block']['tx_size_mean_bytes']:.0f} B",
        f"price USD: {snap['price_usd_blockchain_info']}"
        f" (blockchair {snap.get('blockchair', {}).get('market_price_usd')})",
        f"UTXO set: {snap['utxo_set_size']:.0f} outputs",
        f"supply: {snap['total_supply_btc']:.0f} BTC",
        f"mempool: {snap.get('blockchair', {}).get('mempool_transactions')}"
        f" txs / {snap.get('blockchair', {}).get('mempool_size_bytes')} B",
        f"difficulty: {snap.get('blockchair', {}).get('difficulty')}",
        f"hashrate 24h: {snap.get('blockchair', {}).get('hashrate_24h')} H/s",
        f"bitcoin core master pin: {snap['bitcoin_core_master_sha']}",
    ]
    summary = "\n".join(lines)
    (LOGS / f"live-btc-snapshot-{stamp}.summary.txt").write_text(summary + "\n")
    print(summary)
    print(f"\nwritten: {out}")


if __name__ == "__main__":
    main()
