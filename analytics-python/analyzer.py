import asyncio
import importlib
import ipaddress
import json
import os
from datetime import datetime, timezone
from typing import Any

import numpy as np
import requests

ENRICHED_PATH = "/data/enriched.ndjson"
NATS_URL = os.getenv("NATS_URL", "nats://nats:4222")

KNOWN_BAD_IPS = {
    "185.220.101.45",
    "45.9.148.12",
    "103.82.52.7",
}

GEO_API_TEMPLATE = "http://ip-api.com/json/{ip}?fields=status,country,city,as,isp,query"
GEO_TIMEOUT = float(os.getenv("GEO_TIMEOUT", "1.2"))
GEO_CACHE: dict[str, dict[str, str]] = {}


def is_public_ip(value: str) -> bool:
    try:
        ip_obj = ipaddress.ip_address(value)
    except ValueError:
        return False
    return not (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    )


def geo_asn_lookup(ip: str) -> dict[str, str]:
    if not ip or not is_public_ip(ip):
        return {
            "src_country": "Local/Private",
            "src_city": "-",
            "src_asn": "-",
            "src_org": "-",
        }

    cached = GEO_CACHE.get(ip)
    if cached:
        return cached

    try:
        resp = requests.get(GEO_API_TEMPLATE.format(ip=ip), timeout=GEO_TIMEOUT)
        data = resp.json() if resp.ok else {}
    except Exception:
        data = {}

    if data.get("status") == "success":
        as_text = str(data.get("as") or "-")
        asn = as_text.split()[0] if as_text.startswith("AS") else as_text
        result = {
            "src_country": str(data.get("country") or "Unknown"),
            "src_city": str(data.get("city") or "-"),
            "src_asn": asn,
            "src_org": str(data.get("isp") or "-"),
        }
    else:
        result = {
            "src_country": "Unknown",
            "src_city": "-",
            "src_asn": "-",
            "src_org": "-",
        }

    GEO_CACHE[ip] = result
    return result


def anomaly_score(event: dict) -> float:
    payload = str(event.get("payload", "")).lower()
    suspicious_terms = ["scan", "sweep", "powershell", "encodedcommand", "union select", "../"]
    suspicious_hits = sum(1 for term in suspicious_terms if term in payload)
    suspicious_factor = min(suspicious_hits / 3.0, 1.0)
    dst_port = float(event.get("dst_port", 0))
    rare_port_factor = 1.0 if dst_port in {22.0, 23.0, 445.0, 3389.0, 5985.0, 5986.0} else 0.0

    features = np.array(
        [
            float(event.get("src_port", 0)) / 65535.0,
            float(event.get("dst_port", 0)) / 65535.0,
            1.0 if event.get("signature_hit") else 0.0,
            min(len(event.get("payload", "")) / 300.0, 1.0),
            suspicious_factor,
            rare_port_factor,
        ]
    )
    weights = np.array([0.15, 0.1, 0.35, 0.15, 0.15, 0.1])
    return min(float(np.dot(features, weights)), 1.0)


def enrich(event: dict) -> dict:
    ioc_hit = event.get("src_ip") in KNOWN_BAD_IPS
    score = anomaly_score(event)
    geo = geo_asn_lookup(str(event.get("src_ip", "")))
    payload_text = str(event.get("payload", "")).lower()
    recon_hit = any(token in payload_text for token in ["host_discovery", "sweep", "portscan", "nmap"])

    severity = (
        "high"
        if event.get("signature_hit") or score > 0.40 or ioc_hit
        else "medium"
        if recon_hit or score > 0.08
        else "low"
    )

    return {
        **event,
        "analysis_ts": datetime.now(timezone.utc).isoformat(),
        "ioc_hit": ioc_hit,
        "anomaly_score": round(score, 4),
        "severity": severity,
        **geo,
    }


async def connect_nats() -> Any:
    nats_module = importlib.import_module("nats.aio.client")
    nats_client = getattr(nats_module, "Client")

    nc = nats_client()
    while True:
        try:
            await nc.connect(servers=[NATS_URL], connect_timeout=2)
            return nc
        except Exception:
            await asyncio.sleep(2)


async def main() -> None:
    os.makedirs("/data", exist_ok=True)
    nc = await connect_nats()

    with open(ENRICHED_PATH, "a", encoding="utf-8") as sink:
        async def on_event(msg) -> None:
            try:
                event = json.loads(msg.data.decode("utf-8"))
            except json.JSONDecodeError:
                return

            enriched = enrich(event)
            payload = json.dumps(enriched)
            sink.write(payload + "\n")
            sink.flush()
            await nc.publish("ids.enriched", payload.encode("utf-8"))

        await nc.subscribe("ids.events", cb=on_event)
        await asyncio.Event().wait()


if __name__ == "__main__":
    asyncio.run(main())
