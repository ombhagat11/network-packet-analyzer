import re
from collections import Counter
from pathlib import Path

import pandas as pd

from config import REQUIRED_COLUMNS, SAMPLE_CSV

KNOWN_PROTOCOLS = {
    "tcp",
    "udp",
    "icmp",
    "dns",
    "http",
    "https",
    "arp",
    "ftp",
    "telnet",
    "smb",
    "ldap",
    "snmp",
    "tls",
    "icmpv6",
}
SECURITY_PROTOCOLS = {"ftp", "telnet", "smb", "ldap", "snmp", "http"}


def _normalize_columns(frame: pd.DataFrame) -> pd.DataFrame:
    normalized_frame = frame.copy()
    rename_map = {}
    for column in normalized_frame.columns:
        cleaned_name = str(column).strip()
        lowered = cleaned_name.lower()
        if lowered == "time":
            rename_map[column] = "Time"
        elif lowered == "source":
            rename_map[column] = "Source"
        elif lowered == "destination":
            rename_map[column] = "Destination"
        elif lowered == "protocol":
            rename_map[column] = "Protocol"
        elif lowered == "length":
            rename_map[column] = "Length"
        elif lowered == "info":
            rename_map[column] = "Info"
    if rename_map:
        normalized_frame = normalized_frame.rename(columns=rename_map)
    return normalized_frame


def load_csv(file_path: str | Path) -> pd.DataFrame:
    path = Path(file_path)
    if not path.exists():
        raise FileNotFoundError(f"The file '{path.name}' does not exist.")

    try:
        frame = pd.read_csv(path, encoding="utf-8-sig")
    except UnicodeDecodeError:
        frame = pd.read_csv(path, encoding="latin-1")
    except Exception as error:
        raise ValueError(f"The CSV file could not be parsed: {error}") from error

    if frame.empty:
        raise ValueError("The uploaded CSV file does not contain any data.")

    frame = _normalize_columns(frame)
    return frame


def validate_csv(frame: pd.DataFrame) -> tuple[bool, str | None]:
    missing_columns = [column for column in REQUIRED_COLUMNS if column not in frame.columns]
    if missing_columns:
        return False, "The CSV file is missing one or more required columns: Time, Source, Destination, Protocol, Length, and Info."
    return True, None


def _to_numeric(series: pd.Series) -> pd.Series:
    return pd.to_numeric(series, errors="coerce").fillna(0)


def _is_private_ip(value: str | None) -> bool:
    if not isinstance(value, str):
        return False
    cleaned = value.strip()
    return (
        cleaned.startswith("10.")
        or cleaned.startswith("192.168.")
        or cleaned.startswith("172.")
        or cleaned.startswith("127.")
        or cleaned.startswith("169.254.")
    )


def _packet_length_distribution(frame: pd.DataFrame) -> list[dict]:
    lengths = _to_numeric(frame["Length"])
    max_length = int(lengths.max()) if not lengths.empty else 0
    bins = [0, 64, 128, 256, 512, 1024, 2048, max_length + 1]
    distribution = []
    for index in range(len(bins) - 1):
        start = bins[index]
        end = bins[index + 1]
        if start == end:
            continue
        distribution.append(
            {
                "range": f"{start}-{end - 1}",
                "count": int(((lengths >= start) & (lengths < end)).sum()),
            }
        )
    return distribution


def calculate_statistics(frame: pd.DataFrame) -> dict:
    lengths = _to_numeric(frame["Length"])
    protocol_counts = frame["Protocol"].fillna("Unknown").astype(str).str.strip().str.lower()
    source_counts = frame["Source"].fillna("Unknown").astype(str).str.strip()
    destination_counts = frame["Destination"].fillna("Unknown").astype(str).str.strip()

    total_packets = int(len(frame))
    unique_sources = int(source_counts.nunique(dropna=False))
    unique_destinations = int(destination_counts.nunique(dropna=False))
    unique_protocols = int(protocol_counts.nunique(dropna=False))
    average_packet_size = float(lengths.mean()) if total_packets else 0.0
    largest_packet = int(lengths.max()) if total_packets else 0
    smallest_packet = int(lengths.min()) if total_packets else 0

    total_tcp = int((protocol_counts == "tcp").sum())
    total_udp = int((protocol_counts == "udp").sum())
    total_icmp = int((protocol_counts == "icmp").sum())
    total_dns = int((protocol_counts == "dns").sum())
    total_http = int((protocol_counts == "http").sum())
    total_https = int((protocol_counts == "https").sum())
    total_arp = int((protocol_counts == "arp").sum())
    total_broadcast = int((destination_counts.str.endswith("255") | destination_counts.eq("255.255.255.255")).sum())
    total_multicast = int(destination_counts.str.startswith("224.").sum() + destination_counts.str.startswith("239.").sum())

    private_ip_count = int(source_counts.map(_is_private_ip).sum() + destination_counts.map(_is_private_ip).sum())
    public_ip_count = max(0, total_packets * 2 - private_ip_count)

    return {
        "total_packets": total_packets,
        "unique_source_ips": unique_sources,
        "unique_destination_ips": unique_destinations,
        "unique_protocols": unique_protocols,
        "average_packet_size": round(average_packet_size, 2),
        "largest_packet": largest_packet,
        "smallest_packet": smallest_packet,
        "median_packet_size": round(float(lengths.median()), 2) if total_packets else 0.0,
        "maximum_packet_size": largest_packet,
        "minimum_packet_size": smallest_packet,
        "total_tcp": total_tcp,
        "total_udp": total_udp,
        "total_icmp": total_icmp,
        "total_dns": total_dns,
        "total_http": total_http,
        "total_https": total_https,
        "total_arp": total_arp,
        "total_broadcast_packets": total_broadcast,
        "total_multicast_packets": total_multicast,
        "private_ip_count": private_ip_count,
        "public_ip_count": public_ip_count,
        "packet_length_distribution": _packet_length_distribution(frame),
    }


def protocol_distribution(frame: pd.DataFrame) -> dict:
    if frame.empty:
        return {"labels": [], "counts": []}
    counts = Counter(frame["Protocol"].fillna("Unknown").astype(str).str.strip().str.lower())
    labels, values = zip(*counts.most_common())
    return {"labels": list(labels), "counts": list(values)}


def top_source_ips(frame: pd.DataFrame, limit: int = 10) -> dict:
    counts = frame["Source"].fillna("Unknown").astype(str).str.strip().value_counts().head(limit)
    return {"labels": counts.index.tolist(), "counts": counts.values.tolist()}


def top_destination_ips(frame: pd.DataFrame, limit: int = 10) -> dict:
    counts = frame["Destination"].fillna("Unknown").astype(str).str.strip().value_counts().head(limit)
    return {"labels": counts.index.tolist(), "counts": counts.values.tolist()}


def packet_size_stats(frame: pd.DataFrame) -> dict:
    lengths = _to_numeric(frame["Length"])
    return {
        "labels": ["Mean", "Median", "Max", "Min"],
        "counts": [
            round(float(lengths.mean()), 2) if not lengths.empty else 0,
            round(float(lengths.median()), 2) if not lengths.empty else 0,
            int(lengths.max()) if not lengths.empty else 0,
            int(lengths.min()) if not lengths.empty else 0,
        ],
    }


def detect_port_scan(frame: pd.DataFrame) -> list[dict]:
    findings = []
    info_column = frame["Info"].astype(str)
    port_pattern = re.compile(r"dport\s+(\d{1,5})")
    source_ports = {}
    for source_ip, info_text in zip(frame["Source"].astype(str), info_column):
        matches = [int(port) for port in port_pattern.findall(info_text)]
        if matches:
            source_ports.setdefault(source_ip, set()).update(matches)

    for source_ip, ports in source_ports.items():
        if len(ports) >= 8:
            findings.append(
                {
                    "title": "Port Scan Activity",
                    "message": f"{source_ip} contacted many destination ports ({len(ports)} unique ports). This pattern may indicate a port scan.",
                    "severity": "high",
                }
            )
    return findings


def detect_large_packets(frame: pd.DataFrame) -> list[dict]:
    lengths = _to_numeric(frame["Length"])
    if lengths.empty:
        return []
    large_packets = frame[lengths > 1500]
    if large_packets.empty:
        return []
    return [
        {
            "title": "Very Large Packets",
            "message": f"Detected {len(large_packets)} packets larger than 1500 bytes.",
            "severity": "medium",
        }
    ]


def detect_dns_spike(frame: pd.DataFrame) -> list[dict]:
    if frame.empty:
        return []
    dns_count = int((frame["Protocol"].astype(str).str.lower() == "dns").sum())
    total_packets = len(frame)
    if total_packets and dns_count / total_packets > 0.15:
        return [
            {
                "title": "Large DNS Request Volume",
                "message": f"DNS traffic made up {round((dns_count / total_packets) * 100, 2)}% of all packets, which is unusually high.",
                "severity": "medium",
            }
        ]
    return []


def detect_top_talker(frame: pd.DataFrame) -> list[dict]:
    if frame.empty:
        return []
    source_counts = frame["Source"].fillna("Unknown").astype(str).str.strip().value_counts()
    top_source = source_counts.idxmax()
    top_count = int(source_counts.max())
    if top_count and top_count / len(frame) > 0.2:
        return [
            {
                "title": "Single IP Generating High Traffic",
                "message": f"{top_source} generated {top_count} packets, which is unusually high for one source.",
                "severity": "high",
            }
        ]
    return []


def detect_unusual_protocols(frame: pd.DataFrame) -> list[dict]:
    findings = []
    protocols = frame["Protocol"].fillna("Unknown").astype(str).str.strip().str.lower()
    for protocol in SECURITY_PROTOCOLS:
        if (protocols == protocol).any():
            findings.append(
                {
                    "title": "Unusual Protocol Detected",
                    "message": f"Protocol '{protocol.upper()}' was found in the capture and should be reviewed.",
                    "severity": "medium",
                }
            )

    unknown = protocols[~protocols.isin(KNOWN_PROTOCOLS)]
    if not unknown.empty:
        findings.append(
            {
                "title": "Unknown Protocols",
                "message": f"Found uncommon or unsupported protocols: {', '.join(sorted(unknown.unique().tolist())[:5])}.",
                "severity": "low",
            }
        )
    return findings


def generate_summary(frame: pd.DataFrame) -> dict:
    protocols = frame["Protocol"].fillna("Unknown").astype(str).str.strip().str.lower()
    conversations = frame[["Source", "Destination"]].astype(str).agg(lambda row: f"{row['Source']} -> {row['Destination']}", axis=1)
    conversation_counts = conversations.value_counts()
    top_protocol = protocols.value_counts().idxmax() if not protocols.empty else "N/A"
    least_protocol = protocols.value_counts().idxmin() if not protocols.empty else "N/A"
    return {
        "most_used_protocol": top_protocol,
        "least_used_protocol": least_protocol,
        "most_active_conversation": conversation_counts.idxmax() if not conversation_counts.empty else "N/A",
        "unique_connections": int(conversations.nunique(dropna=False)) if not conversations.empty else 0,
    }


def generate_json(frame: pd.DataFrame) -> dict:
    return {
        "statistics": calculate_statistics(frame),
        "protocol_distribution": protocol_distribution(frame),
        "top_source_ips": top_source_ips(frame),
        "top_destination_ips": top_destination_ips(frame),
        "packet_size_distribution": packet_size_stats(frame),
        "summary": generate_summary(frame),
        "security_findings": detect_port_scan(frame)
        + detect_large_packets(frame)
        + detect_dns_spike(frame)
        + detect_top_talker(frame)
        + detect_unusual_protocols(frame),
    }


def generate_csv(frame: pd.DataFrame, destination: str | Path) -> Path:
    target = Path(destination)
    target.parent.mkdir(parents=True, exist_ok=True)
    frame.to_csv(target, index=False)
    return target


def load_sample_csv() -> pd.DataFrame:
    return load_csv(SAMPLE_CSV)
