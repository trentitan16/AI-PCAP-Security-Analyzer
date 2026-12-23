import pyshark
from case_storage import fingerprint
from collections import Counter, defaultdict
import ipaddress
import statistics
import json
import csv
import os
import subprocess
from datetime import datetime, timezone

try:
    from openai import OpenAI
except ImportError:
    OpenAI = None

VERSION = "1.6.1"


def generate_ai_explanation(report_data):
    """Generate an optional analyst-style explanation from structured findings."""
    if OpenAI is None:
        return None, (
            "The OpenAI Python package is not installed. "
            "Using the built-in explanation instead."
        )

    if not os.getenv("OPENAI_API_KEY"):
        return None, (
            "OPENAI_API_KEY was not found. "
            "Using the built-in explanation instead."
        )

    ai_input = {
        "summary": report_data["summary"],
        "dns": report_data["dns"],
        "port_scans": report_data["port_scans"][:5],
        "correlated_outbound_activity": (
            report_data["correlated_outbound_activity"][:5]
        ),
        "generic_behavior_findings": (
            report_data["generic_behavior_findings"][:10]
        ),
        "hosts": report_data.get("hosts", [])[:10],
        "finding_investigation": report_data.get(
            "finding_investigation",
            {}
        ),
        "automated_explanation": report_data["automated_explanation"]
    }

    instructions = (
        "You are assisting a defensive cybersecurity analyst reviewing "
        "network-traffic findings produced by a rule-based PCAP analyzer. "
        "Use only the structured findings provided. Do not claim that "
        "malware, compromise, or an attack is proven unless the evidence "
        "explicitly proves it. Clearly distinguish observations from "
        "possible interpretations. Give a concise analyst-style explanation "
        "with these sections: Summary, Why It Was Flagged, and Recommended "
        "Defensive Follow-Up. Keep the response under 300 words. Do not "
        "provide offensive instructions."
    )

    try:
        client = OpenAI()
        response = client.responses.create(
            model="gpt-5.6-luna",
            instructions=instructions,
            input=json.dumps(ai_input, indent=2)
        )

        explanation = response.output_text.strip()

        if not explanation:
            return None, (
                "The AI service returned an empty response. "
                "Using the built-in explanation instead."
            )

        return explanation, None

    except Exception as error:
        error_name = type(error).__name__

        if error_name == "RateLimitError":
            message = (
                "AI explanation unavailable because the API request could "
                "not be completed due to quota or rate limits. "
                "Using the built-in explanation instead."
            )
        elif error_name == "AuthenticationError":
            message = (
                "AI explanation unavailable because API authentication "
                "failed. Using the built-in explanation instead."
            )
        elif error_name == "PermissionDeniedError":
            message = (
                "AI explanation unavailable because the API key does not "
                "have the required permission. "
                "Using the built-in explanation instead."
            )
        else:
            message = (
                f"AI explanation unavailable ({error_name}). "
                "Using the built-in explanation instead."
            )

        return None, message



def get_total_packet_count(pcap_file):
    """Return the packet count using Wireshark's capinfos when available."""
    commands = [
        ["capinfos", "-c", "-M", pcap_file],
        [
            r"C:\\Program Files\\Wireshark\\capinfos.exe",
            "-c",
            "-M",
            pcap_file
        ]
    ]

    for command in commands:
        try:
            result = subprocess.run(
                command,
                capture_output=True,
                text=True,
                check=True,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0)
            )

            for line in result.stdout.splitlines():
                if "Number of packets" in line:
                    value = line.split(":", 1)[1].strip()
                    value = value.replace(",", "").replace(" ", "")
                    return int(value)
        except Exception:
            continue

    return None



def search_threat_hunt(
    report_data,
    query,
    query_type="auto",
    limit=50
):
    """Search the prebuilt defensive threat-hunt index for an analyzed PCAP."""
    threat_hunt = report_data.get(
        "threat_hunt",
        {}
    )

    raw_query = str(query).strip()

    result = {
        "query": raw_query,
        "query_type": query_type,
        "resolved_type": None,
        "hosts": [],
        "domains": [],
        "destination_ports": [],
        "protocols": [],
        "findings": [],
        "packet_evidence": [],
        "relationships": [],
        "match_count": 0
    }

    if not raw_query or not threat_hunt:
        return result

    hosts = threat_hunt.get(
        "hosts",
        {}
    )
    domains = threat_hunt.get(
        "domains",
        {}
    )
    destination_ports = threat_hunt.get(
        "destination_ports",
        {}
    )
    protocol_records = threat_hunt.get(
        "protocols",
        {}
    )
    finding_records = threat_hunt.get(
        "findings",
        {}
    )
    packet_catalog = threat_hunt.get(
        "packet_evidence",
        []
    )

    normalized_type = str(
        query_type
    ).strip().lower()

    if normalized_type == "auto":
        upper_query = raw_query.upper()

        if upper_query in finding_records:
            normalized_type = "finding_id"
        else:
            try:
                ipaddress.ip_address(raw_query)
                normalized_type = "ip"
            except Exception:
                if (
                    raw_query.isdigit()
                    and 1 <= int(raw_query) <= 65535
                ):
                    normalized_type = "port"
                elif upper_query in protocol_records:
                    normalized_type = "protocol"
                elif raw_query.lower() in domains:
                    normalized_type = "domain"
                else:
                    normalized_type = "text"

    aliases = {
        "ip address": "ip",
        "ip_address": "ip",
        "destination port": "port",
        "destination_port": "port",
        "finding": "finding_id",
        "finding id": "finding_id",
        "finding_id": "finding_id"
    }

    normalized_type = aliases.get(
        normalized_type,
        normalized_type
    )

    result["resolved_type"] = normalized_type

    def add_unique(items, item, key):
        value = item.get(key)
        if value is None:
            return

        if not any(
            existing.get(key) == value
            for existing in items
        ):
            items.append(item)

    def related_finding_ids_for_host(host_ip):
        return set(
            hosts.get(
                host_ip,
                {}
            ).get(
                "related_finding_ids",
                []
            )
        )

    def add_findings_by_ids(finding_ids):
        for finding_id in finding_ids:
            finding = finding_records.get(
                str(finding_id).upper()
            )
            if finding is not None:
                add_unique(
                    result["findings"],
                    finding,
                    "finding_id"
                )

    def packet_matches_finding_ids(
        packet,
        finding_ids
    ):
        packet_ids = set(
            packet.get(
                "finding_ids",
                []
            )
        )
        return bool(
            packet_ids.intersection(
                finding_ids
            )
        )

    if normalized_type == "ip":
        host = hosts.get(raw_query)

        if host is not None:
            result["hosts"].append(host)

            finding_ids = related_finding_ids_for_host(
                raw_query
            )
            add_findings_by_ids(finding_ids)

            result["relationships"] = host.get(
                "relationships",
                []
            )[:limit]

            result["packet_evidence"] = [
                packet
                for packet in packet_catalog
                if (
                    packet.get("source") == raw_query
                    or packet.get("destination") == raw_query
                    or packet_matches_finding_ids(
                        packet,
                        finding_ids
                    )
                )
            ][:limit]

    elif normalized_type == "domain":
        query_lower = raw_query.lower()

        matching_domains = [
            record
            for domain, record in domains.items()
            if query_lower in domain.lower()
        ]

        matching_domains.sort(
            key=lambda record: record.get(
                "queries",
                0
            ),
            reverse=True
        )

        result["domains"] = matching_domains[:limit]

        host_ips = []
        for record in result["domains"]:
            for host in record.get(
                "top_source_hosts",
                []
            ):
                if host.get("ip") not in host_ips:
                    host_ips.append(host.get("ip"))

        for host_ip in host_ips[:limit]:
            if host_ip in hosts:
                result["hosts"].append(
                    hosts[host_ip]
                )

        matching_domain_names = {
            record.get("domain", "").lower()
            for record in result["domains"]
        }

        result["packet_evidence"] = [
            packet
            for packet in packet_catalog
            if str(
                packet.get(
                    "dns_query",
                    ""
                )
            ).lower() in matching_domain_names
        ][:limit]

        for finding in finding_records.values():
            if finding.get("type") == "SUSPICIOUS DNS BEHAVIOR":
                details = finding.get(
                    "details",
                    {}
                )
                top_domain = str(
                    details.get(
                        "top_domain",
                        ""
                    )
                ).lower()

                if (
                    top_domain
                    and query_lower in top_domain
                ):
                    add_unique(
                        result["findings"],
                        finding,
                        "finding_id"
                    )

    elif normalized_type == "port":
        try:
            port_value = int(raw_query)
        except Exception:
            port_value = None

        if port_value is not None:
            port_record = destination_ports.get(
                str(port_value)
            )

            if port_record is not None:
                result["destination_ports"].append(
                    port_record
                )

                for source_host in port_record.get(
                    "top_source_hosts",
                    []
                )[:limit]:
                    host_ip = source_host.get("ip")
                    if host_ip in hosts:
                        result["hosts"].append(
                            hosts[host_ip]
                        )

            for finding in finding_records.values():
                if finding.get(
                    "destination_port"
                ) == port_value:
                    add_unique(
                        result["findings"],
                        finding,
                        "finding_id"
                    )

            result["packet_evidence"] = [
                packet
                for packet in packet_catalog
                if (
                    packet.get("destination_port") == port_value
                    or packet.get("source_port") == port_value
                )
            ][:limit]

    elif normalized_type == "protocol":
        protocol_key = raw_query.upper()
        protocol_record = protocol_records.get(
            protocol_key
        )

        if protocol_record is not None:
            result["protocols"].append(
                protocol_record
            )

            for host_item in protocol_record.get(
                "top_hosts",
                []
            )[:limit]:
                host_ip = host_item.get("ip")
                if host_ip in hosts:
                    result["hosts"].append(
                        hosts[host_ip]
                    )

        for finding in finding_records.values():
            if str(
                finding.get(
                    "protocol",
                    ""
                )
            ).upper() == protocol_key:
                add_unique(
                    result["findings"],
                    finding,
                    "finding_id"
                )

        result["packet_evidence"] = [
            packet
            for packet in packet_catalog
            if str(
                packet.get(
                    "protocol",
                    ""
                )
            ).upper() == protocol_key
        ][:limit]

    elif normalized_type == "finding_id":
        query_upper = raw_query.upper()

        matching_findings = [
            finding
            for finding_id, finding in finding_records.items()
            if query_upper in finding_id.upper()
        ]

        matching_findings.sort(
            key=lambda finding: (
                finding.get(
                    "risk_score",
                    0
                ),
                finding.get(
                    "finding_id",
                    ""
                )
            ),
            reverse=True
        )

        result["findings"] = matching_findings[:limit]

        finding_ids = {
            finding.get("finding_id")
            for finding in result["findings"]
        }

        related_host_ips = []
        for finding in result["findings"]:
            for related_host in finding.get(
                "related_hosts",
                []
            ):
                host_ip = related_host.get("ip")
                if host_ip not in related_host_ips:
                    related_host_ips.append(host_ip)

        for host_ip in related_host_ips[:limit]:
            if host_ip in hosts:
                result["hosts"].append(
                    hosts[host_ip]
                )

        result["packet_evidence"] = [
            packet
            for packet in packet_catalog
            if packet_matches_finding_ids(
                packet,
                finding_ids
            )
        ][:limit]

    else:
        query_lower = raw_query.lower()
        result["resolved_type"] = "text"

        for host_ip, host in hosts.items():
            if query_lower in host_ip.lower():
                result["hosts"].append(host)

        for domain, record in domains.items():
            if query_lower in domain.lower():
                result["domains"].append(record)

        for protocol_name, record in protocol_records.items():
            if query_lower in protocol_name.lower():
                result["protocols"].append(record)

        for finding in finding_records.values():
            searchable = " ".join(
                str(value)
                for value in [
                    finding.get("finding_id"),
                    finding.get("type"),
                    finding.get("title"),
                    finding.get("source"),
                    finding.get("target"),
                    finding.get("protocol"),
                    finding.get("destination_port")
                ]
                if value is not None
            ).lower()

            if query_lower in searchable:
                result["findings"].append(
                    finding
                )

        result["hosts"] = result["hosts"][:limit]
        result["domains"] = result["domains"][:limit]
        result["protocols"] = result["protocols"][:limit]
        result["findings"] = result["findings"][:limit]

        result["packet_evidence"] = [
            packet
            for packet in packet_catalog
            if query_lower in " ".join(
                str(value)
                for value in [
                    packet.get("packet_number"),
                    packet.get("source"),
                    packet.get("destination"),
                    packet.get("protocol"),
                    packet.get("source_port"),
                    packet.get("destination_port"),
                    packet.get("dns_query"),
                    " ".join(
                        packet.get(
                            "finding_ids",
                            []
                        )
                    )
                ]
                if value is not None
            ).lower()
        ][:limit]

    result["match_count"] = sum(
        len(result[key])
        for key in [
            "hosts",
            "domains",
            "destination_ports",
            "protocols",
            "findings",
            "packet_evidence",
            "relationships"
        ]
    )

    return result


def analyze_pcap(
    pcap_file=None,
    interactive=True,
    generate_ai=False,
    save_reports=False,
    progress_callback=None,
    local_explainer=None,
    local_model=None
):
    if pcap_file is None:
        pcap_file = input("Enter the path to your PCAP file: ").strip().strip('"')

    print("\nReading PCAP...")

    baseline = fingerprint(pcap_file)
    total_packet_count = get_total_packet_count(pcap_file)

    if progress_callback is not None:
        progress_callback(0, total_packet_count)

    capture = pyshark.FileCapture(pcap_file)

    packet_count = 0
    protocols = Counter()

    ipv4_packets = 0
    ipv6_packets = 0

    flows = defaultdict(lambda: {
        "packets": 0,
        "bytes": 0,
        "first_seen": None,
        "last_seen": None,
        "directions": Counter(),
        "destination_ports": Counter()
    })

    dns_queries = []
    dns_query_counts = Counter()
    dns_query_lengths = []
    dns_query_timestamps = []

    capture_first_seen = None
    capture_last_seen = None

    # Visualization-only counters. These do not affect detection logic.
    timeline_packet_counts = Counter()
    timeline_byte_counts = Counter()
    timeline_dns_counts = Counter()
    timeline_syn_counts = Counter()
    global_destination_ports = Counter()

    # Host-to-host relationship data for the network map.
    host_pair_packets = Counter()
    host_pair_bytes = Counter()

    # Representative packet metadata for defensive finding review.
    # Samples are intentionally capped to keep memory usage predictable.
    dns_packet_samples = []
    scan_packet_samples = defaultdict(list)
    outbound_packet_samples = defaultdict(list)
    flow_packet_samples = defaultdict(list)

    MAX_DNS_PACKET_SAMPLES = 200
    MAX_SCAN_PACKET_SAMPLES = 30
    MAX_OUTBOUND_PACKET_SAMPLES = 30
    MAX_FLOW_PACKET_SAMPLES = 20

    syn_scan_activity = defaultdict(lambda: {
        "ports": set(),
        "attempts": 0,
        "packets": 0,
        "first_seen": None,
        "last_seen": None
    })

    outbound_host_port_activity = defaultdict(lambda: {
        "destinations": set(),
        "attempts": 0,
        "timestamps": [],
        "destination_counts": Counter()
    })

    host_activity = defaultdict(lambda: {
        "packets_sent": 0,
        "packets_received": 0,
        "bytes_sent": 0,
        "bytes_received": 0,
        "destination_ips": Counter(),
        "destination_ports": Counter(),
        "protocols": Counter(),
        "dns_queries": Counter(),
        "tcp_syn_attempts": 0
    })


    def is_multicast_or_broadcast(ip):
        try:
            address = ipaddress.ip_address(ip)

            if address.is_multicast:
                return True

            if ip == "255.255.255.255":
                return True

            if isinstance(address, ipaddress.IPv4Address) and ip.endswith(".255"):
                return True

        except Exception:
            pass

        return False


    def is_private_ip(ip):
        try:
            return ipaddress.ip_address(ip).is_private
        except Exception:
            return False


    def make_packet_sample(
        packet_number,
        timestamp,
        source,
        destination,
        protocol,
        source_port,
        destination_port,
        packet_bytes,
        tcp_flags=None,
        dns_query=None
    ):
        return {
            "packet_number": packet_number,
            "timestamp_epoch": timestamp,
            "source": source,
            "destination": destination,
            "protocol": protocol,
            "source_port": source_port,
            "destination_port": destination_port,
            "length_bytes": packet_bytes,
            "tcp_flags": tcp_flags,
            "dns_query": dns_query
        }


    def calculate_timing_stats(timestamps):
        timestamps = sorted(timestamps)

        if len(timestamps) < 2:
            return {
                "duration": 0,
                "average_interval": 0,
                "median_interval": 0,
                "interval_stdev": 0,
                "coefficient_of_variation": 999
            }

        intervals = []

        for i in range(1, len(timestamps)):
            interval = timestamps[i] - timestamps[i - 1]

            if interval >= 0:
                intervals.append(interval)

        if not intervals:
            return {
                "duration": 0,
                "average_interval": 0,
                "median_interval": 0,
                "interval_stdev": 0,
                "coefficient_of_variation": 999
            }

        duration = timestamps[-1] - timestamps[0]
        average_interval = sum(intervals) / len(intervals)
        median_interval = statistics.median(intervals)

        if len(intervals) >= 2:
            interval_stdev = statistics.stdev(intervals)
        else:
            interval_stdev = 0

        if average_interval > 0:
            coefficient_of_variation = interval_stdev / average_interval
        else:
            coefficient_of_variation = 999

        return {
            "duration": duration,
            "first_seen": timestamps[0],
            "last_seen": timestamps[-1],
            "average_interval": average_interval,
            "median_interval": median_interval,
            "interval_stdev": interval_stdev,
            "coefficient_of_variation": coefficient_of_variation
        }


    for packet in capture:

        packet_count += 1

        if progress_callback is not None and (
            packet_count == 1
            or packet_count % 500 == 0
        ):
            progress_callback(
                packet_count,
                total_packet_count
            )

        if packet_count % 10000 == 0:
            print(f"Processed {packet_count:,} packets...")

        try:
            protocols[packet.highest_layer] += 1
        except Exception:
            pass

        if hasattr(packet, "ip"):
            ipv4_packets += 1
            source = packet.ip.src
            destination = packet.ip.dst

        elif hasattr(packet, "ipv6"):
            ipv6_packets += 1
            source = packet.ipv6.src
            destination = packet.ipv6.dst

        else:
            source = None
            destination = None

        try:
            packet_timestamp = float(packet.sniff_timestamp)
        except Exception:
            packet_timestamp = None

        if packet_timestamp is not None:
            if capture_first_seen is None or packet_timestamp < capture_first_seen:
                capture_first_seen = packet_timestamp

            if capture_last_seen is None or packet_timestamp > capture_last_seen:
                capture_last_seen = packet_timestamp

            timeline_packet_counts[int(packet_timestamp)] += 1

        dns_domain = None

        if hasattr(packet, "dns"):
            try:
                if hasattr(packet.dns, "qry_name"):
                    domain = packet.dns.qry_name.lower().rstrip(".")
                    dns_domain = domain

                    dns_queries.append(domain)
                    dns_query_counts[domain] += 1
                    dns_query_lengths.append(len(domain))

                    if packet_timestamp is not None:
                        dns_query_timestamps.append(packet_timestamp)
                        timeline_dns_counts[int(packet_timestamp)] += 1

                    if source is not None:
                        host_activity[source]["dns_queries"][domain] += 1
            except Exception:
                pass

        if source is None or destination is None:
            continue

        try:
            packet_bytes = int(packet.length)
        except Exception:
            packet_bytes = 0

        try:
            packet_protocol = packet.highest_layer
        except Exception:
            packet_protocol = "UNKNOWN"

        if packet_timestamp is not None:
            timeline_byte_counts[int(packet_timestamp)] += packet_bytes

        if source <= destination:
            host_pair_key = (
                source,
                destination
            )
        else:
            host_pair_key = (
                destination,
                source
            )

        host_pair_packets[
            host_pair_key
        ] += 1

        host_pair_bytes[
            host_pair_key
        ] += packet_bytes

        host_activity[source]["packets_sent"] += 1
        host_activity[source]["bytes_sent"] += packet_bytes
        host_activity[source]["destination_ips"][destination] += 1
        host_activity[source]["protocols"][packet_protocol] += 1

        host_activity[destination]["packets_received"] += 1
        host_activity[destination]["bytes_received"] += packet_bytes
        host_activity[destination]["protocols"][packet_protocol] += 1

        try:
            if hasattr(packet, "tcp"):
                transport = "TCP"
                source_port = int(packet.tcp.srcport)
                destination_port = int(packet.tcp.dstport)

            elif hasattr(packet, "udp"):
                transport = "UDP"
                source_port = int(packet.udp.srcport)
                destination_port = int(packet.udp.dstport)

            else:
                continue

        except Exception:
            continue

        host_activity[source]["destination_ports"][destination_port] += 1
        global_destination_ports[destination_port] += 1

        timestamp = packet_timestamp

        if (
            dns_domain is not None
            and len(dns_packet_samples) < MAX_DNS_PACKET_SAMPLES
        ):
            dns_packet_samples.append(
                make_packet_sample(
                    packet_count,
                    timestamp,
                    source,
                    destination,
                    transport,
                    source_port,
                    destination_port,
                    packet_bytes,
                    dns_query=dns_domain
                )
            )

        if transport == "TCP":

            try:
                tcp_flags_text = str(packet.tcp.flags)
                flags = int(tcp_flags_text, 16)

                syn_set = bool(flags & 0x02)
                ack_set = bool(flags & 0x10)

                if syn_set and not ack_set:

                    host_activity[source]["tcp_syn_attempts"] += 1

                    if timestamp is not None:
                        timeline_syn_counts[int(timestamp)] += 1

                    if not is_multicast_or_broadcast(destination):

                        scan_key = (
                            source,
                            destination
                        )

                        activity = syn_scan_activity[scan_key]

                        activity["ports"].add(destination_port)
                        activity["attempts"] += 1
                        activity["packets"] += 1

                        if (
                            activity["attempts"] >= 20
                            and len(
                                scan_packet_samples[scan_key]
                            ) < MAX_SCAN_PACKET_SAMPLES
                        ):
                            scan_packet_samples[
                                scan_key
                            ].append(
                                make_packet_sample(
                                    packet_count,
                                    timestamp,
                                    source,
                                    destination,
                                    transport,
                                    source_port,
                                    destination_port,
                                    packet_bytes,
                                    tcp_flags=tcp_flags_text
                                )
                            )

                        if timestamp is not None:

                            if activity["first_seen"] is None:
                                activity["first_seen"] = timestamp
                            elif timestamp < activity["first_seen"]:
                                activity["first_seen"] = timestamp

                            if activity["last_seen"] is None:
                                activity["last_seen"] = timestamp
                            elif timestamp > activity["last_seen"]:
                                activity["last_seen"] = timestamp

                        if (
                            is_private_ip(source)
                            and not is_private_ip(destination)
                        ):

                            host_port_key = (
                                source,
                                destination_port
                            )

                            outbound_activity = outbound_host_port_activity[
                                host_port_key
                            ]

                            outbound_activity["destinations"].add(destination)
                            outbound_activity["attempts"] += 1

                            outbound_activity[
                                "destination_counts"
                            ][destination] += 1

                            if (
                                outbound_activity["attempts"] >= 20
                                and len(
                                    outbound_packet_samples[
                                        host_port_key
                                    ]
                                ) < MAX_OUTBOUND_PACKET_SAMPLES
                            ):
                                outbound_packet_samples[
                                    host_port_key
                                ].append(
                                    make_packet_sample(
                                        packet_count,
                                        timestamp,
                                        source,
                                        destination,
                                        transport,
                                        source_port,
                                        destination_port,
                                        packet_bytes,
                                        tcp_flags=tcp_flags_text
                                    )
                                )

                            if timestamp is not None:
                                outbound_activity[
                                    "timestamps"
                                ].append(timestamp)

            except Exception:
                pass

        endpoint1 = (
            source,
            source_port
        )

        endpoint2 = (
            destination,
            destination_port
        )

        if endpoint1 < endpoint2:
            flow_id = (
                endpoint1,
                endpoint2,
                transport
            )
        else:
            flow_id = (
                endpoint2,
                endpoint1,
                transport
            )

        flow = flows[flow_id]

        flow["packets"] += 1

        if (
            flow["packets"] >= 20
            and len(
                flow_packet_samples[flow_id]
            ) < MAX_FLOW_PACKET_SAMPLES
        ):
            tcp_flags_value = None

            if transport == "TCP":
                try:
                    tcp_flags_value = str(
                        packet.tcp.flags
                    )
                except Exception:
                    tcp_flags_value = None

            flow_packet_samples[
                flow_id
            ].append(
                make_packet_sample(
                    packet_count,
                    timestamp,
                    source,
                    destination,
                    transport,
                    source_port,
                    destination_port,
                    packet_bytes,
                    tcp_flags=tcp_flags_value,
                    dns_query=dns_domain
                )
            )

        try:
            flow["bytes"] += int(packet.length)
        except Exception:
            pass

        if timestamp is not None:

            if flow["first_seen"] is None:
                flow["first_seen"] = timestamp
            elif timestamp < flow["first_seen"]:
                flow["first_seen"] = timestamp

            if flow["last_seen"] is None:
                flow["last_seen"] = timestamp
            elif timestamp > flow["last_seen"]:
                flow["last_seen"] = timestamp

        flow["directions"][
            (source, destination)
        ] += 1

        flow["destination_ports"][
            destination_port
        ] += 1


    capture.close()
    if fingerprint(pcap_file) != baseline:
        raise RuntimeError(
            "The capture changed during analysis. Select a stable copy and try again."
        )

    if progress_callback is not None:
        progress_callback(
            packet_count,
            total_packet_count or packet_count
        )


    print("\nAnalysis Complete!")
    print("==================")

    print(f"\nPackets analyzed: {packet_count}")

    print("\nIP Version:")
    print(f"  IPv4 packets: {ipv4_packets}")
    print(f"  IPv6 packets: {ipv6_packets}")

    print("\nProtocols found:")

    for protocol, count in protocols.most_common():
        print(f"  {protocol}: {count}")


    print("\nTop Network Conversations:")
    print("==========================")

    sorted_flows = sorted(
        flows.items(),
        key=lambda x: x[1]["packets"],
        reverse=True
    )

    top_conversations = []

    for flow_id, data in sorted_flows[:20]:

        endpoint1, endpoint2, transport = flow_id

        ip1, port1 = endpoint1
        ip2, port2 = endpoint2

        if (
            data["first_seen"] is not None
            and data["last_seen"] is not None
        ):
            duration = data["last_seen"] - data["first_seen"]
        else:
            duration = 0

        packets_per_second = (
            data["packets"] / duration
            if duration > 0
            else 0
        )

        bytes_per_second = (
            data["bytes"] / duration
            if duration > 0
            else 0
        )

        conversation = {
            "endpoint_1": f"{ip1}:{port1}",
            "endpoint_2": f"{ip2}:{port2}",
            "protocol": transport,
            "packets": data["packets"],
            "bytes": data["bytes"],
            "duration_seconds": round(duration, 2),
            "packets_per_second": round(packets_per_second, 2),
            "bytes_per_second": round(bytes_per_second, 2)
        }

        top_conversations.append(conversation)

        print(
            f"\n  {ip1}:{port1} <-> "
            f"{ip2}:{port2}"
        )

        print(f"  Protocol: {transport}")
        print(f"  Packets: {data['packets']}")
        print(f"  Bytes: {data['bytes']}")
        print(f"  Duration: {duration:.2f} seconds")
        print(f"  Packets/sec: {packets_per_second:.2f}")
        print(f"  Bytes/sec: {bytes_per_second:.2f}")


    print("\nDNS Activity:")
    print("=============")

    print(f"Total DNS queries: {len(dns_queries)}")
    print(f"Unique domains: {len(dns_query_counts)}")

    if dns_query_counts:

        print("\nMost requested domains:")

        for domain, count in dns_query_counts.most_common(15):
            print(
                f"  {domain}: "
                f"{count} queries"
            )

    else:
        print("\nNo DNS queries found.")


    # ==========================================================
    # DNS BEHAVIOR ANALYSIS
    # ==========================================================

    print("\nDNS Behavior Analysis:")
    print("======================")

    dns_findings = []

    total_dns_queries = len(dns_queries)
    unique_dns_domains = len(dns_query_counts)

    if dns_query_lengths:
        average_dns_length = (
            sum(dns_query_lengths)
            / len(dns_query_lengths)
        )
    else:
        average_dns_length = 0

    long_dns_queries = [
        domain
        for domain in dns_queries
        if len(domain) >= 60
    ]

    very_long_dns_queries = [
        domain
        for domain in dns_queries
        if len(domain) >= 100
    ]

    long_dns_ratio = (
        len(long_dns_queries) / total_dns_queries
        if total_dns_queries > 0
        else 0
    )

    unique_domain_ratio = (
        unique_dns_domains / total_dns_queries
        if total_dns_queries > 0
        else 0
    )

    top_dns_domain = None
    top_dns_count = 0
    top_dns_ratio = 0

    if dns_query_counts:

        top_dns_domain, top_dns_count = (
            dns_query_counts.most_common(1)[0]
        )

        if total_dns_queries > 0:
            top_dns_ratio = (
                top_dns_count / total_dns_queries
            )


    dns_behavior_score = 0
    dns_reasons = []


    if total_dns_queries >= 10000:

        dns_behavior_score += 20

        dns_reasons.append(
            "Extremely high DNS query volume"
        )

    elif total_dns_queries >= 5000:

        dns_behavior_score += 15

        dns_reasons.append(
            "Very high DNS query volume"
        )

    elif total_dns_queries >= 1500:

        dns_behavior_score += 10

        dns_reasons.append(
            "Elevated DNS query volume"
        )


    if (
        total_dns_queries >= 500
        and unique_dns_domains >= 500
        and unique_domain_ratio >= 0.70
    ):

        dns_behavior_score += 25

        dns_reasons.append(
            "High DNS domain diversity"
        )

    elif (
        total_dns_queries >= 250
        and unique_dns_domains >= 200
        and unique_domain_ratio >= 0.60
    ):

        dns_behavior_score += 15

        dns_reasons.append(
            "Elevated DNS domain diversity"
        )


    if (
        total_dns_queries >= 5000
        and top_dns_count >= 5000
        and top_dns_ratio >= 0.90
    ):

        dns_behavior_score += 40

        dns_reasons.append(
            "Extreme DNS concentration on a single domain"
        )

    elif (
        total_dns_queries >= 1000
        and top_dns_count >= 1000
        and top_dns_ratio >= 0.80
    ):

        dns_behavior_score += 30

        dns_reasons.append(
            "Very high DNS concentration on a single domain"
        )

    elif (
        total_dns_queries >= 500
        and top_dns_count >= 300
        and top_dns_ratio >= 0.60
    ):

        dns_behavior_score += 15

        dns_reasons.append(
            "Elevated DNS concentration on a single domain"
        )


    if len(very_long_dns_queries) >= 20:

        dns_behavior_score += 30

        dns_reasons.append(
            "Many extremely long DNS query names"
        )

    elif (
        len(long_dns_queries) >= 30
        and long_dns_ratio >= 0.10
    ):

        dns_behavior_score += 20

        dns_reasons.append(
            "Frequent unusually long DNS query names"
        )


    if (
        average_dns_length >= 50
        and total_dns_queries >= 100
    ):

        dns_behavior_score += 10

        dns_reasons.append(
            "High average DNS query-name length"
        )


    if dns_behavior_score >= 40:

        dns_findings.append({
            "score": dns_behavior_score,
            "total_queries": total_dns_queries,
            "unique_domains": unique_dns_domains,
            "unique_ratio": unique_domain_ratio,
            "average_length": average_dns_length,
            "long_queries": len(long_dns_queries),
            "very_long_queries": len(very_long_dns_queries),
            "top_domain": top_dns_domain,
            "top_domain_count": top_dns_count,
            "top_domain_ratio": top_dns_ratio,
            "reasons": dns_reasons
        })


    if not dns_findings:

        print(
            "\nNo strong suspicious DNS behavior detected."
        )

    else:

        finding = dns_findings[0]

        print(
            "\nPotential suspicious DNS behavior detected:"
        )

        print(
            f"Total DNS queries: "
            f"{finding['total_queries']}"
        )

        print(
            f"Unique domains: "
            f"{finding['unique_domains']}"
        )

        print(
            f"Unique-domain ratio: "
            f"{finding['unique_ratio'] * 100:.2f}%"
        )

        if finding["top_domain"] is not None:

            print(
                f"Most queried domain: "
                f"{finding['top_domain']}"
            )

            print(
                f"Queries to most common domain: "
                f"{finding['top_domain_count']}"
            )

            print(
                f"Top-domain concentration: "
                f"{finding['top_domain_ratio'] * 100:.2f}%"
            )

        print(
            f"Average query-name length: "
            f"{finding['average_length']:.2f}"
        )

        print(
            f"Long DNS names (60+ chars): "
            f"{finding['long_queries']}"
        )

        print(
            f"Very long DNS names (100+ chars): "
            f"{finding['very_long_queries']}"
        )

        print(
            f"DNS behavior score: "
            f"{finding['score']}/100"
        )

        print("Indicators:")

        for reason in finding["reasons"]:
            print(
                f"  [!] {reason}"
            )

        print(
            "Assessment: SUSPICIOUS DNS BEHAVIOR"
        )

        print(
            "Note: High DNS concentration or volume "
            "can have legitimate causes. DNS findings "
            "should be correlated with other evidence."
        )


    # ==========================================================
    # GENERIC SECURITY BEHAVIOR
    # ==========================================================

    print("\nSecurity Behavior Analysis:")
    print("===========================")

    print("\nAnalyzing network behavior...")

    findings = []

    common_destination_ports = {
        20, 21, 22, 23, 25, 53,
        67, 68, 69,
        80, 110, 123,
        135, 137, 138, 139,
        143, 389, 443, 445,
        546, 547,
        587, 636,
        993, 995,
        1433, 3306, 3389,
        5060, 5061,
        5353,
        7680,
        8080
    }


    for flow_id, data in flows.items():

        endpoint1, endpoint2, transport = flow_id

        ip1, port1 = endpoint1
        ip2, port2 = endpoint2

        if (
            data["first_seen"] is not None
            and data["last_seen"] is not None
        ):
            duration = (
                data["last_seen"]
                - data["first_seen"]
            )
        else:
            duration = 0

        if duration <= 0:
            duration = 0.001

        packets = data["packets"]
        bytes_transferred = data["bytes"]

        packets_per_second = (
            packets / duration
        )

        score = 0
        reasons = []

        multicast_or_broadcast = (
            is_multicast_or_broadcast(ip1)
            or is_multicast_or_broadcast(ip2)
        )

        unusual_destination_ports = {
            port
            for port in data["destination_ports"]
            if (
                port not in common_destination_ports
                and port < 49152
            )
        }

        if (
            unusual_destination_ports
            and packets >= 20
            and not multicast_or_broadcast
        ):

            score += 5

            reasons.append(
                "Uses less-common destination port(s): "
                + ", ".join(
                    map(
                        str,
                        sorted(unusual_destination_ports)
                    )
                )
            )

        if (
            packets >= 1000
            and packets_per_second > 1000
        ):

            score += 20

            reasons.append(
                f"Very high sustained packet rate "
                f"({packets_per_second:.0f} packets/sec)"
            )

        elif (
            packets >= 500
            and packets_per_second > 500
        ):

            score += 10

            reasons.append(
                f"High sustained packet rate "
                f"({packets_per_second:.0f} packets/sec)"
            )

        if bytes_transferred > 100_000_000:

            score += 20

            reasons.append(
                f"Very large data transfer "
                f"({bytes_transferred / 1_000_000:.1f} MB)"
            )

        elif bytes_transferred > 50_000_000:

            score += 10

            reasons.append(
                f"Large data transfer "
                f"({bytes_transferred / 1_000_000:.1f} MB)"
            )

        dhcp_ports = {
            67,
            68,
            546,
            547
        }

        is_dhcp_flow = (
            port1 in dhcp_ports
            or port2 in dhcp_ports
        )

        if (
            len(data["directions"]) == 1
            and packets >= 50
            and not multicast_or_broadcast
            and not is_dhcp_flow
        ):

            score += 10

            reasons.append(
                "Significant traffic observed "
                "in only one direction"
            )

        if score >= 50:
            assessment = "HIGH ATTENTION"

        elif score >= 25:
            assessment = "INVESTIGATE"

        elif score >= 10:
            assessment = "LOW CONCERN"

        else:
            assessment = "LIKELY NORMAL"

        if score >= 10:

            findings.append({
                "score": score,
                "assessment": assessment,
                "ip1": ip1,
                "port1": port1,
                "ip2": ip2,
                "port2": port2,
                "transport": transport,
                "packets": packets,
                "bytes": bytes_transferred,
                "duration": duration,
                "first_seen": data["first_seen"],
                "last_seen": data["last_seen"],
                "reasons": reasons
            })


    # ==========================================================
    # PORT SCAN DETECTION
    # ==========================================================

    print("\nPotential Port Scans:")
    print("=====================")

    scan_findings = []

    for (
        source_ip,
        destination_ip
    ), activity in syn_scan_activity.items():

        all_ports = activity["ports"]

        unique_ports = len(all_ports)

        service_ports = {
            port
            for port in all_ports
            if port < 49152
        }

        unique_service_ports = len(service_ports)

        attempts = activity["attempts"]

        if (
            activity["first_seen"] is not None
            and activity["last_seen"] is not None
        ):
            duration = (
                activity["last_seen"]
                - activity["first_seen"]
            )
        else:
            duration = 0

        if duration <= 0:
            duration = 0.001

        service_ports_per_second = (
            unique_service_ports / duration
        )

        is_scan = False
        scan_strength = None

        if (
            unique_service_ports >= 100
            and attempts >= 100
            and service_ports_per_second >= 0.5
        ):

            is_scan = True
            scan_strength = "STRONG"

        elif (
            unique_service_ports >= 50
            and attempts >= 50
            and service_ports_per_second >= 1.0
        ):

            is_scan = True
            scan_strength = "MODERATE"

        if is_scan:

            scan_findings.append({
                "source": source_ip,
                "destination": destination_ip,
                "unique_ports": unique_ports,
                "service_ports": unique_service_ports,
                "attempts": attempts,
                "packets": activity["packets"],
                "ports": sorted(service_ports),
                "duration": duration,
                "first_seen": activity["first_seen"],
                "last_seen": activity["last_seen"],
                "ports_per_second": service_ports_per_second,
                "strength": scan_strength
            })


    if not scan_findings:

        print("\nNo obvious port scans detected.")

    else:

        scan_findings.sort(
            key=lambda x: x["service_ports"],
            reverse=True
        )

        print(
            f"\nFound {len(scan_findings)} "
            f"potential port scan(s):"
        )

        for scan in scan_findings[:10]:

            print("\n----------------------------------")
            print(f"Source: {scan['source']}")
            print(f"Target: {scan['destination']}")

            print(
                f"Unique service/registered ports: "
                f"{scan['service_ports']}"
            )

            print(
                f"Total unique destination ports: "
                f"{scan['unique_ports']}"
            )

            print(
                f"TCP SYN attempts: "
                f"{scan['attempts']}"
            )

            print(
                f"Packets involved: "
                f"{scan['packets']}"
            )

            print(
                f"Duration: "
                f"{scan['duration']:.2f} seconds"
            )

            print(
                f"Service ports/sec: "
                f"{scan['ports_per_second']:.2f}"
            )

            print("Transport: TCP")

            print(
                "Ports contacted: "
                + ", ".join(
                    map(
                        str,
                        scan["ports"][:30]
                    )
                )
            )

            print(
                f"Scan confidence: "
                f"{scan['strength']}"
            )

            print(
                "Assessment: POTENTIAL PORT SCAN"
            )


    # ==========================================================
    # CORRELATED OUTBOUND ACTIVITY
    # ==========================================================

    print("\nCorrelated Repeated Outbound Activity:")
    print("======================================")

    outbound_findings = []

    common_web_ports = {
        80,
        443
    }

    for (
        source_ip,
        destination_port
    ), activity in outbound_host_port_activity.items():

        attempts = activity["attempts"]

        destination_count = len(
            activity["destinations"]
        )

        timing = calculate_timing_stats(
            activity["timestamps"]
        )

        duration = timing["duration"]
        average_interval = timing["average_interval"]
        median_interval = timing["median_interval"]

        coefficient_of_variation = (
            timing["coefficient_of_variation"]
        )

        evidence_score = 0
        reasons = []

        if attempts >= 5000:

            evidence_score += 35

            reasons.append(
                "Extremely high number of repeated "
                "outbound connection attempts"
            )

        elif attempts >= 1000:

            evidence_score += 25

            reasons.append(
                "Very high number of repeated "
                "outbound connection attempts"
            )

        elif attempts >= 250:

            evidence_score += 10

            reasons.append(
                "High number of repeated "
                "outbound connection attempts"
            )

        if destination_count >= 4:

            evidence_score += 20

            reasons.append(
                f"Same destination port used across "
                f"{destination_count} external IP addresses"
            )

        elif destination_count >= 3:

            evidence_score += 15

            reasons.append(
                f"Same destination port used across "
                f"{destination_count} external IP addresses"
            )

        if (
            attempts >= 50
            and 1 <= average_interval <= 60
            and coefficient_of_variation <= 0.50
        ):

            evidence_score += 20

            reasons.append(
                "Connection timing is relatively regular"
            )

        elif (
            attempts >= 50
            and 1 <= average_interval <= 60
            and coefficient_of_variation <= 1.00
        ):

            evidence_score += 10

            reasons.append(
                "Connection timing shows some regularity"
            )

        if destination_port not in common_destination_ports:

            evidence_score += 10

            reasons.append(
                f"Repeated activity uses less-common "
                f"destination port {destination_port}"
            )

        if destination_port in common_web_ports:

            evidence_score -= 20

            reasons.append(
                "Common web port lowers confidence"
            )

        evidence_score = max(
            evidence_score,
            0
        )

        if evidence_score >= 45:
            strength = "STRONG"

        elif evidence_score >= 30:
            strength = "MODERATE"

        else:
            continue

        outbound_timestamps = sorted(
            activity["timestamps"]
        )

        outbound_first_seen = (
            outbound_timestamps[0]
            if outbound_timestamps
            else None
        )

        outbound_last_seen = (
            outbound_timestamps[-1]
            if outbound_timestamps
            else None
        )

        outbound_findings.append({
            "source": source_ip,
            "port": destination_port,
            "attempts": attempts,
            "destination_count": destination_count,
            "destinations": activity[
                "destination_counts"
            ],
            "duration": duration,
            "first_seen": outbound_first_seen,
            "last_seen": outbound_last_seen,
            "average_interval": average_interval,
            "median_interval": median_interval,
            "coefficient_of_variation": (
                coefficient_of_variation
            ),
            "score": evidence_score,
            "strength": strength,
            "reasons": reasons
        })


    if not outbound_findings:

        print(
            "\nNo strong correlated repeated "
            "outbound patterns detected."
        )

    else:

        outbound_findings.sort(
            key=lambda x: x["score"],
            reverse=True
        )

        print(
            f"\nFound {len(outbound_findings)} "
            f"correlated outbound pattern(s):"
        )

        for finding in outbound_findings[:10]:

            print("\n----------------------------------")

            print(
                f"Source: "
                f"{finding['source']}"
            )

            print(
                f"Destination port: "
                f"{finding['port']}"
            )

            print(
                f"Total TCP SYN attempts: "
                f"{finding['attempts']}"
            )

            print(
                f"External destinations contacted: "
                f"{finding['destination_count']}"
            )

            print(
                f"Observation duration: "
                f"{finding['duration']:.2f} seconds"
            )

            print(
                f"Average interval: "
                f"{finding['average_interval']:.2f} seconds"
            )

            print(
                f"Median interval: "
                f"{finding['median_interval']:.2f} seconds"
            )

            print(
                f"Timing variation score: "
                f"{finding['coefficient_of_variation']:.2f}"
            )

            print(
                f"Behavior score: "
                f"{finding['score']}/100"
            )

            print(
                f"Pattern confidence: "
                f"{finding['strength']}"
            )

            print("Top destinations:")

            for destination, count in (
                finding["destinations"].most_common(5)
            ):

                print(
                    f"  {destination}: "
                    f"{count} attempts"
                )

            print("Indicators:")

            for reason in finding["reasons"]:

                print(
                    f"  [!] {reason}"
                )

            print(
                "Assessment: CORRELATED REPEATED "
                "OUTBOUND ACTIVITY"
            )

            print(
                "Note: This is behavioral evidence only "
                "and does not by itself prove malware."
            )


    if findings:

        findings.sort(
            key=lambda x: x["score"],
            reverse=True
        )

        print(
            f"\nFound {len(findings)} "
            f"flow(s) worth reviewing:"
        )

        for finding in findings[:20]:

            print("\n----------------------------------")

            print(
                f"{finding['ip1']}:"
                f"{finding['port1']} <-> "
                f"{finding['ip2']}:"
                f"{finding['port2']}"
            )

            print(
                f"Protocol: "
                f"{finding['transport']}"
            )

            print(
                f"Risk Score: "
                f"{finding['score']}/100"
            )

            print(
                f"Assessment: "
                f"{finding['assessment']}"
            )

            print(
                f"Packets: "
                f"{finding['packets']}"
            )

            print(
                f"Bytes: "
                f"{finding['bytes'] / 1_000_000:.2f} MB"
            )

            print(
                f"Duration: "
                f"{finding['duration']:.2f} seconds"
            )

            print("Indicators:")

            for reason in finding["reasons"]:
                print(
                    f"  [!] {reason}"
                )

    else:

        print(
            "\nNo significant behavioral "
            "anomalies were detected."
        )


    # ==========================================================
    # HOST INVESTIGATION SUMMARY
    # ==========================================================

    host_summaries = []

    for host_ip, data in host_activity.items():
        host_categories = []
        host_risk_score = 0

        scans_started = [
            scan for scan in scan_findings
            if scan["source"] == host_ip
        ]

        scans_received = [
            scan for scan in scan_findings
            if scan["destination"] == host_ip
        ]

        outbound_from_host = [
            finding for finding in outbound_findings
            if finding["source"] == host_ip
        ]

        related_flow_findings = [
            finding for finding in findings
            if finding["ip1"] == host_ip or finding["ip2"] == host_ip
        ]

        if scans_started:
            host_categories.append("PORT SCAN SOURCE")
            strongest_host_scan = max(
                scans_started,
                key=lambda x: x["service_ports"]
            )

            if strongest_host_scan["strength"] == "STRONG":
                if strongest_host_scan["service_ports"] >= 500:
                    host_risk_score += 60
                else:
                    host_risk_score += 50
            else:
                host_risk_score += 50

        if scans_received:
            host_categories.append("PORT SCAN TARGET")

        if outbound_from_host:
            host_categories.append(
                "CORRELATED REPEATED OUTBOUND ACTIVITY"
            )

            strongest_host_outbound = max(
                outbound_from_host,
                key=lambda x: x["score"]
            )

            if strongest_host_outbound["score"] >= 70:
                host_risk_score += 60
            elif strongest_host_outbound["score"] >= 50:
                host_risk_score += 45
            else:
                host_risk_score += 30

        if related_flow_findings:
            host_categories.append("NETWORK FLOW FINDINGS")

        host_risk_score = min(host_risk_score, 100)

        if host_risk_score >= 75:
            host_assessment = "HIGH RISK"
        elif host_risk_score >= 50:
            host_assessment = "SUSPICIOUS"
        elif host_risk_score >= 25:
            host_assessment = "REVIEW RECOMMENDED"
        else:
            host_assessment = "LIKELY NORMAL"

        top_destinations = [
            {"ip": ip, "packets": count}
            for ip, count in data["destination_ips"].most_common(10)
        ]

        top_destination_ports = [
            {"port": port, "packets": count}
            for port, count in data["destination_ports"].most_common(10)
        ]

        top_dns_queries = [
            {"domain": domain, "queries": count}
            for domain, count in data["dns_queries"].most_common(10)
        ]

        host_summaries.append({
            "ip": host_ip,
            "private": is_private_ip(host_ip),
            "risk_score": host_risk_score,
            "assessment": host_assessment,
            "threat_categories": host_categories,
            "packets_sent": data["packets_sent"],
            "packets_received": data["packets_received"],
            "bytes_sent": data["bytes_sent"],
            "bytes_received": data["bytes_received"],
            "tcp_syn_attempts": data["tcp_syn_attempts"],
            "dns_queries": sum(data["dns_queries"].values()),
            "unique_dns_domains": len(data["dns_queries"]),
            "top_destinations": top_destinations,
            "top_destination_ports": top_destination_ports,
            "top_dns_queries": top_dns_queries,
            "protocols": dict(data["protocols"]),
            "port_scans_started": len(scans_started),
            "port_scans_received": len(scans_received),
            "outbound_findings": len(outbound_from_host),
            "related_flow_findings": len(related_flow_findings)
        })

    host_summaries.sort(
        key=lambda x: (
            x["risk_score"],
            x["packets_sent"] + x["packets_received"]
        ),
        reverse=True
    )

    suspicious_hosts = [
        host for host in host_summaries
        if host["risk_score"] > 0
    ]

    normal_hosts = [
        host for host in host_summaries
        if host["risk_score"] == 0
    ]

    active_normal_hosts = normal_hosts[:3]

    print("\nHost Investigation Summary:")
    print("===========================")
    print(f"Hosts observed: {len(host_summaries)}")
    print(f"Suspicious hosts: {len(suspicious_hosts)}")

    hosts_to_display = suspicious_hosts + active_normal_hosts

    if not hosts_to_display:
        print("\nNo host activity available for display.")

    for host in hosts_to_display:
        print("\n----------------------------------")
        print(f"Host: {host['ip']}")
        print(
            f"Host Risk: {host['risk_score']}/100 "
            f"({host['assessment']})"
        )
        print(f"Packets sent: {host['packets_sent']}")
        print(f"Packets received: {host['packets_received']}")
        print(f"TCP SYN attempts: {host['tcp_syn_attempts']}")
        print(f"DNS queries: {host['dns_queries']}")

        if host["threat_categories"]:
            print(
                "Threat categories: "
                + ", ".join(host["threat_categories"])
            )
        else:
            print("Threat categories: None detected")

    hidden_normal_count = max(
        len(normal_hosts) - len(active_normal_hosts),
        0
    )

    if hidden_normal_count > 0:
        print(
            f"\n{hidden_normal_count} additional likely-normal host(s) "
            "are available in the full report data."
        )

    # ==========================================================
    # OVERALL THREAT SUMMARY
    # ==========================================================

    print("\n==========================================")
    print("           OVERALL THREAT SUMMARY")
    print("==========================================")

    overall_score = 0
    threat_categories = []


    if scan_findings:

        strongest_scan = scan_findings[0]

        if strongest_scan["strength"] == "STRONG":

            if strongest_scan["service_ports"] >= 500:
                overall_score += 60

            else:
                overall_score += 50

        else:
            overall_score += 50

        threat_categories.append(
            "PORT SCAN"
        )


    if outbound_findings:

        strongest_outbound = (
            outbound_findings[0]
        )

        if strongest_outbound["score"] >= 70:
            overall_score += 60

        elif strongest_outbound["score"] >= 50:
            overall_score += 45

        else:
            overall_score += 30

        threat_categories.append(
            "CORRELATED REPEATED OUTBOUND ACTIVITY"
        )


    if dns_findings:

        strongest_dns = dns_findings[0]

        if strongest_dns["score"] >= 70:
            overall_score += 50

        elif strongest_dns["score"] >= 50:
            overall_score += 35

        else:
            overall_score += 25

        threat_categories.append(
            "SUSPICIOUS DNS BEHAVIOR"
        )


    if findings:

        highest_behavior_score = max(
            finding["score"]
            for finding in findings
        )

        overall_score += min(
            highest_behavior_score,
            30
        )

        if highest_behavior_score >= 50:

            threat_categories.append(
                "HIGH-RISK NETWORK BEHAVIOR"
            )

        elif highest_behavior_score >= 25:

            threat_categories.append(
                "SUSPICIOUS NETWORK BEHAVIOR"
            )


    overall_score = min(
        overall_score,
        100
    )


    if overall_score >= 75:
        overall_assessment = "HIGH RISK"

    elif overall_score >= 50:
        overall_assessment = "SUSPICIOUS"

    elif overall_score >= 25:
        overall_assessment = "REVIEW RECOMMENDED"

    else:
        overall_assessment = "LIKELY NORMAL"


    print(
        f"\nOverall Risk Score: "
        f"{overall_score}/100"
    )

    print(
        f"Overall Assessment: "
        f"{overall_assessment}"
    )

    print("\nThreat Categories:")

    if threat_categories:

        for category in threat_categories:
            print(
                f"  [!] {category}"
            )

    else:
        print(
            "  None detected"
        )


    print("\nAutomated Explanation:")

    explanation_lines = []

    if scan_findings:

        strongest_scan = scan_findings[0]

        explanation_lines.append(
            f"The analyzer observed "
            f"{strongest_scan['service_ports']} "
            f"distinct service/registered destination ports "
            f"receiving TCP SYN connection attempts from "
            f"{strongest_scan['source']} against "
            f"{strongest_scan['destination']}."
        )

        explanation_lines.append(
            f"Scan confidence was "
            f"{strongest_scan['strength']}."
        )

        explanation_lines.append(
            "This pattern is consistent with "
            "port-scanning reconnaissance."
        )


    if outbound_findings:

        strongest_outbound = outbound_findings[0]

        explanation_lines.append(
            f"The analyzer observed "
            f"{strongest_outbound['attempts']} "
            f"outbound TCP connection attempts from "
            f"{strongest_outbound['source']} using "
            f"destination port "
            f"{strongest_outbound['port']}."
        )

        explanation_lines.append(
            f"The same destination port was used across "
            f"{strongest_outbound['destination_count']} "
            f"external destination IP addresses."
        )

        explanation_lines.append(
            f"Average connection interval was "
            f"{strongest_outbound['average_interval']:.2f} "
            f"seconds, with a timing variation score of "
            f"{strongest_outbound['coefficient_of_variation']:.2f}."
        )

        explanation_lines.append(
            "Multiple behavioral indicators were combined "
            "before this activity was flagged."
        )

        explanation_lines.append(
            "This pattern warrants investigation but does "
            "not by itself prove malware."
        )


    if dns_findings:

        strongest_dns = dns_findings[0]

        explanation_lines.append(
            f"DNS analysis observed "
            f"{strongest_dns['total_queries']} queries "
            f"covering {strongest_dns['unique_domains']} "
            f"unique domain names."
        )

        explanation_lines.append(
            f"Unique domains represented "
            f"{strongest_dns['unique_ratio'] * 100:.2f}% "
            f"of total DNS queries."
        )

        if strongest_dns["top_domain"] is not None:

            explanation_lines.append(
                f"The most queried domain accounted for "
                f"{strongest_dns['top_domain_ratio'] * 100:.2f}% "
                f"of all DNS queries."
            )

        explanation_lines.append(
            f"DNS behavior score was "
            f"{strongest_dns['score']}/100."
        )

        explanation_lines.append(
            "Unusual DNS concentration or volume can be "
            "associated with automated activity, but DNS "
            "evidence should be correlated with other "
            "network behavior."
        )


    if not explanation_lines:

        if findings:

            explanation_lines.append(
                "No strong TCP SYN port scan, correlated "
                "repeated outbound pattern, or suspicious "
                "DNS behavior was detected."
            )

            explanation_lines.append(
                "Some individual flows showed behavioral "
                "characteristics worth reviewing."
            )

        else:

            explanation_lines.append(
                "No strong TCP SYN port-scan pattern, "
                "correlated repeated outbound pattern, "
                "suspicious DNS behavior, or significant "
                "network anomaly was detected."
            )


    for line in explanation_lines:
        print(f"  {line}")


    # ==========================================================
    # STRUCTURED FINDING EVIDENCE
    # ==========================================================

    def timestamp_to_iso(timestamp):
        if timestamp is None:
            return None

        try:
            return datetime.fromtimestamp(
                timestamp,
                tz=timezone.utc
            ).isoformat(timespec="milliseconds")
        except Exception:
            return None


    def risk_assessment(score):
        if score >= 75:
            return "HIGH RISK"
        if score >= 50:
            return "SUSPICIOUS"
        if score >= 25:
            return "REVIEW RECOMMENDED"
        return "LIKELY NORMAL"


    def finalize_packet_evidence(
        samples,
        relevance,
        limit=30
    ):
        finalized = []

        for sample in samples[:limit]:
            item = dict(sample)
            timestamp = item.get(
                "timestamp_epoch"
            )

            item["timestamp_utc"] = timestamp_to_iso(
                timestamp
            )

            if (
                timestamp is not None
                and capture_first_seen is not None
            ):
                item["offset_seconds"] = round(
                    timestamp - capture_first_seen,
                    3
                )
            else:
                item["offset_seconds"] = None

            item["relevance"] = relevance

            finalized.append(item)

        return finalized


    structured_findings = []

    # Port scan evidence
    for number, scan in enumerate(
        scan_findings,
        start=1
    ):
        if scan["strength"] == "STRONG":
            if scan["service_ports"] >= 500:
                finding_score = 60
            else:
                finding_score = 50
        else:
            finding_score = 50

        indicators = [
            (
                f"{scan['service_ports']} distinct service/registered "
                "destination ports received initial TCP SYN attempts"
            ),
            (
                f"{scan['attempts']} TCP SYN connection attempts were "
                "observed"
            ),
            (
                f"Service-port contact rate was "
                f"{scan['ports_per_second']:.2f} ports/sec"
            ),
            f"Detector confidence was {scan['strength']}"
        ]

        structured_findings.append({
            "finding_id": f"SCAN-{number:03d}",
            "type": "PORT SCAN",
            "title": "Potential TCP SYN Port Scan",
            "risk_score": finding_score,
            "assessment": risk_assessment(finding_score),
            "confidence": scan["strength"],
            "source": scan["source"],
            "target": scan["destination"],
            "protocol": "TCP",
            "destination_port": None,
            "related_hosts": [
                {
                    "ip": scan["source"],
                    "role": "SOURCE"
                },
                {
                    "ip": scan["destination"],
                    "role": "TARGET"
                }
            ],
            "timing": {
                "first_seen_epoch": scan["first_seen"],
                "last_seen_epoch": scan["last_seen"],
                "first_seen_utc": timestamp_to_iso(
                    scan["first_seen"]
                ),
                "last_seen_utc": timestamp_to_iso(
                    scan["last_seen"]
                ),
                "duration_seconds": round(
                    scan["duration"],
                    2
                )
            },
            "evidence": [
                {
                    "name": "TCP SYN attempts",
                    "value": scan["attempts"]
                },
                {
                    "name": "Unique destination ports",
                    "value": scan["unique_ports"]
                },
                {
                    "name": "Service/registered ports",
                    "value": scan["service_ports"]
                },
                {
                    "name": "Service ports per second",
                    "value": round(
                        scan["ports_per_second"],
                        2
                    )
                }
            ],
            "indicators": indicators,
            "details": {
                "ports_contacted": scan["ports"][:100]
            },
            "packet_evidence": finalize_packet_evidence(
                scan_packet_samples.get(
                    (
                        scan["source"],
                        scan["destination"]
                    ),
                    []
                ),
                (
                    "Representative initial TCP SYN packet "
                    "associated with the detected scan pattern"
                )
            ),
            "summary": (
                f"{scan['source']} contacted "
                f"{scan['service_ports']} service/registered ports on "
                f"{scan['destination']} using initial TCP SYN attempts."
            ),
            "defensive_note": (
                "This pattern is consistent with scanning behavior, but "
                "the finding alone does not prove compromise."
            )
        })

    # Correlated repeated outbound evidence
    for number, finding in enumerate(
        outbound_findings,
        start=1
    ):
        top_destinations = [
            {
                "ip": destination,
                "attempts": count
            }
            for destination, count in finding[
                "destinations"
            ].most_common(10)
        ]

        related_hosts = [
            {
                "ip": finding["source"],
                "role": "SOURCE"
            }
        ]

        related_hosts.extend(
            {
                "ip": item["ip"],
                "role": "DESTINATION"
            }
            for item in top_destinations[:5]
        )

        structured_findings.append({
            "finding_id": f"OUTBOUND-{number:03d}",
            "type": "CORRELATED REPEATED OUTBOUND ACTIVITY",
            "title": "Correlated Repeated Outbound Activity",
            "risk_score": finding["score"],
            "assessment": risk_assessment(
                finding["score"]
            ),
            "confidence": finding["strength"],
            "source": finding["source"],
            "target": None,
            "protocol": "TCP",
            "destination_port": finding["port"],
            "related_hosts": related_hosts,
            "timing": {
                "first_seen_epoch": finding["first_seen"],
                "last_seen_epoch": finding["last_seen"],
                "first_seen_utc": timestamp_to_iso(
                    finding["first_seen"]
                ),
                "last_seen_utc": timestamp_to_iso(
                    finding["last_seen"]
                ),
                "duration_seconds": round(
                    finding["duration"],
                    2
                )
            },
            "evidence": [
                {
                    "name": "TCP SYN attempts",
                    "value": finding["attempts"]
                },
                {
                    "name": "External destinations",
                    "value": finding["destination_count"]
                },
                {
                    "name": "Destination port",
                    "value": finding["port"]
                },
                {
                    "name": "Average interval seconds",
                    "value": round(
                        finding["average_interval"],
                        2
                    )
                },
                {
                    "name": "Timing variation score",
                    "value": round(
                        finding["coefficient_of_variation"],
                        2
                    )
                }
            ],
            "indicators": list(finding["reasons"]),
            "details": {
                "top_destinations": top_destinations
            },
            "packet_evidence": finalize_packet_evidence(
                outbound_packet_samples.get(
                    (
                        finding["source"],
                        finding["port"]
                    ),
                    []
                ),
                (
                    "Representative initial TCP SYN packet "
                    "associated with the repeated outbound pattern"
                )
            ),
            "summary": (
                f"{finding['source']} made {finding['attempts']} initial "
                f"TCP connection attempts to destination port "
                f"{finding['port']} across "
                f"{finding['destination_count']} external IP addresses."
            ),
            "defensive_note": (
                "Repeated outbound behavior can have legitimate or "
                "automated causes and should be correlated with other "
                "network evidence."
            )
        })

    # Suspicious DNS evidence. Keep this capture-level unless a host can be
    # supported directly by the observed DNS query counts.
    for number, finding in enumerate(
        dns_findings,
        start=1
    ):
        dns_source_counts = []

        for host_ip, host_data in host_activity.items():
            host_dns_total = sum(
                host_data["dns_queries"].values()
            )

            if host_dns_total > 0:
                dns_source_counts.append(
                    (host_ip, host_dns_total)
                )

        dns_source_counts.sort(
            key=lambda item: item[1],
            reverse=True
        )

        top_dns_sources = [
            {
                "ip": host_ip,
                "queries": query_count
            }
            for host_ip, query_count in dns_source_counts[:10]
        ]

        related_hosts = [
            {
                "ip": item["ip"],
                "role": "DNS SOURCE"
            }
            for item in top_dns_sources[:5]
        ]

        dns_first_seen = (
            min(dns_query_timestamps)
            if dns_query_timestamps
            else None
        )

        dns_last_seen = (
            max(dns_query_timestamps)
            if dns_query_timestamps
            else None
        )

        dns_duration = (
            dns_last_seen - dns_first_seen
            if dns_first_seen is not None
            and dns_last_seen is not None
            else 0
        )

        preferred_dns_samples = [
            sample
            for sample in dns_packet_samples
            if (
                finding["top_domain"] is not None
                and sample.get("dns_query")
                == finding["top_domain"]
            )
        ]

        other_dns_samples = [
            sample
            for sample in dns_packet_samples
            if sample not in preferred_dns_samples
        ]

        selected_dns_samples = (
            preferred_dns_samples
            + other_dns_samples
        )[:30]

        structured_findings.append({
            "finding_id": f"DNS-{number:03d}",
            "type": "SUSPICIOUS DNS BEHAVIOR",
            "title": "Suspicious DNS Behavior",
            "risk_score": finding["score"],
            "assessment": risk_assessment(
                finding["score"]
            ),
            "confidence": None,
            "source": None,
            "target": None,
            "protocol": "DNS",
            "destination_port": 53,
            "related_hosts": related_hosts,
            "timing": {
                "first_seen_epoch": dns_first_seen,
                "last_seen_epoch": dns_last_seen,
                "first_seen_utc": timestamp_to_iso(
                    dns_first_seen
                ),
                "last_seen_utc": timestamp_to_iso(
                    dns_last_seen
                ),
                "duration_seconds": round(
                    dns_duration,
                    2
                )
            },
            "evidence": [
                {
                    "name": "Total DNS queries",
                    "value": finding["total_queries"]
                },
                {
                    "name": "Unique domains",
                    "value": finding["unique_domains"]
                },
                {
                    "name": "Unique-domain ratio percent",
                    "value": round(
                        finding["unique_ratio"] * 100,
                        2
                    )
                },
                {
                    "name": "Top-domain concentration percent",
                    "value": round(
                        finding["top_domain_ratio"] * 100,
                        2
                    )
                },
                {
                    "name": "Average query-name length",
                    "value": round(
                        finding["average_length"],
                        2
                    )
                }
            ],
            "indicators": list(finding["reasons"]),
            "details": {
                "top_domain": finding["top_domain"],
                "top_domain_queries": finding[
                    "top_domain_count"
                ],
                "long_dns_names": finding["long_queries"],
                "very_long_dns_names": finding[
                    "very_long_queries"
                ],
                "top_dns_sources": top_dns_sources
            },
            "packet_evidence": finalize_packet_evidence(
                selected_dns_samples,
                (
                    "Representative DNS query packet associated "
                    "with the capture-level DNS behavior finding"
                )
            ),
            "summary": (
                f"The capture contained {finding['total_queries']} DNS "
                f"queries across {finding['unique_domains']} unique "
                "domains with a DNS behavior score of "
                f"{finding['score']}/100."
            ),
            "defensive_note": (
                "DNS evidence is capture-level unless host attribution is "
                "directly supported by observed query counts."
            )
        })

    # Supporting generic flow evidence. This uses the existing flow findings
    # without changing the detector or its thresholds.
    for number, finding in enumerate(
        findings[:20],
        start=1
    ):
        finding_endpoint_1 = (
            finding["ip1"],
            finding["port1"]
        )
        finding_endpoint_2 = (
            finding["ip2"],
            finding["port2"]
        )

        if finding_endpoint_1 < finding_endpoint_2:
            finding_flow_id = (
                finding_endpoint_1,
                finding_endpoint_2,
                finding["transport"]
            )
        else:
            finding_flow_id = (
                finding_endpoint_2,
                finding_endpoint_1,
                finding["transport"]
            )

        structured_findings.append({
            "finding_id": f"FLOW-{number:03d}",
            "type": "NETWORK FLOW FINDING",
            "title": "Network Flow Behavior Finding",
            "risk_score": finding["score"],
            "assessment": risk_assessment(
                finding["score"]
            ),
            "confidence": None,
            "source": finding["ip1"],
            "target": finding["ip2"],
            "protocol": finding["transport"],
            "destination_port": None,
            "related_hosts": [
                {
                    "ip": finding["ip1"],
                    "role": "ENDPOINT"
                },
                {
                    "ip": finding["ip2"],
                    "role": "ENDPOINT"
                }
            ],
            "timing": {
                "first_seen_epoch": finding["first_seen"],
                "last_seen_epoch": finding["last_seen"],
                "first_seen_utc": timestamp_to_iso(
                    finding["first_seen"]
                ),
                "last_seen_utc": timestamp_to_iso(
                    finding["last_seen"]
                ),
                "duration_seconds": round(
                    finding["duration"],
                    2
                )
            },
            "evidence": [
                {
                    "name": "Packets",
                    "value": finding["packets"]
                },
                {
                    "name": "Bytes",
                    "value": finding["bytes"]
                },
                {
                    "name": "Original flow assessment",
                    "value": finding["assessment"]
                }
            ],
            "indicators": list(finding["reasons"]),
            "details": {
                "endpoint_1": (
                    f"{finding['ip1']}:{finding['port1']}"
                ),
                "endpoint_2": (
                    f"{finding['ip2']}:{finding['port2']}"
                )
            },
            "packet_evidence": finalize_packet_evidence(
                flow_packet_samples.get(
                    finding_flow_id,
                    []
                ),
                (
                    "Representative packet metadata associated "
                    "with the network flow finding"
                ),
                limit=20
            ),
            "summary": (
                f"{finding['transport']} flow between "
                f"{finding['ip1']}:{finding['port1']} and "
                f"{finding['ip2']}:{finding['port2']} produced a "
                f"behavior score of {finding['score']}/100."
            ),
            "defensive_note": (
                "Generic flow findings are supporting behavioral evidence "
                "and should be interpreted with the higher-confidence "
                "detectors when available."
            )
        })

    structured_findings.sort(
        key=lambda finding: (
            finding["risk_score"],
            finding["finding_id"]
        ),
        reverse=True
    )

    finding_type_counts = Counter(
        finding["type"]
        for finding in structured_findings
    )

    finding_investigation = {
        "total_findings": len(structured_findings),
        "review_priority_findings": sum(
            1
            for finding in structured_findings
            if finding["risk_score"] >= 25
        ),
        "representative_packet_samples": sum(
            len(
                finding.get(
                    "packet_evidence",
                    []
                )
            )
            for finding in structured_findings
        ),
        "type_counts": dict(finding_type_counts),
        "findings": structured_findings
    }

    capture_duration = (
        capture_last_seen - capture_first_seen
        if capture_first_seen is not None
        and capture_last_seen is not None
        else 0
    )

    capture_timing = {
        "first_seen_epoch": capture_first_seen,
        "last_seen_epoch": capture_last_seen,
        "first_seen_utc": timestamp_to_iso(
            capture_first_seen
        ),
        "last_seen_utc": timestamp_to_iso(
            capture_last_seen
        ),
        "duration_seconds": round(
            capture_duration,
            2
        )
    }

    # ==========================================================
    # VISUAL ANALYSIS / TIMELINE BACKEND
    # ==========================================================

    timeline_points = []
    timeline_finding_markers = []

    if (
        capture_first_seen is not None
        and capture_last_seen is not None
    ):
        effective_duration = max(
            capture_last_seen - capture_first_seen,
            0
        )

        if effective_duration <= 0:
            bucket_count = 1
            bucket_width = 1.0
        elif effective_duration < 80:
            bucket_count = max(
                1,
                int(effective_duration) + 1
            )
            bucket_width = max(
                effective_duration / bucket_count,
                1.0
            )
        else:
            bucket_count = 80
            bucket_width = (
                effective_duration / bucket_count
            )

        bucket_data = [
            {
                "packets": 0,
                "bytes": 0,
                "dns_queries": 0,
                "tcp_syn_attempts": 0
            }
            for _ in range(bucket_count)
        ]

        def timeline_bucket_index(epoch_second):
            offset = max(
                0.0,
                float(epoch_second) - capture_first_seen
            )

            if bucket_count <= 1:
                return 0

            index = int(
                offset / bucket_width
            )

            return min(
                max(index, 0),
                bucket_count - 1
            )

        for epoch_second, count in timeline_packet_counts.items():
            index = timeline_bucket_index(
                epoch_second
            )
            bucket_data[index]["packets"] += count

        for epoch_second, count in timeline_byte_counts.items():
            index = timeline_bucket_index(
                epoch_second
            )
            bucket_data[index]["bytes"] += count

        for epoch_second, count in timeline_dns_counts.items():
            index = timeline_bucket_index(
                epoch_second
            )
            bucket_data[index]["dns_queries"] += count

        for epoch_second, count in timeline_syn_counts.items():
            index = timeline_bucket_index(
                epoch_second
            )
            bucket_data[index]["tcp_syn_attempts"] += count

        for index, data in enumerate(bucket_data):
            start_offset = index * bucket_width

            if index == bucket_count - 1:
                end_offset = effective_duration
            else:
                end_offset = (
                    (index + 1) * bucket_width
                )

            timeline_points.append({
                "bucket": index + 1,
                "start_offset_seconds": round(
                    start_offset,
                    2
                ),
                "end_offset_seconds": round(
                    end_offset,
                    2
                ),
                "packets": data["packets"],
                "bytes": data["bytes"],
                "dns_queries": data["dns_queries"],
                "tcp_syn_attempts": data[
                    "tcp_syn_attempts"
                ]
            })

        for finding in structured_findings:
            first_seen = finding.get(
                "timing",
                {}
            ).get(
                "first_seen_epoch"
            )

            if first_seen is None:
                continue

            offset = max(
                0.0,
                first_seen - capture_first_seen
            )

            timeline_finding_markers.append({
                "finding_id": finding[
                    "finding_id"
                ],
                "type": finding["type"],
                "risk_score": finding[
                    "risk_score"
                ],
                "assessment": finding[
                    "assessment"
                ],
                "offset_seconds": round(
                    offset,
                    2
                )
            })

    visual_analysis = {
        "capture_timing": capture_timing,
        "bucket_count": len(timeline_points),
        "points": timeline_points,
        "finding_markers": timeline_finding_markers,
        "top_destination_ports": [
            {
                "port": port,
                "packets": count
            }
            for port, count
            in global_destination_ports.most_common(10)
        ],
        "max_packets_in_bucket": max(
            (
                point["packets"]
                for point in timeline_points
            ),
            default=0
        ),
        "max_dns_queries_in_bucket": max(
            (
                point["dns_queries"]
                for point in timeline_points
            ),
            default=0
        )
    }

    # ==========================================================
    # NETWORK RELATIONSHIP MAP BACKEND
    # ==========================================================

    host_lookup = {
        host["ip"]: host
        for host in host_summaries
    }

    suspicious_host_ips = {
        host["ip"]
        for host in host_summaries
        if host["risk_score"] > 0
    }

    active_hosts_sorted = sorted(
        host_summaries,
        key=lambda host: (
            host["packets_sent"]
            + host["packets_received"]
        ),
        reverse=True
    )

    network_map_host_ips = []

    for host in host_summaries:
        if host["ip"] in suspicious_host_ips:
            network_map_host_ips.append(
                host["ip"]
            )

    for host in active_hosts_sorted:
        if (
            host["ip"]
            not in network_map_host_ips
        ):
            network_map_host_ips.append(
                host["ip"]
            )

        if len(network_map_host_ips) >= 20:
            break

    network_map_host_set = set(
        network_map_host_ips
    )

    network_map_nodes = []

    for host_ip in network_map_host_ips:
        host = host_lookup.get(
            host_ip,
            {}
        )

        network_map_nodes.append({
            "ip": host_ip,
            "risk_score": host.get(
                "risk_score",
                0
            ),
            "assessment": host.get(
                "assessment",
                "LIKELY NORMAL"
            ),
            "private": host.get(
                "private",
                False
            ),
            "packets": (
                host.get(
                    "packets_sent",
                    0
                )
                + host.get(
                    "packets_received",
                    0
                )
            ),
            "threat_categories": host.get(
                "threat_categories",
                []
            )
        })

    candidate_edges = []

    for (
        endpoint_1,
        endpoint_2
    ), packet_total in host_pair_packets.items():
        if (
            endpoint_1 not in network_map_host_set
            or endpoint_2 not in network_map_host_set
        ):
            continue

        candidate_edges.append({
            "source": endpoint_1,
            "target": endpoint_2,
            "packets": packet_total,
            "bytes": host_pair_bytes.get(
                (
                    endpoint_1,
                    endpoint_2
                ),
                0
            )
        })

    candidate_edges.sort(
        key=lambda edge: edge["packets"],
        reverse=True
    )

    network_map_edges = (
        candidate_edges[:60]
    )

    network_map = {
        "nodes": network_map_nodes,
        "edges": network_map_edges,
        "node_count": len(
            network_map_nodes
        ),
        "edge_count": len(
            network_map_edges
        ),
        "limited_to_top_hosts": (
            len(host_summaries)
            > len(network_map_nodes)
        )
    }

    # ==========================================================
    # THREAT HUNT BACKEND
    # ==========================================================

    finding_lookup = {
        finding["finding_id"].upper(): finding
        for finding in structured_findings
    }

    related_finding_ids_by_host = defaultdict(list)

    for finding in structured_findings:
        finding_id = finding["finding_id"]

        related_ips = set()

        if finding.get("source"):
            related_ips.add(
                finding["source"]
            )

        if finding.get("target"):
            related_ips.add(
                finding["target"]
            )

        for related_host in finding.get(
            "related_hosts",
            []
        ):
            if related_host.get("ip"):
                related_ips.add(
                    related_host["ip"]
                )

        for host_ip in related_ips:
            related_finding_ids_by_host[
                host_ip
            ].append(finding_id)

    relationship_records_by_host = defaultdict(list)

    for (
        endpoint_1,
        endpoint_2
    ), relationship_packets in host_pair_packets.items():
        relationship = {
            "endpoint_1": endpoint_1,
            "endpoint_2": endpoint_2,
            "packets": relationship_packets,
            "bytes": host_pair_bytes.get(
                (
                    endpoint_1,
                    endpoint_2
                ),
                0
            )
        }

        relationship_records_by_host[
            endpoint_1
        ].append(relationship)

        if endpoint_2 != endpoint_1:
            relationship_records_by_host[
                endpoint_2
            ].append(relationship)

    for host_ip in relationship_records_by_host:
        relationship_records_by_host[
            host_ip
        ].sort(
            key=lambda relationship: relationship.get(
                "packets",
                0
            ),
            reverse=True
        )

    host_summary_lookup = {
        host["ip"]: host
        for host in host_summaries
    }

    threat_hunt_hosts = {}

    for host_ip, data in host_activity.items():
        summary = host_summary_lookup.get(
            host_ip,
            {}
        )

        threat_hunt_hosts[host_ip] = {
            "ip": host_ip,
            "private": is_private_ip(
                host_ip
            ),
            "risk_score": summary.get(
                "risk_score",
                0
            ),
            "assessment": summary.get(
                "assessment",
                "LIKELY NORMAL"
            ),
            "threat_categories": summary.get(
                "threat_categories",
                []
            ),
            "packets_sent": data[
                "packets_sent"
            ],
            "packets_received": data[
                "packets_received"
            ],
            "bytes_sent": data[
                "bytes_sent"
            ],
            "bytes_received": data[
                "bytes_received"
            ],
            "tcp_syn_attempts": data[
                "tcp_syn_attempts"
            ],
            "dns_queries": sum(
                data["dns_queries"].values()
            ),
            "unique_dns_domains": len(
                data["dns_queries"]
            ),
            "top_destinations": [
                {
                    "ip": destination_ip,
                    "packets": count
                }
                for destination_ip, count
                in data["destination_ips"].most_common(25)
            ],
            "top_destination_ports": [
                {
                    "port": port,
                    "packets": count
                }
                for port, count
                in data["destination_ports"].most_common(25)
            ],
            "top_dns_queries": [
                {
                    "domain": domain,
                    "queries": count
                }
                for domain, count
                in data["dns_queries"].most_common(25)
            ],
            "protocols": dict(
                data["protocols"]
            ),
            "related_finding_ids": sorted(
                set(
                    related_finding_ids_by_host.get(
                        host_ip,
                        []
                    )
                )
            ),
            "relationships": relationship_records_by_host.get(
                host_ip,
                []
            )[:25]
        }

    domain_source_counts = defaultdict(Counter)

    for host_ip, data in host_activity.items():
        for domain, count in data[
            "dns_queries"
        ].items():
            domain_source_counts[
                domain.lower()
            ][host_ip] += count

    threat_hunt_domains = {}

    for domain, count in dns_query_counts.items():
        domain_key = domain.lower()

        threat_hunt_domains[domain_key] = {
            "domain": domain,
            "queries": count,
            "top_source_hosts": [
                {
                    "ip": host_ip,
                    "queries": source_count
                }
                for host_ip, source_count
                in domain_source_counts[
                    domain_key
                ].most_common(15)
            ]
        }

    port_source_counts = defaultdict(Counter)

    for host_ip, data in host_activity.items():
        for port, count in data[
            "destination_ports"
        ].items():
            port_source_counts[
                port
            ][host_ip] += count

    threat_hunt_ports = {}

    for port, count in global_destination_ports.items():
        threat_hunt_ports[
            str(port)
        ] = {
            "port": port,
            "packets": count,
            "source_host_count": len(
                port_source_counts[
                    port
                ]
            ),
            "top_source_hosts": [
                {
                    "ip": host_ip,
                    "packets": source_count
                }
                for host_ip, source_count
                in port_source_counts[
                    port
                ].most_common(15)
            ]
        }

    protocol_host_counts = defaultdict(Counter)

    for host_ip, data in host_activity.items():
        for protocol_name, count in data[
            "protocols"
        ].items():
            protocol_host_counts[
                str(protocol_name).upper()
            ][host_ip] += count

    threat_hunt_protocols = {}

    for protocol_name, count in protocols.items():
        protocol_key = str(
            protocol_name
        ).upper()

        threat_hunt_protocols[
            protocol_key
        ] = {
            "protocol": protocol_name,
            "packets": count,
            "top_hosts": [
                {
                    "ip": host_ip,
                    "packets": host_count
                }
                for host_ip, host_count
                in protocol_host_counts[
                    protocol_key
                ].most_common(15)
            ]
        }

    threat_hunt_findings = {}

    for finding_id, finding in finding_lookup.items():
        threat_hunt_findings[
            finding_id
        ] = {
            "finding_id": finding[
                "finding_id"
            ],
            "type": finding[
                "type"
            ],
            "title": finding[
                "title"
            ],
            "risk_score": finding[
                "risk_score"
            ],
            "assessment": finding[
                "assessment"
            ],
            "confidence": finding.get(
                "confidence"
            ),
            "source": finding.get(
                "source"
            ),
            "target": finding.get(
                "target"
            ),
            "protocol": finding.get(
                "protocol"
            ),
            "destination_port": finding.get(
                "destination_port"
            ),
            "related_hosts": finding.get(
                "related_hosts",
                []
            ),
            "timing": finding.get(
                "timing",
                {}
            ),
            "details": finding.get(
                "details",
                {}
            )
        }

    # Packet metadata is intentionally bounded. The hunt workspace reuses
    # evidence already collected by the analyzer instead of storing every
    # packet from large captures in memory.
    hunt_packet_catalog = []
    hunt_packet_seen = {}

    def add_hunt_packet(
        packet,
        finding_id=None
    ):
        packet_key = (
            packet.get("packet_number"),
            packet.get("source"),
            packet.get("destination"),
            packet.get("source_port"),
            packet.get("destination_port"),
            packet.get("dns_query")
        )

        existing = hunt_packet_seen.get(
            packet_key
        )

        if existing is not None:
            if (
                finding_id is not None
                and finding_id not in existing[
                    "finding_ids"
                ]
            ):
                existing[
                    "finding_ids"
                ].append(finding_id)
            return

        item = dict(packet)
        item["finding_ids"] = []

        if finding_id is not None:
            item["finding_ids"].append(
                finding_id
            )

        hunt_packet_catalog.append(item)
        hunt_packet_seen[packet_key] = item

    for packet in finalize_packet_evidence(
        dns_packet_samples,
        "Representative DNS packet retained for defensive threat hunting",
        limit=200
    ):
        add_hunt_packet(packet)

    for finding in structured_findings:
        for packet in finding.get(
            "packet_evidence",
            []
        ):
            add_hunt_packet(
                packet,
                finding["finding_id"]
            )

    threat_hunt_backend = {
        "supported_query_types": [
            "auto",
            "ip",
            "domain",
            "port",
            "protocol",
            "finding_id"
        ],
        "host_count": len(
            threat_hunt_hosts
        ),
        "domain_count": len(
            threat_hunt_domains
        ),
        "destination_port_count": len(
            threat_hunt_ports
        ),
        "protocol_count": len(
            threat_hunt_protocols
        ),
        "finding_count": len(
            threat_hunt_findings
        ),
        "packet_evidence_count": len(
            hunt_packet_catalog
        ),
        "packet_evidence_bounded": True,
        "hosts": threat_hunt_hosts,
        "domains": threat_hunt_domains,
        "destination_ports": threat_hunt_ports,
        "protocols": threat_hunt_protocols,
        "findings": threat_hunt_findings,
        "packet_evidence": hunt_packet_catalog
    }

    print("\nThreat Hunt Backend:")
    print("====================")
    print(
        f"Searchable hosts: "
        f"{threat_hunt_backend['host_count']}"
    )
    print(
        f"Searchable domains: "
        f"{threat_hunt_backend['domain_count']}"
    )
    print(
        f"Searchable destination ports: "
        f"{threat_hunt_backend['destination_port_count']}"
    )
    print(
        f"Searchable protocols: "
        f"{threat_hunt_backend['protocol_count']}"
    )
    print(
        f"Searchable findings: "
        f"{threat_hunt_backend['finding_count']}"
    )
    print(
        f"Representative hunt packet samples: "
        f"{threat_hunt_backend['packet_evidence_count']}"
    )

    print("\nFinding Investigation Backend:")
    print("==============================")
    print(
        f"Structured findings prepared: "
        f"{len(structured_findings)}"
    )
    print(
        f"Review-priority findings: "
        f"{finding_investigation['review_priority_findings']}"
    )
    print(
        f"Representative packet samples: "
        f"{finding_investigation['representative_packet_samples']}"
    )

    print("\nVisual Analysis Backend:")
    print("========================")
    print(
        f"Timeline buckets prepared: "
        f"{visual_analysis['bucket_count']}"
    )
    print(
        f"Finding markers prepared: "
        f"{len(visual_analysis['finding_markers'])}"
    )

    print("\nNetwork Relationship Map Backend:")
    print("=================================")
    print(
        f"Map nodes prepared: "
        f"{network_map['node_count']}"
    )
    print(
        f"Map edges prepared: "
        f"{network_map['edge_count']}"
    )


    # ==========================================================
    # REPORT EXPORT
    # ==========================================================

    report_data = {
        "source_capture": baseline,
        "analyzer": {
            "name": "AI PCAP Security Analyzer",
            "version": VERSION,
            "analysis_time": datetime.now().isoformat(
                timespec="seconds"
            ),
            "pcap_file": os.path.basename(pcap_file)
        },

        "summary": {
            "packets_analyzed": packet_count,
            "ipv4_packets": ipv4_packets,
            "ipv6_packets": ipv6_packets,
            "protocols": dict(protocols),
            "overall_risk_score": overall_score,
            "overall_assessment": overall_assessment,
            "threat_categories": threat_categories,
            "capture_timing": capture_timing
        },

        "dns": {
            "total_queries": total_dns_queries,
            "unique_domains": unique_dns_domains,
            "unique_domain_ratio_percent": round(
                unique_domain_ratio * 100,
                2
            ),
            "top_domains": [
                {
                    "domain": domain,
                    "queries": count
                }
                for domain, count in dns_query_counts.most_common(15)
            ],
            "behavior_score": dns_behavior_score,
            "suspicious": bool(dns_findings),
            "indicators": dns_reasons
        },

        "port_scans": [
            {
                "source": scan["source"],
                "target": scan["destination"],
                "service_ports": scan["service_ports"],
                "total_destination_ports": scan["unique_ports"],
                "tcp_syn_attempts": scan["attempts"],
                "duration_seconds": round(
                    scan["duration"],
                    2
                ),
                "service_ports_per_second": round(
                    scan["ports_per_second"],
                    2
                ),
                "confidence": scan["strength"]
            }
            for scan in scan_findings
        ],

        "correlated_outbound_activity": [
            {
                "source": finding["source"],
                "destination_port": finding["port"],
                "tcp_syn_attempts": finding["attempts"],
                "external_destinations": finding[
                    "destination_count"
                ],
                "duration_seconds": round(
                    finding["duration"],
                    2
                ),
                "average_interval_seconds": round(
                    finding["average_interval"],
                    2
                ),
                "median_interval_seconds": round(
                    finding["median_interval"],
                    2
                ),
                "timing_variation_score": round(
                    finding["coefficient_of_variation"],
                    2
                ),
                "behavior_score": finding["score"],
                "confidence": finding["strength"],
                "indicators": finding["reasons"]
            }
            for finding in outbound_findings
        ],

        "generic_behavior_findings": [
            {
                "endpoint_1": (
                    f"{finding['ip1']}:{finding['port1']}"
                ),
                "endpoint_2": (
                    f"{finding['ip2']}:{finding['port2']}"
                ),
                "protocol": finding["transport"],
                "risk_score": finding["score"],
                "assessment": finding["assessment"],
                "packets": finding["packets"],
                "bytes": finding["bytes"],
                "duration_seconds": round(
                    finding["duration"],
                    2
                ),
                "indicators": finding["reasons"]
            }
            for finding in findings[:20]
        ],

        "top_network_conversations": top_conversations,

        "hosts": host_summaries,

        "finding_investigation": finding_investigation,

        "visual_analysis": visual_analysis,

        "network_map": network_map,

        "threat_hunt": threat_hunt_backend,

        "automated_explanation": explanation_lines
    }


    print("\nOptional AI Explanation:")
    print("========================")

    if interactive:
        use_ai = input(
            "Generate an AI analyst explanation? (y/n): "
        ).strip().lower()
    else:
        use_ai = "y" if generate_ai else "n"

    ai_explanation = None
    ai_error = None
    requested = use_ai in {"y", "yes"}
    if requested:
        print("\nRequesting AI explanation...")
        if local_explainer is not None:
            try:
                ai_explanation = local_explainer(report_data, local_model)
                if not ai_explanation:
                    ai_error = "Local model returned no explanation."
            except Exception as error:
                ai_error = str(error)
        else:
            ai_explanation, ai_error = generate_ai_explanation(report_data)
        print(ai_explanation or ai_error)
    else:
        print("AI explanation skipped.")

    report_data["ai_explanation"] = {
        "requested": requested,
        "generated": bool(ai_explanation),
        "text": ai_explanation
    }
    if requested:
        info = report_data["ai_explanation"]
        info["provider"] = "Local Ollama" if local_explainer is not None else "OpenAI API"
        if local_explainer is not None:
            info["model"] = local_model
        if ai_error:
            info["error"] = ai_error

    if interactive:
        save_reports_choice = input(
            "\nSave report files? (y/n): "
        ).strip().lower()
    else:
        save_reports_choice = "y" if save_reports else "n"

    if save_reports_choice in {"y", "yes"}:
        pcap_directory = os.path.dirname(
            os.path.abspath(pcap_file)
        )

        pcap_filename = os.path.basename(pcap_file)

        pcap_name_without_extension = os.path.splitext(
            pcap_filename
        )[0]

        txt_report_path = os.path.join(
            pcap_directory,
            f"{pcap_name_without_extension}_security_report.txt"
        )

        json_report_path = os.path.join(
            pcap_directory,
            f"{pcap_name_without_extension}_security_report.json"
        )

        csv_report_path = os.path.join(
            pcap_directory,
            f"{pcap_name_without_extension}_packet_evidence.csv"
        )


        with open(
            json_report_path,
            "w",
            encoding="utf-8"
        ) as json_file:

            json.dump(
                report_data,
                json_file,
                indent=4
            )


        with open(
            txt_report_path,
            "w",
            encoding="utf-8"
        ) as txt_file:

            txt_file.write(
                "AI PCAP SECURITY ANALYZER REPORT\n"
            )

            txt_file.write(
                "================================\n\n"
            )

            txt_file.write(
                f"Analyzer Version: {VERSION}\n"
                f"Source SHA-256: {baseline['sha256']}\n"
            )

            txt_file.write(
                f"Analysis Time: "
                f"{report_data['analyzer']['analysis_time']}\n"
            )

            txt_file.write(
                f"PCAP File: {pcap_filename}\n\n"
            )

            txt_file.write(
                "OVERALL THREAT SUMMARY\n"
            )

            txt_file.write(
                "======================\n"
            )

            txt_file.write(
                f"Risk Score: {overall_score}/100\n"
            )

            txt_file.write(
                f"Assessment: {overall_assessment}\n\n"
            )

            txt_file.write(
                "Threat Categories:\n"
            )

            if threat_categories:

                for category in threat_categories:
                    txt_file.write(
                        f"  - {category}\n"
                    )

            else:
                txt_file.write(
                    "  - None detected\n"
                )

            txt_file.write("\n")

            txt_file.write(
                "TRAFFIC SUMMARY\n"
            )

            txt_file.write(
                "===============\n"
            )

            txt_file.write(
                f"Packets analyzed: {packet_count}\n"
            )

            txt_file.write(
                f"IPv4 packets: {ipv4_packets}\n"
            )

            txt_file.write(
                f"IPv6 packets: {ipv6_packets}\n\n"
            )

            txt_file.write(
                "Protocols:\n"
            )

            for protocol, count in protocols.most_common():
                txt_file.write(
                    f"  {protocol}: {count}\n"
                )

            txt_file.write("\n")

            txt_file.write(
                "DNS ANALYSIS\n"
            )

            txt_file.write(
                "============\n"
            )

            txt_file.write(
                f"Total DNS queries: {total_dns_queries}\n"
            )

            txt_file.write(
                f"Unique domains: {unique_dns_domains}\n"
            )

            txt_file.write(
                f"Unique-domain ratio: "
                f"{unique_domain_ratio * 100:.2f}%\n"
            )

            txt_file.write(
                f"DNS behavior score: "
                f"{dns_behavior_score}/100\n"
            )

            if dns_findings:
                txt_file.write(
                    "Assessment: SUSPICIOUS DNS BEHAVIOR\n"
                )

                txt_file.write(
                    "Indicators:\n"
                )

                for reason in dns_reasons:
                    txt_file.write(
                        f"  - {reason}\n"
                    )

            else:
                txt_file.write(
                    "Assessment: No strong suspicious "
                    "DNS behavior detected\n"
                )

            txt_file.write("\n")

            txt_file.write(
                "PORT SCAN ANALYSIS\n"
            )

            txt_file.write(
                "==================\n"
            )

            if scan_findings:

                for scan in scan_findings:

                    txt_file.write(
                        f"Source: {scan['source']}\n"
                    )

                    txt_file.write(
                        f"Target: {scan['destination']}\n"
                    )

                    txt_file.write(
                        f"Service ports contacted: "
                        f"{scan['service_ports']}\n"
                    )

                    txt_file.write(
                        f"TCP SYN attempts: "
                        f"{scan['attempts']}\n"
                    )

                    txt_file.write(
                        f"Duration: "
                        f"{scan['duration']:.2f} seconds\n"
                    )

                    txt_file.write(
                        f"Confidence: "
                        f"{scan['strength']}\n\n"
                    )

            else:
                txt_file.write(
                    "No obvious port scans detected.\n\n"
                )

            txt_file.write(
                "CORRELATED OUTBOUND ACTIVITY\n"
            )

            txt_file.write(
                "============================\n"
            )

            if outbound_findings:

                for finding in outbound_findings:

                    txt_file.write(
                        f"Source: {finding['source']}\n"
                    )

                    txt_file.write(
                        f"Destination port: "
                        f"{finding['port']}\n"
                    )

                    txt_file.write(
                        f"TCP SYN attempts: "
                        f"{finding['attempts']}\n"
                    )

                    txt_file.write(
                        f"External destinations: "
                        f"{finding['destination_count']}\n"
                    )

                    txt_file.write(
                        f"Behavior score: "
                        f"{finding['score']}/100\n"
                    )

                    txt_file.write(
                        f"Confidence: "
                        f"{finding['strength']}\n"
                    )

                    txt_file.write(
                        "Indicators:\n"
                    )

                    for reason in finding["reasons"]:
                        txt_file.write(
                            f"  - {reason}\n"
                        )

                    txt_file.write("\n")

            else:

                txt_file.write(
                    "No strong correlated repeated outbound "
                    "patterns detected.\n\n"
                )

            txt_file.write(
                "HOST INVESTIGATION SUMMARY\n"
            )

            txt_file.write(
                "==========================\n"
            )

            txt_file.write(
                f"Hosts observed: {len(host_summaries)}\n"
            )

            txt_file.write(
                f"Suspicious hosts: {len(suspicious_hosts)}\n\n"
            )

            for host in hosts_to_display:
                txt_file.write(
                    f"Host: {host['ip']}\n"
                )
                txt_file.write(
                    f"Risk: {host['risk_score']}/100 "
                    f"({host['assessment']})\n"
                )
                txt_file.write(
                    f"Packets sent: {host['packets_sent']}\n"
                )
                txt_file.write(
                    f"Packets received: {host['packets_received']}\n"
                )
                txt_file.write(
                    f"TCP SYN attempts: {host['tcp_syn_attempts']}\n"
                )
                txt_file.write(
                    f"DNS queries: {host['dns_queries']}\n"
                )

                if host["threat_categories"]:
                    txt_file.write(
                        "Threat categories: "
                        + ", ".join(host["threat_categories"])
                        + "\n"
                    )
                else:
                    txt_file.write(
                        "Threat categories: None detected\n"
                    )

                if host["top_destinations"]:
                    txt_file.write("Top destinations:\n")
                    for destination in host["top_destinations"][:5]:
                        txt_file.write(
                            f"  - {destination['ip']}: "
                            f"{destination['packets']} packets\n"
                        )

                if host["top_destination_ports"]:
                    txt_file.write("Top destination ports:\n")
                    for port in host["top_destination_ports"][:5]:
                        txt_file.write(
                            f"  - {port['port']}: "
                            f"{port['packets']} packets\n"
                        )

                if host["top_dns_queries"]:
                    txt_file.write("Top DNS queries:\n")
                    for domain in host["top_dns_queries"][:5]:
                        txt_file.write(
                            f"  - {domain['domain']}: "
                            f"{domain['queries']} queries\n"
                        )

                txt_file.write("\n")

            if hidden_normal_count > 0:
                txt_file.write(
                    f"{hidden_normal_count} additional likely-normal "
                    "host(s) are available in the full JSON report data.\n\n"
                )

            txt_file.write(
                "STRUCTURED FINDING INVESTIGATION\n"
            )
            txt_file.write(
                "================================\n"
            )
            txt_file.write(
                f"Total findings: "
                f"{finding_investigation.get('total_findings', 0)}\n"
            )
            txt_file.write(
                f"Review-priority findings: "
                f"{finding_investigation.get('review_priority_findings', 0)}\n"
            )
            txt_file.write(
                f"Representative packet samples: "
                f"{finding_investigation.get('representative_packet_samples', 0)}\n\n"
            )

            structured_report_findings = finding_investigation.get(
                "findings",
                []
            )

            if structured_report_findings:
                for structured_finding in structured_report_findings:
                    txt_file.write(
                        f"Finding ID: "
                        f"{structured_finding.get('finding_id', 'Unknown')}\n"
                    )
                    txt_file.write(
                        f"Title: "
                        f"{structured_finding.get('title', structured_finding.get('type', 'Unknown'))}\n"
                    )
                    txt_file.write(
                        f"Risk: "
                        f"{structured_finding.get('risk_score', 0)}/100 "
                        f"({structured_finding.get('assessment', 'UNKNOWN')})\n"
                    )
                    txt_file.write(
                        f"Confidence: "
                        f"{structured_finding.get('confidence', 'N/A')}\n"
                    )
                    txt_file.write(
                        f"Source / Scope: "
                        f"{structured_finding.get('source', 'N/A')}\n"
                    )

                    target_value = structured_finding.get("target")
                    if target_value:
                        txt_file.write(
                            f"Target: {target_value}\n"
                        )

                    protocol_value = structured_finding.get("protocol")
                    if protocol_value:
                        txt_file.write(
                            f"Protocol: {protocol_value}\n"
                        )

                    destination_port_value = structured_finding.get(
                        "destination_port"
                    )
                    if destination_port_value is not None:
                        txt_file.write(
                            f"Destination port: {destination_port_value}\n"
                        )

                    related_hosts_value = structured_finding.get(
                        "related_hosts",
                        []
                    )
                    if related_hosts_value:
                        txt_file.write("Related hosts:\n")
                        for related_host in related_hosts_value:
                            if isinstance(related_host, dict):
                                host_ip = related_host.get(
                                    "ip",
                                    related_host.get("host", "Unknown")
                                )
                                role = related_host.get("role", "")
                                if role:
                                    txt_file.write(
                                        f"  - {host_ip} ({role})\n"
                                    )
                                else:
                                    txt_file.write(
                                        f"  - {host_ip}\n"
                                    )
                            else:
                                txt_file.write(
                                    f"  - {related_host}\n"
                                )

                    indicators_value = structured_finding.get(
                        "indicators",
                        []
                    )
                    if indicators_value:
                        txt_file.write("Detection indicators:\n")
                        for indicator in indicators_value:
                            txt_file.write(
                                f"  - {indicator}\n"
                            )

                    summary_value = structured_finding.get("summary")
                    if summary_value:
                        txt_file.write(
                            f"Summary: {summary_value}\n"
                        )

                    packet_samples_value = structured_finding.get(
                        "packet_evidence",
                        []
                    )
                    txt_file.write(
                        f"Representative packet evidence: "
                        f"{len(packet_samples_value)} sample(s)\n"
                    )

                    for packet_sample in packet_samples_value[:5]:
                        source_text = str(
                            packet_sample.get("source", "Unknown")
                        )
                        destination_text = str(
                            packet_sample.get("destination", "Unknown")
                        )

                        source_port_value = packet_sample.get(
                            "source_port"
                        )
                        destination_port_sample = packet_sample.get(
                            "destination_port"
                        )

                        if source_port_value is not None:
                            source_text += f":{source_port_value}"

                        if destination_port_sample is not None:
                            destination_text += (
                                f":{destination_port_sample}"
                            )

                        packet_line = (
                            f"  - Packet "
                            f"{packet_sample.get('packet_number', '?')}, "
                            f"{source_text} -> {destination_text}, "
                            f"{packet_sample.get('protocol', 'Unknown')}"
                        )

                        offset_value = packet_sample.get(
                            "offset_seconds"
                        )
                        if isinstance(offset_value, (int, float)):
                            packet_line += f", +{offset_value:.3f}s"

                        txt_file.write(packet_line + "\n")

                    defensive_note_value = structured_finding.get(
                        "defensive_note"
                    )
                    if defensive_note_value:
                        txt_file.write(
                            f"Defensive note: {defensive_note_value}\n"
                        )

                    txt_file.write("\n")
            else:
                txt_file.write(
                    "No structured security findings were generated.\n\n"
                )

            txt_file.write(
                "THREAT HUNT INDEX SUMMARY\n"
            )
            txt_file.write(
                "=========================\n"
            )
            txt_file.write(
                f"Searchable hosts: "
                f"{threat_hunt_backend.get('host_count', 0)}\n"
            )
            txt_file.write(
                f"Searchable domains: "
                f"{threat_hunt_backend.get('domain_count', 0)}\n"
            )
            txt_file.write(
                f"Searchable destination ports: "
                f"{threat_hunt_backend.get('destination_port_count', 0)}\n"
            )
            txt_file.write(
                f"Searchable protocols: "
                f"{threat_hunt_backend.get('protocol_count', 0)}\n"
            )
            txt_file.write(
                f"Searchable findings: "
                f"{threat_hunt_backend.get('finding_count', 0)}\n"
            )
            txt_file.write(
                f"Representative hunt packet samples: "
                f"{threat_hunt_backend.get('packet_evidence_count', 0)}\n"
            )
            txt_file.write(
                "Packet evidence is bounded metadata only and does not "
                "include packet payload content.\n\n"
            )

            txt_file.write(
                "NETWORK RELATIONSHIP SUMMARY\n"
            )
            txt_file.write(
                "============================\n"
            )
            txt_file.write(
                f"Map hosts prepared: "
                f"{network_map.get('node_count', 0)}\n"
            )
            txt_file.write(
                f"Map relationships prepared: "
                f"{network_map.get('edge_count', 0)}\n"
            )
            if network_map.get("limited_to_top_hosts"):
                txt_file.write(
                    "The relationship map was limited to flagged and "
                    "high-activity hosts for readability.\n"
                )
            txt_file.write("\n")

            txt_file.write(
                "AUTOMATED EXPLANATION\n"
            )

            txt_file.write(
                "=====================\n"
            )

            for line in explanation_lines:
                txt_file.write(
                    f"{line}\n"
                )

            txt_file.write("\n")

            txt_file.write(
                "Important: Findings represent behavioral "
                "indicators and should be validated with "
                "additional security context before drawing "
                "final conclusions.\n"
            )

            if requested:
                txt_file.write(f"\nAI provider: {info['provider']}\n")
                if info.get("model"):
                    txt_file.write(f"AI model: {info['model']}\n")
                if not ai_explanation:
                    txt_file.write("AI explanation unavailable.\n")

            if ai_explanation:
                txt_file.write("\n")
                txt_file.write(
                    "AI ANALYST EXPLANATION\n"
                )
                txt_file.write(
                    "======================\n"
                )
                txt_file.write(
                    ai_explanation + "\n"
                )


        packet_csv_fields = [
            "packet_number",
            "timestamp_utc",
            "offset_seconds",
            "source",
            "source_port",
            "destination",
            "destination_port",
            "protocol",
            "packet_length",
            "tcp_flags",
            "dns_query",
            "finding_ids",
            "relevance"
        ]

        with open(
            csv_report_path,
            "w",
            encoding="utf-8",
            newline=""
        ) as csv_file:
            writer = csv.DictWriter(
                csv_file,
                fieldnames=packet_csv_fields
            )
            writer.writeheader()

            for packet_item in threat_hunt_backend.get(
                "packet_evidence",
                []
            ):
                writer.writerow({
                    "packet_number": packet_item.get(
                        "packet_number"
                    ),
                    "timestamp_utc": packet_item.get(
                        "timestamp_utc"
                    ),
                    "offset_seconds": packet_item.get(
                        "offset_seconds"
                    ),
                    "source": packet_item.get(
                        "source"
                    ),
                    "source_port": packet_item.get(
                        "source_port"
                    ),
                    "destination": packet_item.get(
                        "destination"
                    ),
                    "destination_port": packet_item.get(
                        "destination_port"
                    ),
                    "protocol": packet_item.get(
                        "protocol"
                    ),
                    "packet_length": packet_item.get(
                        "packet_length"
                    ),
                    "tcp_flags": packet_item.get(
                        "tcp_flags"
                    ),
                    "dns_query": packet_item.get(
                        "dns_query"
                    ),
                    "finding_ids": "; ".join(
                        packet_item.get(
                            "finding_ids",
                            []
                        )
                    ),
                    "relevance": packet_item.get(
                        "relevance"
                    )
                })


        print("\nReport Export:")
        print("==============")

        print(
            f"TXT report saved to:\n  {txt_report_path}"
        )

        print(
            f"\nJSON report saved to:\n  {json_report_path}"
        )

        print(
            f"\nPacket evidence CSV saved to:\n  {csv_report_path}"
        )

        report_data["report_export"] = {
            "saved": True,
            "txt_path": txt_report_path,
            "json_path": json_report_path,
            "csv_path": csv_report_path
        }

    else:
        print("\nReport Export:")
        print("==============")
        print("Report files were not saved.")

        report_data["report_export"] = {
            "saved": False,
            "txt_path": None,
            "json_path": None,
            "csv_path": None
        }

    print("\n==========================================")
    print("Analysis finished.")
    print("==========================================")

    return report_data


def main():
    while True:
        print("\n==========================================")
        print("       AI PCAP Security Analyzer")
        print(f"              Version {VERSION}")
        print("==========================================")
        print("\n1. Analyze a PCAP file")
        print("2. Exit")

        choice = input("\nSelect an option: ").strip()

        if choice == "1":
            print()
            analyze_pcap()

            while True:
                print("\n1. Analyze another PCAP")
                print("2. Exit")
                next_choice = input("\nSelect an option: ").strip()

                if next_choice == "1":
                    break
                elif next_choice == "2":
                    print("\nExiting AI PCAP Security Analyzer.")
                    return
                else:
                    print("\nInvalid option. Enter 1 or 2.")

        elif choice == "2":
            print("\nExiting AI PCAP Security Analyzer.")
            return
        else:
            print("\nInvalid option. Enter 1 or 2.")


if __name__ == "__main__":
    main()