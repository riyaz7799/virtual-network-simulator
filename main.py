from fastapi import FastAPI
from pydantic import BaseModel
from typing import List
import json
import ipaddress

# ---------- Data models ----------

class Packet(BaseModel):
    source_ip: str
    destination: str          # hostname or IP
    destination_port: int
    protocol: str             # "TCP" or "UDP"
    ttl: int                  # Time To Live

class TraceStep(BaseModel):
    step: int
    location: str
    action: str

class TraceResponse(BaseModel):
    trace: List[TraceStep]

# ---------- Load configuration ----------

def load_dns_config():
    with open("config/dns_config.json", "r") as f:
        return json.load(f)

def load_routes_config():
    with open("config/routes_config.json", "r") as f:
        return json.load(f)

def load_firewall_config():
    with open("config/firewall_config.json", "r") as f:
        return json.load(f)

# ---------- DNS Resolver ----------

def resolve_destination(dest: str, trace: List[TraceStep]) -> str | None:
    """
    If dest is hostname, resolve to IP using dns_config.
    If already IP, return as is.
    If not found, append NXDOMAIN step and return None.
    """
    # If it's already an IP address, just return it
    try:
        ipaddress.ip_address(dest)
        return dest
    except ValueError:
        # Not an IP, treat as hostname
        pass

    dns_conf = load_dns_config()
    a_records = dns_conf.get("A", {})
    cname_records = dns_conf.get("CNAME", {})

    hostname = dest
    visited = set()

    # Follow CNAME chain if any
    while hostname in cname_records:
        if hostname in visited:
            break  # avoid infinite loop
        visited.add(hostname)
        hostname = cname_records[hostname]

    if hostname in a_records:
        ip = a_records[hostname]
        trace.append(TraceStep(
            step=len(trace) + 1,
            location="DNS Resolver",
            action=f"Resolved {dest} to {ip}"
        ))
        return ip
    else:
        trace.append(TraceStep(
            step=len(trace) + 1,
            location="DNS Resolver",
            action=f"NXDOMAIN: hostname {dest} not found"
        ))
        return None

# ---------- Routing Engine ----------

def choose_route(dest_ip_str: str, ttl: int, trace: List[TraceStep]):
    """
    Apply longest prefix match to find best route.
    Decrement TTL once (one router hop).
    Return (next_hop_ip, interface, new_ttl) or (None, None, ttl) on error.
    """
    routes = load_routes_config()
    dest_ip = ipaddress.ip_address(dest_ip_str)

    best_route = None
    best_prefix = -1

    for route in routes:
        net = ipaddress.ip_network(route["destination"], strict=False)
        if dest_ip in net:
            if net.prefixlen > best_prefix:
                best_prefix = net.prefixlen
                best_route = route

    if ttl <= 0:
        trace.append(TraceStep(
            step=len(trace) + 1,
            location="Router",
            action="Time To Live exceeded before routing"
        ))
        return None, None, ttl

    if not best_route:
        trace.append(TraceStep(
            step=len(trace) + 1,
            location="Router",
            action=f"No route to host for destination {dest_ip_str}"
        ))
        return None, None, ttl

    new_ttl = ttl - 1
    if new_ttl <= 0:
        trace.append(TraceStep(
            step=len(trace) + 1,
            location="Router",
            action="Time To Live exceeded at router while forwarding"
        ))
        return None, None, new_ttl

    trace.append(TraceStep(
        step=len(trace) + 1,
        location="Router",
        action=f"Forwarded to {best_route['next_hop']} via {best_route['interface']} (TTL -> {new_ttl})"
    ))
    return best_route["next_hop"], best_route["interface"], new_ttl

# ---------- Firewall Component ----------

def apply_firewall(packet: Packet, trace: List[TraceStep]) -> bool:
    """
    Returns True if allowed, False if blocked.
    """
    rules = load_firewall_config()
    src_ip = ipaddress.ip_address(packet.source_ip)

    for idx, rule in enumerate(rules, start=1):
        rule_proto = rule["protocol"]
        rule_src = rule["source"]
        rule_port = str(rule["dest_port"])

        # protocol match (* means any)
        if rule_proto != "*" and rule_proto.upper() != packet.protocol.upper():
            continue

        # source IP match
        src_net = ipaddress.ip_network(rule_src, strict=False)
        if src_ip not in src_net:
            continue

        # port match (can be single number or range "80-90")
        match_port = False
        if "-" in rule_port:
            start, end = rule_port.split("-")
            if int(start) <= packet.destination_port <= int(end):
                match_port = True
        else:
            if int(rule_port) == packet.destination_port:
                match_port = True

        if not match_port:
            continue

        # Rule matched
        if rule["action"].lower() == "deny":
            trace.append(TraceStep(
                step=len(trace) + 1,
                location="Firewall",
                action=f"Packet blocked by rule #{idx}"
            ))
            return False
        else:
            trace.append(TraceStep(
                step=len(trace) + 1,
                location="Firewall",
                action=f"Packet allowed by rule #{idx}"
            ))
            return True

    # No rule matched: default allow
    trace.append(TraceStep(
        step=len(trace) + 1,
        location="Firewall",
        action="No matching rule, default allow"
    ))
    return True

# ---------- FastAPI app ----------

app = FastAPI(title="Virtual Network Simulator for Packet Tracing - Riyaz")

@app.post("/trace", response_model=TraceResponse)
def trace_packet(packet: Packet):
    trace: List[TraceStep] = []

    # 1) DNS resolution
    dest_ip = resolve_destination(packet.destination, trace)
    if dest_ip is None:
        # DNS failed, stop here
        return TraceResponse(trace=trace)

    # 2) Routing decision
    next_hop, interface, new_ttl = choose_route(dest_ip, packet.ttl, trace)
    if next_hop is None:
        # Routing failed or TTL exceeded
        return TraceResponse(trace=trace)

    # 3) Firewall rules
    packet_with_new_ttl = packet.copy()
    packet_with_new_ttl.ttl = new_ttl
    allowed = apply_firewall(packet_with_new_ttl, trace)
    if not allowed:
        return TraceResponse(trace=trace)

    # 4) Delivered
    trace.append(TraceStep(
        step=len(trace) + 1,
        location="Destination",
        action=f"Packet delivered to {dest_ip}:{packet.destination_port}"
    ))

    return TraceResponse(trace=trace)

@app.get("/health")
def health():
    return {"status": "ok"}
