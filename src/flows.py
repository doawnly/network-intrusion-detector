import numpy as np
import pandas as pd
from scapy.all import IP, IPv6, TCP, UDP, Ether, PcapReader, conf

conf.layers.filter([Ether, IP, IPv6, TCP, UDP])  # skip details we don't need

TIMEOUT = 120  # seconds: a longer flow gets cut into pieces


def read_packet(pkt):
    """Return (time, source, destination, protocol, data size, is_last)."""
    if IP in pkt:
        ip = pkt[IP]
        size = ip.len - ip.ihl * 4
    elif IPv6 in pkt:
        ip = pkt[IPv6]
        size = ip.plen
    else:
        return None

    if TCP in pkt:
        t = pkt[TCP]
        size, proto, is_last = size - t.dataofs * 4, "TCP", "F" in t.flags
    elif UDP in pkt:
        t = pkt[UDP]
        size, proto, is_last = size - 8, "UDP", False
    else:
        return None

    return float(pkt.time), (ip.src, t.sport), (ip.dst, t.dport), proto, max(size, 0), is_last


def add_stats(row, name, values):
    """Add max, min, mean and std of some values to the row."""
    v = np.array(values) if len(values) else np.zeros(1)
    row[f"{name} Max"] = v.max()
    row[f"{name} Min"] = v.min()
    row[f"{name} Mean"] = v.mean()
    row[f"{name} Std"] = v.std(ddof=1) if len(v) > 1 else 0.0


def summarise(packets):
    """Turn one flow's packets into one row, named like the dataset."""
    times = np.array([p[0] for p in packets]) * 1e6  # microseconds
    sizes = np.array([p[1] for p in packets])
    fwd = np.array([p[2] for p in packets])
    duration = times.max() - times.min()
    seconds = duration / 1e6

    row = {
        "Flow Duration": duration,
        "Total Fwd Packets": fwd.sum(),
        "Total Backward Packets": (~fwd).sum(),
        "Total Length of Fwd Packets": sizes[fwd].sum(),
        "Total Length of Bwd Packets": sizes[~fwd].sum(),
        "Flow Bytes/s": sizes.sum() / seconds,
        "Flow Packets/s": len(packets) / seconds,
        "Fwd Packets/s": fwd.sum() / seconds,
        "Bwd Packets/s": (~fwd).sum() / seconds,
    }
    add_stats(row, "Fwd Packet Length", sizes[fwd])
    add_stats(row, "Bwd Packet Length", sizes[~fwd])
    add_stats(row, "Flow IAT", np.diff(times))
    add_stats(row, "Fwd IAT", np.diff(times[fwd]))
    add_stats(row, "Bwd IAT", np.diff(times[~fwd]))
    return row


def pcap_to_flows(path):
    """Read a capture file and return a table with one row per flow."""
    active, finished = {}, []

    with PcapReader(str(path)) as reader:
        for pkt in reader:
            info = read_packet(pkt)
            if info is None:
                continue
            time, src, dst, proto, size, is_last = info
            key = (proto, *sorted([src, dst]))

            if key in active and time - active[key]["start"] > TIMEOUT:
                finished.append(active.pop(key))
            if key not in active:
                active[key] = {"start": time, "src": src, "proto": proto, "packets": []}

            flow = active[key]
            flow["packets"].append((time, size, src == flow["src"]))
            if is_last:
                finished.append(active.pop(key))

    rows = []
    for flow in finished + list(active.values()):
        times = [p[0] for p in flow["packets"]]
        if max(times) > min(times):  # skip flows with no duration
            rows.append({"Protocol name": flow["proto"], **summarise(flow["packets"])})
    return pd.DataFrame(rows)
