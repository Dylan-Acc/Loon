"""Generate Loon IPv4 and IPv6 rules from MetaCubeX, retaining CN GeoIP fallback."""
from ipaddress import ip_network
from pathlib import Path
from subprocess import check_output

BASE = "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geoip/classical/"
RULES = Path(__file__).resolve().parents[1] / "rules"
OUTPUTS = {"private": "MetaCubeX_LAN.list", "cn": "MetaCubeX_CN.list"}


def parse(raw):
    nets = []
    for raw_line in raw.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        kind, cidr = line.split(",")
        net = ip_network(cidr, strict=True)
        if kind not in ("IP-CIDR", "IP-CIDR6") or (kind == "IP-CIDR6" and net.version != 6):
            raise ValueError(f"Invalid upstream rule: {line}")
        nets.append(net)
    if not nets or len(nets) != len(set(nets)):
        raise ValueError("Empty or duplicate network list")
    return nets


def validate(key, nets, previous):
    if key == "private":
        required = {"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7", "fe80::/10"}
        if not required.issubset(map(str, nets)) or len(nets) > 128:
            raise ValueError("Unexpected LAN ranges")
    for version in (4, 6):
        family = {net for net in nets if net.version == version}
        if not family:
            raise ValueError("Missing IP family")
        if key == "cn":
            low, high, prefix = (2000, 8000, 8) if version == 4 else (500, 4000, 19)
            if not low <= len(family) <= high or any(
                net.prefixlen < prefix or net.is_multicast or net.is_loopback or
                net.is_link_local or net.is_unspecified for net in family
            ):
                raise ValueError(f"Unexpected CN IPv{version} ranges")
        old = {net for net in previous if net.version == version}
        if old and max(len(family - old), len(old - family)) > max(2, len(old) // 4):
            raise ValueError(f"Review large {key} IPv{version} change")
        print(key, version, len(family))


def render(key, nets):
    lines = [
        "# Source: " + BASE + key + ".list",
        "# Converted for Loon. Set policy to DIRECT.",
    ]
    for net in nets:
        kind = "IP-CIDR" if net.version == 4 else "IP-CIDR6"
        lines.append(f"{kind},{net},no-resolve")
    if key == "cn":
        lines.append("GEOIP,CN")
    return "\n".join(lines) + "\n"


def main():
    updates = {}
    for key, filename in OUTPUTS.items():
        path = RULES / filename
        raw = check_output([
            "curl", "-q", "-fsS", "--max-time", "40", "--retry", "2",
            "--max-filesize", "1000000", BASE + key + ".list",
        ]).decode("utf-8-sig")
        nets = parse(raw)
        old = [ip_network(line.split(",")[1]) for line in path.read_text().splitlines()
               if line.startswith("IP-CIDR")] if path.exists() else []
        validate(key, nets, old)
        updates[path] = render(key, nets)
    for path, text in updates.items():
        path.write_text(text, encoding="utf-8")


if __name__ == "__main__":
    main()
