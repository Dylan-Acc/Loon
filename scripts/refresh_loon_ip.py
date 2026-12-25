"""Build both public Loon IP subscriptions from the same validated networks."""
from argparse import ArgumentParser
from ipaddress import ip_network
from pathlib import Path
from subprocess import check_output

ROOT = Path(__file__).resolve().parents[1]
OUTPUT = ROOT / "rules" / "ChinaIP.list"
RESOLVE_OUTPUT = OUTPUT.with_name("ChinaIP_Resolve.list")
BASE = "https://ruleset.skk.moe/List/ip/"
SOURCES = {4: "china_ip.conf", 6: "china_ip_ipv6.conf"}
HEADER = """# China IP ranges for Loon | policy: DIRECT
# Adapted from Sukka Ruleset (SukkaW) under CC BY-SA 2.0
# https://creativecommons.org/licenses/by-sa/2.0/
# https://ruleset.skk.moe/List/ip/china_ip.conf
# https://ruleset.skk.moe/List/ip/china_ip_ipv6.conf
"""
IP_ONLY = "# Added no-resolve and a final GEOIP fallback. No policy is embedded.\n"
RESOLVE = "# IP ranges use no-resolve. The final GEOIP rule may resolve unmatched hostnames.\n"


def fetch(name, folder):
    if folder:
        return (folder / name).read_text(encoding="utf-8-sig")
    return check_output([
        "curl", "-q", "-4", "-fsS", "--max-time", "35", "--retry", "2",
        "--max-filesize", "2000000", BASE + name,
    ]).decode("utf-8-sig")


def parse(raw, version):
    kind = "IP-CIDR" if version == 4 else "IP-CIDR6"
    rows = []
    for line in raw.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(",")
        if len(parts) < 2 or parts[0] != kind or parts[2:] not in ([], ["no-resolve"]):
            raise ValueError(f"Unexpected rule type in IPv{version} source")
        network = ip_network(parts[1], strict=True)
        if (network.version != version or not network.is_global or network.is_multicast
                or network.prefixlen < (8 if version == 4 else 19)):
            raise ValueError(f"Unexpected network {network}")
        rows.append(f"{kind},{network},no-resolve")
    low, high = (2000, 8000) if version == 4 else (500, 4000)
    if not low <= len(rows) <= high or len(set(rows)) != len(rows):
        raise ValueError(f"Unexpected IPv{version} count or duplicate network")
    return rows


def build(folder, previous):
    rows = []
    for version, filename in SOURCES.items():
        new = parse(fetch(filename, folder), version)
        prefix = new[0].split(",")[0] + ","
        old = {s for s in previous.splitlines() if s.startswith(prefix)}
        if old and len(old.symmetric_difference(new)) > len(old) * 0.25:
            raise ValueError(f"Large IPv{version} change. Review before publishing.")
        print(f"IPv{version} networks: {len(new)}")
        rows.extend(new)
    networks = "\n".join(rows) + "\n"
    return {
        OUTPUT: HEADER + IP_ONLY + networks + "GEOIP,CN,no-resolve\n",
        RESOLVE_OUTPUT: HEADER + RESOLVE + networks + "GEOIP,CN\n",
    }


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--source-dir", type=Path, help="Use local upstream files for testing")
    args = parser.parse_args()
    previous = OUTPUT.read_text(encoding="utf-8") if OUTPUT.exists() else ""
    outputs = build(args.source_dir, previous)
    OUTPUT.parent.mkdir(exist_ok=True)
    for path, result in outputs.items():
        if path.exists() and path.read_text(encoding="utf-8") == result:
            continue
        tmp = path.with_suffix(".tmp")
        tmp.write_text(result, encoding="utf-8")
        tmp.replace(path)


if __name__ == "__main__":
    main()
