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
KINDS = {4: "IP-CIDR", 6: "IP-CIDR6"}
MAX_RULE_CHANGE_PERCENT = 25
MAX_IPV6_COVERAGE_CHANGE_PERCENT = 1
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
    kind = KINDS[version]
    networks = []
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
        networks.append(network)
    low, high = (2000, 8000) if version == 4 else (500, 4000)
    if not low <= len(networks) <= high or len(set(networks)) != len(networks):
        raise ValueError(f"Unexpected IPv{version} count or duplicate network")
    return networks


def outermost(networks):
    """Keep distinct CIDRs, counting a parent and its children only once."""
    result = []
    # Network order puts each parent before all its children. Adjacent
    # but unrelated prefixes must still count as separate changes.
    for network in sorted(networks):
        if not result or not network.subnet_of(result[-1]):
            result.append(network)
    return result


def coverage(networks):
    return sum(network.num_addresses for network in outermost(networks))


def check_change(version, old, new):
    if not old:
        print(f"IPv{version} networks: {len(new)}")
        return

    added, removed = new - old, old - new
    changed = len(added) + len(removed)
    print(f"IPv{version} networks: {len(old)} -> {len(new)} "
          f"(+{len(added)} -{len(removed)}, rules {changed / len(old):.2%})")
    if version == 6:
        # Count a split/merge once, but cap each direction too so a large
        # expansion or truncation cannot hide inside one parent prefix.
        affected = len(outermost(added | removed))
        changed = max(len(added), len(removed), affected)
        before, after = coverage(old), coverage(new)
        union = coverage(old | new)
        # Symmetric difference catches equal-sized swaps, even of a single CIDR.
        delta = (union - before) + (union - after)
        print(f"IPv6 affected blocks: {affected}, address change: {delta / before:.4%}")
        if delta * 100 > before * MAX_IPV6_COVERAGE_CHANGE_PERCENT:
            raise ValueError("Large IPv6 change. Address change exceeds "
                             f"{MAX_IPV6_COVERAGE_CHANGE_PERCENT}%. Review before publishing.")

    if changed * 100 > len(old) * MAX_RULE_CHANGE_PERCENT:
        raise ValueError(f"Large IPv{version} change. {changed} prefixes exceed the "
                         f"{MAX_RULE_CHANGE_PERCENT}% limit. Review before publishing.")


def build(folder, previous):
    rows = []
    for version, filename in SOURCES.items():
        new = parse(fetch(filename, folder), version)
        kind = KINDS[version]
        old = {ip_network(s.split(",")[1]) for s in previous.splitlines()
               if s.startswith(kind + ",")}
        check_change(version, old, set(new))
        rows.extend(f"{kind},{network},no-resolve" for network in new)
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
