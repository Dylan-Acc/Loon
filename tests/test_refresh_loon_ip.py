import subprocess
import sys
import unittest
from ipaddress import ip_network
from pathlib import Path
from shutil import copyfile
from tempfile import TemporaryDirectory

from scripts import refresh_loon_ip as refresh


class ChangeTests(unittest.TestCase):
    def test_ipv6_split_and_merge_with_a_small_hole(self):
        # Like run 51909783306, carving out a /32 rewrites many CIDR rows.
        parent = ip_network("240a:a100::/25")
        hole = ip_network("240a:a126::/32")
        stable = {ip_network(f"240b:{i:x}::/32") for i in range(27)}
        old = stable | {parent}
        new = stable | set(parent.address_exclude(hole))
        self.assertGreater(len(old ^ new), len(old) / 4)
        self.assertEqual(refresh.coverage(old | new), refresh.coverage(old))
        self.assertEqual(refresh.coverage(old) - refresh.coverage(new), hole.num_addresses)
        refresh.check_change(6, old, new)
        refresh.check_change(6, new, old)

    def test_equal_size_swap_of_one_large_network(self):
        stable = {ip_network(f"240b:{i:x}::/32") for i in range(31)}
        with self.assertRaisesRegex(ValueError, "Address change"):
            refresh.check_change(6, stable | {ip_network("2409:8000::/20")},
                                 stable | {ip_network("240a:c000::/20")})

    def test_ipv6_coverage_limit_counts_both_directions(self):
        nets = [ip_network(f"240b:{i:x}::/32") for i in range(101)]
        old = set(nets[:100])
        refresh.check_change(6, old, set(nets[:99]))  # Exactly 1% lost.
        with self.assertRaisesRegex(ValueError, "Address change"):
            refresh.check_change(6, old, set(nets[1:]))  # 1% lost plus 1% gained.

    def test_many_unrelated_small_changes(self):
        # Adjacent /48s still count separately despite negligible address volume.
        small = list(ip_network("240a:1000::/42").subnets(new_prefix=48))
        stable = {ip_network("2409:8000::/20"), *small[:26]}
        with self.assertRaisesRegex(ValueError, "Large IPv6 change"):
            refresh.check_change(6, stable | set(small[26:31]), stable | set(small[31:36]))

    def test_excessive_expansion_and_contraction_with_identical_coverage(self):
        stable = {ip_network(f"240b:{i:x}::/32") for i in range(31)}
        parent = ip_network("240a:a100::/25")
        old = stable | {parent}
        new = stable | set(parent.subnets(prefixlen_diff=4))
        for before, after in ((old, new), (new, old)):
            with self.assertRaisesRegex(ValueError, "Large IPv6 change"):
                refresh.check_change(6, before, after)

    def test_ipv4_keeps_original_symmetric_difference_limit(self):
        nets = list(ip_network("1.0.0.0/18").subnets(new_prefix=24))
        refresh.check_change(4, set(nets[:32]), set(nets[4:36]))
        with self.assertRaisesRegex(ValueError, "Large IPv4 change"):
            refresh.check_change(4, set(nets[:32]), set(nets[5:37]))


class RefreshTests(unittest.TestCase):
    def test_invalid_sources_still_fail(self):
        valid = "".join(f"IP-CIDR6,240b:{i:x}::/32\n" for i in range(500))
        for extra in ("IP-CIDR6,240b:1::/32", "IP-CIDR6,fc00::/32", "IP-CIDR6,ff02::/32",
                      "IP-CIDR6,240a::/18", "IP-CIDR6,240a::1/32", "IP-CIDR6,1.0.0.0/24",
                      "IP-CIDR6,240a::/32,DIRECT", "DOMAIN,example.org"):
            with self.subTest(extra=extra), self.assertRaises(ValueError):
                refresh.parse(valid + extra, 6)
        with self.assertRaises(ValueError):
            refresh.parse("IP-CIDR6,240a::/32", 6)

    def test_cli_writes_both_variants_only_after_validation(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            script = root / "scripts" / "refresh_loon_ip.py"
            script.parent.mkdir()
            copyfile(refresh.__file__, script)
            command = [sys.executable, str(script), "--source-dir", tmp]
            v4 = root / "china_ip.conf"
            v6 = root / "china_ip_ipv6.conf"
            ipv4 = [f"IP-CIDR,{net}" for net in ip_network("1.0.0.0/13").subnets(new_prefix=24)]
            ipv6 = [f"IP-CIDR6,240b:{i:x}::/32" for i in range(1, 501)]
            v4.write_text("\n".join(ipv4))
            v6.write_text("\n".join(ipv6))
            subprocess.run(command, check=True, capture_output=True)
            plain = root / "rules" / "ChinaIP.list"
            resolve = root / "rules" / "ChinaIP_Resolve.list"
            before = [p.read_bytes() for p in (plain, resolve)]

            # A valid v4 update must not leak into either list when v6 fails.
            ipv4.append("IP-CIDR,1.8.0.0/24")
            v4.write_text("\n".join(ipv4))
            v6.write_text("\n".join(ipv6 + ["IP-CIDR6,2409:8000::/20"]))
            failed = subprocess.run(command, capture_output=True, text=True)
            self.assertNotEqual(failed.returncode, 0)
            self.assertIn("Large IPv6 change", failed.stderr)
            self.assertEqual([p.read_bytes() for p in (plain, resolve)], before)

            ipv6.append("IP-CIDR6,240b:600::/32")
            v6.write_text("\n".join(ipv6))
            subprocess.run(command, check=True, capture_output=True)
            expected = [row + ",no-resolve" for row in ipv4 + ipv6]
            for path, fallback in ((plain, "GEOIP,CN,no-resolve"), (resolve, "GEOIP,CN")):
                rules = [s for s in path.read_text().splitlines() if not s.startswith("#")]
                self.assertEqual(rules, expected + [fallback])


if __name__ == "__main__":
    unittest.main()
