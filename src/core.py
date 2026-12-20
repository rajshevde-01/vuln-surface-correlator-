import requests
import ipaddress
import yaml
from concurrent.futures import ThreadPoolExecutor

class VSCScanner:
    def __init__(self, config_path):
        with open(config_path, 'r') as f:
            self.config = yaml.safe_load(f)
        self.kev_data = self._fetch_kev()

    def _fetch_kev(self):
        try:
            resp = requests.get(self.config['kev_feed_url'], timeout=10)
            return resp.json().get('vulnerabilities', [])
        except Exception:
            return []

    def fingerprint_target(self, ip):
        results = []
        # Logic for checking Zyxel / ManageEngine signatures
        # This is a simplified representation of the probing logic
        for app, sig in self.config['signatures'].items():
            for port in sig['ports']:
                try:
                    url = f"http://{ip}:{port}"
                    r = requests.get(url, timeout=self.config['scan_settings']['timeout'], verify=False)
                    if any(h in r.text or h in str(r.headers) for h in sig.get('headers', [])):
                        results.append({"ip": str(ip), "app": app, "cves": sig['cves']})
                        break
                    if any(p in r.text for p in sig.get('paths', [])):
                        results.append({"ip": str(ip), "app": app, "cves": sig['cves']})
                        break
                except:
                    continue
        return results

    def run_scan(self, cidr):
        network = ipaddress.ip_network(cidr)
        findings = []
        with ThreadPoolExecutor(max_workers=self.config['scan_settings']['concurrency']) as executor:
            futures = [executor.submit(self.fingerprint_target, ip) for ip in network]
            for f in futures:
                res = f.result()
                if res: findings.extend(res)
        return findings