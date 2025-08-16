import zapv2
import time
import sys
import logging
from urllib.parse import urlparse
import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

# Configure logging for debugging and output
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')
logger = logging.getLogger(__name__)

class WebVulnScanner:
    def __init__(self, target_url="http://testphp.vulnweb.com", zap_port=8080, zap_api_key=''):
        """Initialize scanner with hardcoded target URL, ZAP port, and API key."""
        self.target_url = target_url
        self.parsed_url = urlparse(target_url)
        self.zap_port = zap_port
        self.zap_api_key = zap_api_key
        # Initialize ZAP client with retry mechanism
        self.zap = zapv2.ZAPv2(
            proxies={'http': f'http://127.0.0.1:{zap_port}', 'https': f'http://127.0.0.1:{zap_port}'},
            apikey=zap_api_key
        )
        # Set up requests session with retries and longer timeout
        self.session = requests.Session()
        retries = Retry(total=5, backoff_factor=1, status_forcelist=[502, 503, 504])
        self.session.mount('http://', HTTPAdapter(max_retries=retries))
        logger.info(f"Initialized scanner for {self.target_url} with ZAP proxy on port {zap_port}")

    def validate_url(self):
        """Validate the target URL."""
        if not self.target_url.startswith(('http://', 'https://')):
            logger.error("Target URL must start with http:// or https://")
            sys.exit(1)
        try:
            response = self.session.get(self.target_url, timeout=10)
            if response.status_code >= 400:
                logger.error(f"URL {self.target_url} returned status code {response.status_code}")
                sys.exit(1)
            logger.info(f"URL {self.target_url} is accessible")
        except requests.RequestException as e:
            logger.error(f"Failed to access {self.target_url}: {e}")
            sys.exit(1)

    def start_zap(self):
        """Check if ZAP is running and API is accessible."""
        try:
            # Test basic connectivity
            response = self.session.get(f'http://127.0.0.1:{self.zap_port}', timeout=10)
            logger.info(f"ZAP proxy responded on port {self.zap_port} with status {response.status_code}")
            # Test API endpoint
            api_url = f'http://127.0.0.1:{self.zap_port}/JSON/core/view/version/'
            if self.zap_api_key:
                api_url += f'?apikey={self.zap_api_key}'
            response = self.session.get(api_url, timeout=10)
            if response.status_code == 200:
                logger.info(f"ZAP API accessible: {response.json()}")
            else:
                logger.error(f"ZAP API returned status {response.status_code}")
                sys.exit(1)
            version = self.zap.core.version
            logger.info(f"ZAP version {version}")
        except (requests.RequestException, Exception) as e:
            logger.error(f"ZAP is not running or API inaccessible on port {self.zap_port}: {e}")
            sys.exit(1)

    def spider(self):
        """Crawl the target site."""
        logger.info(f"Starting spider on {self.target_url}")
        try:
            scan_id = self.zap.spider.scan(self.target_url)
            time.sleep(3)
            while int(self.zap.spider.status(scan_id)) < 100:
                progress = self.zap.spider.status(scan_id)
                logger.debug(f"Spider progress: {progress}%")
                time.sleep(3)
            logger.info("Spidering completed")
            return self.zap.spider.results()
        except Exception as e:
            logger.error(f"Spidering failed: {e}")
            sys.exit(1)

    def active_scan(self):
        """Perform active vulnerability scan."""
        logger.info(f"Starting active scan on {self.target_url}")
        try:
            scan_id = self.zap.ascan.scan(self.target_url)
            time.sleep(3)
            while int(self.zap.ascan.status(scan_id)) < 100:
                progress = self.zap.ascan.status(scan_id)
                logger.debug(f"Active scan progress: {progress}%")
                time.sleep(5)
            logger.info("Active scan completed")
            return self.zap.core.alerts(baseurl=self.target_url)
        except Exception as e:
            logger.error(f"Active scan failed: {e}")
            sys.exit(1)

    def generate_report(self, alerts):
        """Generate a concise report of vulnerabilities."""
        report = f"# Vulnerability Scan Report for {self.target_url}\n"
        report += f"Generated on: {time.strftime('%Y-%m-%d %H:%M:%S')}\n"
        report += "=" * 50 + "\n\n"

        # Add summary of vulnerability counts
        risk_counts = {'High': 0, 'Medium': 0, 'Low': 0, 'Informational': 0}
        for alert in alerts:
            risk = alert.get('risk', 'Informational')
            if risk in risk_counts:
                risk_counts[risk] += 1
        report += "Summary of Vulnerabilities:\n"
        for risk, count in risk_counts.items():
            report += f"- {risk}: {count}\n"
        report += "\n"

        if not alerts:
            report += "No vulnerabilities detected.\n"
        else:
            risk_levels = {'High': [], 'Medium': [], 'Low': [], 'Informational': []}
            for alert in alerts:
                risk = alert.get('risk', 'Informational')
                if risk in risk_levels:
                    risk_levels[risk].append(alert)
                else:
                    risk_levels['Informational'].append(alert)

            for risk, alerts in risk_levels.items():
                if alerts:
                    report += f"## {risk} Risk Vulnerabilities\n"
                    for alert in alerts:
                        report += f"- **{alert['alert']}**\n"
                        report += f"  - URL: {alert['url']}\n"
                        report += f"  - Description: {alert['description'][:200]}...\n"
                        report += f"  - Solution: {alert['solution'][:200]}...\n"
                        report += "\n"

        return report

    def save_report(self, report, output_file="vuln_report.txt"):
        """Save the report to a file."""
        try:
            with open(output_file, 'w') as f:
                f.write(report)
            logger.info(f"Report saved to {output_file}")
        except Exception as e:
            logger.error(f"Failed to save report: {e}")

    def run(self):
        """Execute the full scan process."""
        self.validate_url()
        self.start_zap()
        self.spider()
        alerts = self.active_scan()
        report = self.generate_report(alerts)
        self.save_report(report)

def main():
    try:
        # Update zap_api_key if required
        scanner = WebVulnScanner(zap_api_key='')  # Set your API key here if needed
        scanner.run()
    except Exception as e:
        logger.error(f"Scan failed: {e}")
        sys.exit(1)

if __name__ == "__main__":
    main()