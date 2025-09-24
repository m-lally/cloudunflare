# --- IMMEDIATE DIAGNOSTIC PRINT ---
# If you see this, the Python interpreter is at least starting to read the script.
print("--- Script execution initiated ---")

import socket
import dns.resolver
import ipaddress
import logging
import argparse
import sys
# import requests # For potential future HTTP probes, not directly used in core logic yet

# --- Configuration ---
# Configure logging for diagnostic reports
# Ensure logging goes to stdout by default
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s',
    handlers=[
        logging.StreamHandler(sys.stdout) # Explicitly log to standard output
    ]
)
logger = logging.getLogger(__name__)

# A more comprehensive (but still illustrative) list of Cloudflare IP ranges.
# In a real-world scenario, you would fetch these dynamically from Cloudflare's official API
# or a regularly updated source. This list is NOT exhaustive or guaranteed to be current.
CLOUDFLARE_IPV4_RANGES = [
    '103.21.244.0/22', '103.22.200.0/22', '103.31.4.0/22', '104.16.0.0/12',
    '108.162.192.0/18', '131.0.72.0/22', '141.101.64.0/18', '162.158.0.0/15',
    '172.64.0.0/13', '173.245.48.0/20', '188.114.96.0/20', '190.93.240.0/20',
    '197.234.240.0/22', '198.41.128.0/17'
]
CLOUDFLARE_IPV6_RANGES = [
    '2400:cb00::/32', '2405:b500::/32', '2405:8100::/32', '2606:4700::/32',
    '2803:f800::/32', '2a06:98c0::/29', '2c0f:f248::/32'
]

COMMON_SUBDOMAINS = [
    "www", "mail", "ftp", "dev", "blog", "admin", "cpanel", "test",
    "webmail", "ns1", "ns2", "api", "vpn", "cdn", "status", "shop", "portal"
]

class CloudUnflareScanner:
    """
    A class to encapsulate methods for identifying a server's origin IP
    when it is potentially hidden behind Cloudflare.
    """

    def __init__(self):
        """
        Initializes the scanner, pre-parsing Cloudflare IP ranges for efficiency.
        """
        self.cf_ipv4_networks = [ipaddress.ip_network(r) for r in CLOUDFLARE_IPV4_RANGES]
        self.cf_ipv6_networks = [ipaddress.ip_network(r) for r in CLOUDFLARE_IPV6_RANGES]
        self.found_origin_ips = set() # To store unique potential origin IPs

    def _is_ip_in_cloudflare_range(self, ip_address_str):
        """
        Checks if a given IP address belongs to Cloudflare's known ranges.
        Uses ipaddress module for accurate subnet matching.
        """
        try:
            ip_obj = ipaddress.ip_address(ip_address_str)
            if ip_obj.version == 4:
                return any(ip_obj in net for net in self.cf_ipv4_networks)
            elif ip_obj.version == 6:
                return any(ip_obj in net for net in self.cf_ipv6_networks)
            return False
        except ipaddress.AddressValueError:
            logger.warning(f"Invalid IP address format: {ip_address_str}")
            return False
        except Exception as e:
            logger.error(f"Error checking IP against Cloudflare ranges ({ip_address_str}): {e}")
            return False

    def _add_potential_origin_ip(self, ip, method):
        """Helper to add unique IPs to the found_origin_ips set and log."""
        if not self._is_ip_in_cloudflare_range(ip):
            if ip not in self.found_origin_ips:
                self.found_origin_ips.add(ip)
                logger.info(f"[!!!] Potential Origin IP Found ({method}): {ip}")
            else:
                logger.debug(f"Duplicate potential origin IP found: {ip} (from {method})")
        else:
            logger.info(f"Detected Cloudflare IP: {ip} (from {method}) - expected for proxied traffic.")

    def _resolve_dns_records(self, hostname, rdtype):
        """
        Helper to resolve DNS records and handle exceptions, compatible with older dnspython.
        """
        try:
            return dns.resolver.resolve(hostname, rdtype)
        except dns.resolver.NXDOMAIN:
            # Domain does not exist
            return []
        except dns.resolver.NoAnswer:
            # Domain exists, but no records of this type
            return []
        except dns.resolver.NoNameservers:
            # No nameservers could be reached for the query
            logger.warning(f"No nameservers found or reachable for {hostname} ({rdtype}).")
            return []
        except dns.resolver.Timeout:
            logger.warning(f"DNS query for {hostname} ({rdtype}) timed out.")
            return []
        except Exception as e:
            logger.error(f"Unexpected DNS resolution error for {hostname} ({rdtype}): {e}")
            return []


    def check_initial_dns_status(self, domain):
        """
        Performs an initial DNS lookup to determine if the domain is likely
        behind Cloudflare.
        Returns True if likely protected, False otherwise.
        """
        logger.info(f"[*] Initial DNS check for {domain}...")

        ipv4_answers = self._resolve_dns_records(domain, 'A')
        ipv4_ips = [str(rdata) for rdata in ipv4_answers]

        ipv6_answers = self._resolve_dns_records(domain, 'AAAA')
        ipv6_ips = [str(rdata) for rdata in ipv6_answers]

        all_current_ips = ipv4_ips + ipv6_ips

        if not all_current_ips:
            logger.warning(f"No A/AAAA DNS records found for {domain}. Cannot proceed.")
            return False

        logger.info(f"Current resolved IPs for {domain}: {', '.join(all_current_ips)}")

        # Determine if all resolved IPs are Cloudflare IPs
        is_cf_protected = all(self._is_ip_in_cloudflare_range(ip) for ip in all_current_ips)

        if is_cf_protected:
            logger.info(f"Domain {domain} appears to be fully protected by Cloudflare.")
            return True
        else:
            for ip in all_current_ips:
                if not self._is_ip_in_cloudflare_range(ip):
                    self._add_potential_origin_ip(ip, "Direct DNS (Not Cloudflare)")
            logger.warning(f"Domain {domain} does NOT appear to be fully behind Cloudflare (direct origin IP(s) potentially visible).")
            return False # Not fully protected, so origin might be directly visible


    def check_subdomains(self, domain, subdomains_list):
        """
        Iterates through common subdomains to find those not proxied by Cloudflare.
        """
        logger.info(f"[*] Checking common subdomains for {domain}...")
        for sub in subdomains_list:
            subdomain = f"{sub}.{domain}"

            # Prioritize A records for subdomains as they are most common for web servers
            ipv4_answers = self._resolve_dns_records(subdomain, 'A')
            if ipv4_answers:
                for rdata in ipv4_answers:
                    self._add_potential_origin_ip(str(rdata), f"Subdomain: {subdomain} (A)")
            else:
                # Also try AAAA if no A records found
                ipv6_answers = self._resolve_dns_records(subdomain, 'AAAA')
                if ipv6_answers:
                    for rdata in ipv6_answers:
                        self._add_potential_origin_ip(str(rdata), f"Subdomain: {subdomain} (AAAA)")
                else:
                    logger.debug(f"No A/AAAA records found for subdomain: {subdomain}")

    def check_mx_records(self, domain):
        """
        Checks MX (Mail Exchange) records. Mail servers might sometimes expose origin IPs.
        """
        logger.info(f"[*] Checking MX records for {domain}...")
        answers = self._resolve_dns_records(domain, 'MX')

        if not answers:
            logger.info(f"No MX records found for {domain}.")
            return

        for rdata in answers:
            mail_server_hostname = str(rdata.exchange).rstrip('.')
            logger.info(f"    - Found MX record: {mail_server_hostname}")
            try:
                # Resolve the mail server hostname to an IP
                mail_server_ip = socket.gethostbyname(mail_server_hostname)
                logger.debug(f"      - Mail server IP resolved to: {mail_server_ip}")
                self._add_potential_origin_ip(mail_server_ip, f"MX Record: {mail_server_hostname}")
            except socket.gaierror:
                logger.warning(f"      - Could not resolve mail server hostname: {mail_server_hostname}")
            except Exception as e:
                logger.warning(f"      - Error resolving MX server IP for {mail_server_hostname}: {e}")

    def check_ns_records(self, domain):
        """
        Checks NS (Name Server) records. While often Cloudflare's, sometimes
        older NS records or other related NS servers might point to origin.
        """
        logger.info(f"[*] Checking NS records for {domain}...")
        answers = self._resolve_dns_records(domain, 'NS')

        if not answers:
            logger.info(f"No NS records found for {domain}.")
            return

        for rdata in answers:
            ns_hostname = str(rdata).rstrip('.')
            logger.info(f"    - Found NS record: {ns_hostname}")
            try:
                # Resolve the name server hostname to an IP
                ns_ip = socket.gethostbyname(ns_hostname)
                logger.debug(f"      - NS server IP resolved to: {ns_ip}")
                self._add_potential_origin_ip(ns_ip, f"NS Record: {ns_hostname}")
            except socket.gaierror:
                logger.warning(f"      - Could not resolve NS server hostname: {ns_hostname}")
            except Exception as e:
                logger.warning(f"      - Error resolving NS server IP for {ns_hostname}: {e}")


    def _conceptual_check_historical_dns(self, domain):
        """
        Conceptual function for querying historical DNS records from third-party APIs.
        This part requires actual integration with external services and API keys.
        """
        logger.info(f"[*] Checking historical DNS records for {domain} (conceptual - requires external API)...")
        logger.info("    - This would involve querying services like SecurityTrails, CompleteDNS, or similar.")
        logger.info("    - Look for A/AAAA records that existed for the domain BEFORE it used Cloudflare.")
        logger.info("    - Example: old_ips = external_api_for_historical_dns.get_history(domain)")
        logger.info("    - Then iterate through old_ips and use self._add_potential_origin_ip(ip, 'Historical DNS')")
        # Example placeholder if you had an API client
        # try:
        #     # Replace with actual API call and parsing
        #     response = requests.get(f"https://api.example.com/historical_dns?domain={domain}&key=YOUR_API_KEY")
        #     response.raise_for_status() # Raise HTTPError for bad responses (4xx or 5xx)
        #     data = response.json()
        #     # Assume 'data' contains a list of historical IPs
        #     for ip in data.get('ips', []):
        #         self._add_potential_origin_ip(ip, "Historical DNS")
        # except requests.exceptions.RequestException as req_e:
        #     logger.warning(f"Failed to fetch historical DNS for {domain}: {req_e}")
        # except Exception as e:
        #     logger.warning(f"Error processing historical DNS data for {domain}: {e}")

    def _conceptual_check_ssl_certificates(self, domain):
        """
        Conceptual function for querying SSL certificate transparency logs.
        Certificates can sometimes list associated IPs or subdomains not behind Cloudflare.
        This part requires actual integration with external services and API keys.
        """
        logger.info(f"[*] Checking SSL certificate transparency logs for {domain} (conceptual - requires external API)...")
        logger.info("    - This would involve querying services like Censys.io, CRT.sh, or other certificate log APIs.")
        logger.info("    - Look for certificates issued to the domain or its subdomains that might reveal origin IPs.")
        logger.info("    - Example: cert_ips = ssl_cert_transparency_api.get_ips_from_certs(domain)")
        logger.info("    - Then iterate through cert_ips and use self._add_potential_origin_ip(ip, 'SSL Certificate')")
        # Example placeholder if you had an API client
        # try:
        #     # Replace with actual API call and parsing
        #     response = requests.get(f"https://api.censys.io/v1/search/certificates?q={domain}&key=YOUR_CENSYS_KEY")
        #     response.raise_for_status()
        #     data = response.json()
        #     # Assume 'data' contains IPs associated with certificates
        #     for ip_info in data.get('results', []):
        #         for ip in ip_info.get('ip_addresses', []):
        #             self._add_potential_origin_ip(ip, "SSL Certificate")
        # except requests.exceptions.RequestException as req_e:
        #     logger.warning(f"Failed to fetch SSL cert data for {domain}: {req_e}")
        # except Exception as e:
        #     logger.warning(f"Error processing SSL cert data for {domain}: {e}")

    def run_scan(self, target_domain, enable_conceptual_checks=False):
        """
        Executes the full suite of reconnaissance checks.
        """
        self.found_origin_ips.clear() # Clear results from previous runs

        logger.info(f"\n=== Starting CloudUnflare Reconnaissance for {target_domain} ===")

        # Step 1: Initial DNS check for Cloudflare presence
        # This will add direct IPs if they are not behind Cloudflare
        is_cf_protected = self.check_initial_dns_status(target_domain)

        # If the domain is not protected by CF and we haven't found any non-CF IPs,
        # it means there's nothing to "unflare" or the domain itself is unresolvable.
        if not is_cf_protected and not self.found_origin_ips:
            logger.info("Domain does not appear to be behind Cloudflare or no A/AAAA records found.")
            logger.info("Reconnaissance complete (no hidden origin to 'unflare' or domain is unreachable).")
            return

        logger.info("\n--- Performing Detailed Reconnaissance ---")
        self.check_subdomains(target_domain, COMMON_SUBDOMAINS)
        self.check_mx_records(target_domain)
        self.check_ns_records(target_domain)

        if enable_conceptual_checks:
            self._conceptual_check_historical_dns(target_domain)
            self._conceptual_check_ssl_certificates(target_domain)
        else:
            logger.info("\n(Skipping conceptual checks for historical DNS and SSL certificates. "
                        "Use --enable-conceptual-checks to include them, noting external API requirements.)")

        logger.info(f"\n=== Reconnaissance Complete for {target_domain} ===")
        if self.found_origin_ips:
            logger.info("--- Potential Origin IPs Discovered ---")
            for ip in sorted(list(self.found_origin_ips)):
                logger.info(f"  - {ip}")
            logger.info("\nRemember: Always verify these IPs and ensure you have permission before further action.")
        else:
            logger.info("No potential hidden origin IPs were found using the enabled techniques.")
            logger.info("This could mean the server is well-secured, or more advanced techniques are needed.")

def main():
    # Immediate print to confirm main execution
    print("--- Entering main() function ---")
    parser = argparse.ArgumentParser(
        description="CloudUnflare: A conceptual tool to find origin IPs behind Cloudflare.",
        formatter_class=argparse.RawTextHelpFormatter
    )
    parser.add_argument(
        "domain",
        help="The target domain to scan (e.g., example.com)."
    )
    parser.add_argument(
        "--enable-conceptual-checks",
        action="store_true",
        help=(
            "Enable conceptual checks for historical DNS and SSL certificates.\n"
            "Note: These require external API integrations (not implemented in this script)\n"
            "and may incur costs or require API keys."
        )
    )
    parser.add_argument(
        "-v", "--verbose",
        action="store_true",
        help="Enable verbose output (DEBUG level logging)."
    )

    args = parser.parse_args()

    if args.verbose:
        logger.setLevel(logging.DEBUG)
        logger.debug("Verbose logging enabled.")

    scanner = CloudUnflareScanner()
    scanner.run_scan(args.domain, args.enable_conceptual_checks)

if __name__ == "__main__":
    try:
        main()
    except SystemExit:
        # This is raised by argparse if arguments are incorrect (e.g., no domain)
        pass # Argparse itself prints usage/error, so we just exit cleanly
    except Exception as e:
        # Catch any other unexpected errors at the top level
        logger.critical(f"An unhandled error occurred: {e}", exc_info=True)
        sys.exit(1)