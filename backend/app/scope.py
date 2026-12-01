from urllib.parse import urlparse
import ipaddress
import re

class ScopeManager:
    """
    Very important safety component.
    Only allows scanning of authorised / safe targets.
    """

    FORBIDDEN_HOSTS = {
        "localhost", "127.0.0.1", "0.0.0.0",
        "::1", "169.254.169.254"   # AWS metadata etc.
    }

    @staticmethod
    def is_valid_target(url: str) -> tuple[bool, str]:
        try:
            parsed = urlparse(url if "://" in url else f"https://{url}")
            host = parsed.hostname

            if not host:
                return False, "Invalid URL - no hostname found"

            # Block private / local addresses for safety during development
            try:
                ip = ipaddress.ip_address(host)
                if ip.is_private or ip.is_loopback or ip.is_link_local:
                    return False, "Private/loopback addresses are not allowed in this version"
            except ValueError:
                # It is a domain name, continue
                pass

            if host.lower() in ScopeManager.FORBIDDEN_HOSTS:
                return False, f"Host '{host}' is forbidden"

            # Basic domain validation
            if not re.match(r"^[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$", host):
                return False, "Hostname does not look like a valid domain"

            return True, "Target is within allowed scope"

        except Exception as e:
            return False, f"Validation error: {str(e)}"