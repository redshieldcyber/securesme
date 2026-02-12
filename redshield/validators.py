"""
RedShield Cyber - Input Validators
Essential security without over-engineering
"""

import re
import ipaddress
import socket

# ====================================================================================
# EXCEPTIONS
# ====================================================================================

class ValidationError(Exception):
    """Raised when validation fails"""
    pass

# ====================================================================================
# BLOCKED IP RANGES
# ====================================================================================

BLOCKED_NETWORKS = [
    ipaddress.ip_network("127.0.0.0/8"),      # Localhost
    ipaddress.ip_network("10.0.0.0/8"),       # Private
    ipaddress.ip_network("172.16.0.0/12"),    # Private
    ipaddress.ip_network("192.168.0.0/16"),   # Private
    ipaddress.ip_network("169.254.0.0/16"),   # Link-local (AWS metadata)
]

# ====================================================================================
# TARGET VALIDATION
# ====================================================================================

def validate_scan_target(target: str) -> str:
    """
    Validate scan target (domain only, no IPs)
    
    Blocks:
    - Private/internal IPs
    - Command injection
    - Path traversal
    - Invalid domains
    
    Returns:
        Validated, lowercase domain
    
    Raises:
        ValidationError if invalid
    """
    
    # Length check
    if not target or len(target) > 253:
        raise ValidationError("Invalid target length")
    
    target = target.strip().lower()
    
    # Remove http:// or https:// if present
    if target.startswith('http://'):
        target = target[7:]
    elif target.startswith('https://'):
        target = target[8:]
    
    # Remove trailing slashes and paths
    target = target.split('/')[0]
    
    # Dangerous characters (command injection)
    if any(c in target for c in [';', '&', '|', '$', '`', '\n', '\r', '<', '>', '(', ')']):
        raise ValidationError("Invalid characters in target")
    
    # Block direct IP addresses
    try:
        ip = ipaddress.ip_address(target)
        raise ValidationError("IP addresses not allowed - use domain names")
    except ValueError:
        pass  # Not an IP, continue
    
    # Basic domain format
    if not re.match(r'^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$', target):
        raise ValidationError("Invalid domain format")
    
    # DNS resolution check (prevent internal network scanning)
    try:
        resolved_ip = socket.gethostbyname(target)
        ip_obj = ipaddress.ip_address(resolved_ip)
        
        for network in BLOCKED_NETWORKS:
            if ip_obj in network:
                raise ValidationError(f"Domain resolves to private network")
    
    except socket.gaierror:
        raise ValidationError("Domain does not resolve")
    
    except Exception as e:
        raise ValidationError(f"DNS check failed: {str(e)}")
    
    return target

# ====================================================================================
# FILENAME VALIDATION
# ====================================================================================

def validate_filename(filename: str) -> str:
    """
    Validate filename for download endpoint
    
    Prevents:
    - Path traversal (../)
    - Directory access (/ or \\)
    - Special characters
    
    Returns:
        Safe filename
    
    Raises:
        ValidationError if invalid
    """
    
    # Basic checks
    if not filename or len(filename) > 100:
        raise ValidationError("Invalid filename length")
    
    # Block path traversal
    if '..' in filename or '/' in filename or '\\' in filename:
        raise ValidationError("Path traversal attempt detected")
    
    # Only allow: alphanumeric, dash, underscore, dot (dots in stem needed for domain names)
    # Note: '..' traversal is already blocked above
    if not re.match(r'^[a-zA-Z0-9_.\-]+\.(pdf|PDF)$', filename):
        raise ValidationError("Invalid filename format")
    
    return filename