import ipaddress
from fastapi import Request
from app.core.config import settings


def is_trusted_proxy(peer_ip: str) -> bool:
    trusted = settings.trusted_proxy_set
    if not trusted:
        return False
    if peer_ip in trusted:
        return True
    try:
        addr = ipaddress.ip_address(peer_ip)
    except ValueError:
        return False
    for entry in trusted:
        if "/" in entry:
            try:
                if addr in ipaddress.ip_network(entry, strict=False):
                    return True
            except ValueError:
                continue
    return False


def get_client_ip(request: Request) -> str:
    peer_ip = request.client.host if request.client else "unknown"
    if is_trusted_proxy(peer_ip):
        forwarded = request.headers.get("x-forwarded-for", "")
        if forwarded:
            client_ip = forwarded.split(",")[0].strip()
            if client_ip:
                return client_ip
    return peer_ip
