# Excerpt from the private MailSentinel repository, shown for evaluation only.
# Not runnable on its own: imports private modules. All rights reserved.

"""Bounded DNS resolver excerpt: CNAME chain validation, UDP-to-TCP fallback, wire-size cap.

Includes the live AWS Fargate runtime fix: removed the unsupported ``max_size`` kwarg on
``dns.query.udp()`` while preserving EDNS payload capping, explicit ``dns.flags.TC`` TCP
fallback under the shared per-scan deadline, and post-receive wire-length enforcement.
"""

import time

import dns.exception
import dns.flags
import dns.message
import dns.query
import dns.rdatatype
import dns.resolver

from app.dns_analyzer.names import validate_query_name
from app.dns_analyzer.types import Answer


class DnspythonResolverExcerpt:
    """Queries only the configured recursive resolver within strict time/query/byte budgets."""

    def __init__(
        self,
        *,
        timeout: float = 2.0,
        max_response_bytes: int = 4096,
        max_depth: int = 3,
        max_queries: int = 32,
        scan_timeout: float = 30.0,
        nameservers: list[str] | None = None,
        port: int = 53,
        clock=None,
        deadline: float | None = None,
    ) -> None:
        self.timeout = timeout
        self.max_response_bytes = max_response_bytes
        self.max_depth = max_depth
        self.max_queries = max_queries
        self.scan_timeout = scan_timeout
        self._nameservers = nameservers
        self._port = port
        self._clock = clock or time.monotonic
        self._deadline = deadline
        self.query_count = 0

    def remaining_seconds(self) -> float | None:
        if self._deadline is None:
            return None
        return max(0.0, self._deadline - self._clock())

    def _exchange(self, name: str, rdtype: str, timeout: float):
        if self._nameservers:
            nameserver = self._nameservers[0]
        else:
            resolver = dns.resolver.Resolver()
            if not resolver.nameservers:
                return None
            nameserver = resolver.nameservers[0]
        try:
            query = dns.message.make_query(
                name,
                rdtype,
                use_edns=True,
                payload=min(self.max_response_bytes, 1232),
            )
            response = dns.query.udp(
                query,
                nameserver,
                timeout=timeout,
                port=self._port,
            )
            if response.flags & dns.flags.TC:
                remaining = self.remaining_seconds()
                tcp_timeout = (
                    timeout
                    if remaining is None
                    else min(timeout, max(remaining, 0.001))
                )
                response = dns.query.tcp(
                    query,
                    nameserver,
                    timeout=tcp_timeout,
                    port=self._port,
                )
            if len(response.to_wire()) > self.max_response_bytes:
                return "OVERSIZE"
            return response
        except (dns.exception.DNSException, OSError):
            return None


def _validated_chain_names(message, queried_name: str) -> set[str]:
    """Validate every CNAME hop in the DNS response against internal/reserved targets."""
    allowed = {queried_name.lower().rstrip(".")}
    changed = True
    while changed:
        changed = False
        for rrset in message.answer:
            owner = rrset.name.to_text(omit_final_dot=True).lower()
            if rrset.rdtype != dns.rdatatype.CNAME or owner not in allowed:
                continue
            target = rrset[0].target.to_text(omit_final_dot=True).lower()
            target = validate_query_name(target)
            if target not in allowed:
                allowed.add(target)
                changed = True
    return allowed
