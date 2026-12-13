"""Unit tests for recursive PII/secret scrubbing and deterministic token-bucket rate limiting."""

from __future__ import annotations

from enterprise_mcp_gateway.pii import scrub_text, scrub_value
from enterprise_mcp_gateway.rate_limit import TokenBucketRateLimiter


def test_pii_scrubber_redacts_emails_phones_ibans_tokens_and_sensitive_keys() -> None:
    raw_text = (
        "Contact jane.doe@example.org or +971 50 123 4567 with IBAN DE89370400440532013000 "
        "and header Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig"
    )
    cleaned = scrub_text(raw_text)
    assert "jane.doe@example.org" not in cleaned
    assert "123 4567" not in cleaned
    assert "DE89370400440532013000" not in cleaned
    assert "eyJhbGciOiJIUzI1NiJ9" not in cleaned
    assert "[REDACTED_EMAIL]" in cleaned
    assert "[REDACTED_PHONE]" in cleaned
    assert "[REDACTED_IBAN]" in cleaned
    assert "[REDACTED_TOKEN]" in cleaned

    nested = scrub_value(
        {
            "customer_id": "CUST-1001",
            "contact_email": "buyer@northwind.example",
            "authorization": "Bearer secret-jwt",
            "notes": ["Call +44 20 7946 0958 for delivery slot"],
        }
    )
    assert nested["customer_id"] == "CUST-1001"
    assert nested["contact_email"] == "[REDACTED]"
    assert nested["authorization"] == "[REDACTED]"
    assert "7946" not in nested["notes"][0]


def test_token_bucket_rate_limiter_blocks_burst_and_refills_over_time() -> None:
    now = [100.0]
    limiter = TokenBucketRateLimiter(capacity=2, window_seconds=10.0, clock=lambda: now[0])

    r1 = limiter.check("tenant:user:erp_list_customers")
    r2 = limiter.check("tenant:user:erp_list_customers")
    r3 = limiter.check("tenant:user:erp_list_customers")

    assert r1.allowed is True
    assert r2.allowed is True
    assert r3.allowed is False
    assert r3.retry_after_seconds > 0.0

    # Advance clock by 5 seconds -> 1 token refilled (capacity 2 / 10s = 0.2 tok/s).
    now[0] += 5.0
    r4 = limiter.check("tenant:user:erp_list_customers")
    assert r4.allowed is True
