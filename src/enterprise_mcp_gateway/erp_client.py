"""Typed async HTTP client communicating with the upstream ERP/CRM REST service."""

from __future__ import annotations

from typing import Any

import httpx

from enterprise_mcp_gateway.schemas import CustomerRecord, OrderRecord, QuoteRecord


class ErpUpstreamError(Exception):
    """Raised when the upstream ERP/CRM service returns a non-2xx error."""


class ErpRestClient:
    """Async REST client supporting both live HTTP endpoints and ASGI test transports."""

    def __init__(
        self,
        *,
        base_url: str = "http://mock-erp.internal",
        transport: httpx.AsyncBaseTransport | None = None,
        timeout_seconds: float = 10.0,
    ) -> None:
        self._client = httpx.AsyncClient(
            base_url=base_url.rstrip("/"),
            transport=transport,
            timeout=timeout_seconds,
        )

    async def aclose(self) -> None:
        await self._client.aclose()

    async def list_customers(
        self, *, region: str | None = None, limit: int = 20
    ) -> list[CustomerRecord]:
        params: dict[str, Any] = {"limit": limit}
        if region:
            params["region"] = region
        resp = await self._client.get("/api/v1/customers", params=params)
        self._raise_for_status(resp)
        return [CustomerRecord.model_validate(item) for item in resp.json()]

    async def get_customer(self, customer_id: str) -> CustomerRecord:
        resp = await self._client.get(f"/api/v1/customers/{customer_id}")
        self._raise_for_status(resp)
        return CustomerRecord.model_validate(resp.json())

    async def list_quotes(self, *, customer_id: str | None = None) -> list[QuoteRecord]:
        params: dict[str, Any] = {}
        if customer_id:
            params["customer_id"] = customer_id
        resp = await self._client.get("/api/v1/quotes", params=params)
        self._raise_for_status(resp)
        return [QuoteRecord.model_validate(item) for item in resp.json()]

    async def create_quote(
        self,
        *,
        customer_id: str,
        currency: str,
        amount: float,
        summary: str,
        created_by: str,
    ) -> QuoteRecord:
        resp = await self._client.post(
            "/api/v1/quotes",
            json={
                "customer_id": customer_id,
                "currency": currency,
                "amount": amount,
                "summary": summary,
                "created_by": created_by,
            },
        )
        self._raise_for_status(resp)
        return QuoteRecord.model_validate(resp.json())

    async def get_order(self, order_id: str) -> OrderRecord:
        resp = await self._client.get(f"/api/v1/orders/{order_id}")
        self._raise_for_status(resp)
        return OrderRecord.model_validate(resp.json())

    async def update_order_status(
        self, *, order_id: str, new_status: str, reason: str
    ) -> OrderRecord:
        resp = await self._client.patch(
            f"/api/v1/orders/{order_id}/status",
            json={"new_status": new_status, "reason": reason},
        )
        self._raise_for_status(resp)
        return OrderRecord.model_validate(resp.json())

    @staticmethod
    def _raise_for_status(resp: httpx.Response) -> None:
        if resp.is_error:
            raise ErpUpstreamError(f"Upstream ERP error HTTP {resp.status_code}: {resp.text[:200]}")
