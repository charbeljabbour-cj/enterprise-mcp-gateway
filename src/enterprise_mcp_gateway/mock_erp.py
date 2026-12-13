"""Synthetic B2B ERP/CRM REST service built with FastAPI for offline integration testing."""

from __future__ import annotations

import uuid

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, ConfigDict, Field

from enterprise_mcp_gateway.schemas import CustomerRecord, OrderRecord, QuoteRecord


class _QuoteCreateBody(BaseModel):
    model_config = ConfigDict(extra="forbid")

    customer_id: str
    currency: str = Field(pattern=r"^[A-Z]{3}$")
    amount: float = Field(gt=0.0)
    summary: str
    created_by: str


class _OrderStatusPatchBody(BaseModel):
    model_config = ConfigDict(extra="forbid")

    new_status: str
    reason: str


def create_mock_erp_app() -> FastAPI:
    """Create a fresh in-memory synthetic ERP/CRM FastAPI application."""
    app = FastAPI(title="Synthetic ERP/CRM Service", version="0.1.0")

    customers: dict[str, CustomerRecord] = {
        "CUST-1001": CustomerRecord(
            customer_id="CUST-1001",
            company_name="Northwind Valves Ltd",
            region="EMEA",
            account_tier="enterprise",
            contact_email="procurement@northwind-valves.example",
            credit_limit_usd=250000.0,
        ),
        "CUST-1002": CustomerRecord(
            customer_id="CUST-1002",
            company_name="Meridian Hydraulics Co",
            region="APAC",
            account_tier="strategic",
            contact_email="orders@meridian-hydraulics.example",
            credit_limit_usd=400000.0,
        ),
        "CUST-1003": CustomerRecord(
            customer_id="CUST-1003",
            company_name="Cedar Industrial Supply",
            region="NA",
            account_tier="midmarket",
            contact_email="buyers@cedar-supply.example",
            credit_limit_usd=120000.0,
        ),
    }

    quotes: dict[str, QuoteRecord] = {
        "QT-5001": QuoteRecord(
            quote_id="QT-5001",
            customer_id="CUST-1001",
            currency="USD",
            amount=18500.0,
            status="open",
            summary="Stainless gate valves annual replenishment",
            created_by="sales.bot@example.internal",
        ),
        "QT-5002": QuoteRecord(
            quote_id="QT-5002",
            customer_id="CUST-1002",
            currency="EUR",
            amount=42000.0,
            status="approved",
            summary="Hydraulic manifold retrofit bundle",
            created_by="ops.lead@example.internal",
        ),
    }

    orders: dict[str, OrderRecord] = {
        "ORD-9001": OrderRecord(
            order_id="ORD-9001",
            customer_id="CUST-1001",
            quote_id="QT-5001",
            currency="USD",
            total_amount=18500.0,
            status="confirmed",
            promised_ship_date="2026-12-20",
        ),
        "ORD-9002": OrderRecord(
            order_id="ORD-9002",
            customer_id="CUST-1002",
            quote_id="QT-5002",
            currency="EUR",
            total_amount=42000.0,
            status="in_production",
            promised_ship_date="2026-12-28",
        ),
    }

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/api/v1/customers", response_model=list[CustomerRecord])
    def list_customers(region: str | None = None, limit: int = 20) -> list[CustomerRecord]:
        items = list(customers.values())
        if region:
            items = [c for c in items if c.region.lower() == region.lower()]
        return items[: max(1, min(limit, 100))]

    @app.get("/api/v1/customers/{customer_id}", response_model=CustomerRecord)
    def get_customer(customer_id: str) -> CustomerRecord:
        record = customers.get(customer_id)
        if record is None:
            raise HTTPException(status_code=404, detail=f"Customer '{customer_id}' not found.")
        return record

    @app.get("/api/v1/quotes", response_model=list[QuoteRecord])
    def list_quotes(customer_id: str | None = None) -> list[QuoteRecord]:
        items = list(quotes.values())
        if customer_id:
            items = [q for q in items if q.customer_id == customer_id]
        return items

    @app.post("/api/v1/quotes", response_model=QuoteRecord, status_code=201)
    def create_quote(body: _QuoteCreateBody) -> QuoteRecord:
        if body.customer_id not in customers:
            raise HTTPException(status_code=404, detail=f"Customer '{body.customer_id}' not found.")
        quote_id = f"QT-{uuid.uuid4().hex[:6].upper()}"
        record = QuoteRecord(
            quote_id=quote_id,
            customer_id=body.customer_id,
            currency=body.currency,
            amount=body.amount,
            status="draft",
            summary=body.summary,
            created_by=body.created_by,
        )
        quotes[quote_id] = record
        return record

    @app.get("/api/v1/orders/{order_id}", response_model=OrderRecord)
    def get_order(order_id: str) -> OrderRecord:
        record = orders.get(order_id)
        if record is None:
            raise HTTPException(status_code=404, detail=f"Order '{order_id}' not found.")
        return record

    @app.patch("/api/v1/orders/{order_id}/status", response_model=OrderRecord)
    def update_order_status(order_id: str, body: _OrderStatusPatchBody) -> OrderRecord:
        record = orders.get(order_id)
        if record is None:
            raise HTTPException(status_code=404, detail=f"Order '{order_id}' not found.")
        updated = record.model_copy(update={"status": body.new_status})
        orders[order_id] = updated
        return updated

    return app
