#!/usr/bin/env python3
"""Strict Pydantic v2 request/response validation schemas for RastroSOC API routers."""
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class _BaseSchema(BaseModel):
    model_config = ConfigDict(extra="ignore", str_strip_whitespace=True)


class LoginRequest(_BaseSchema):
    username: str = Field(min_length=1, max_length=128)
    password: str = Field(min_length=1, max_length=256)
    totp_code: str = Field(default="", max_length=16)


class ChangePasswordRequest(_BaseSchema):
    current_password: str = Field(default="", max_length=256)
    new_password: str = Field(min_length=8, max_length=256)


class UserCreateRequest(_BaseSchema):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=8, max_length=256)
    role: str = Field(default="tier1_analyst", max_length=64)
    tenants: Any = Field(default_factory=lambda: ["rastro-hq"])
    department: str = Field(default="SOC", max_length=64)
    description: str = Field(default="", max_length=512)


class UserUpdateRequest(_BaseSchema):
    role: str | None = None
    tenants: Any = None
    department: str | None = None
    description: str | None = None
    password: str | None = None
    reset_2fa: bool = False


class SearchQueryRequest(_BaseSchema):
    q: str = Field(default="", max_length=2000)
    range: str = Field(default="24h", max_length=32)
    limit: int = Field(default=50, ge=1, le=500)
    offset: int = Field(default=0, ge=0)


class RtrSessionCreateRequest(_BaseSchema):
    sensor_id: str = Field(default="000", max_length=128)


class RtrExecRequest(_BaseSchema):
    session_id: str = Field(default="", max_length=128)
    sensor_id: str = Field(default="000", max_length=128)
    command: str = Field(min_length=1, max_length=4000)
    approval_id: str = Field(default="", max_length=128)


class RtrApprovalDecisionRequest(_BaseSchema):
    decision: str = Field(min_length=1, max_length=32)
    note: str = Field(default="", max_length=500)


class CaseCreateRequest(_BaseSchema):
    title: str = Field(default="Untitled Security Case", max_length=256)
    severity: str = Field(default="medium", max_length=32)
    tenant_id: str = Field(default="rastro-hq", max_length=64)
    assignee: str = Field(default="admin", max_length=64)
    summary: str = Field(default="", max_length=8000)
    verdict: str = Field(default="Under Investigation", max_length=128)


class CaseUpdateRequest(_BaseSchema):
    title: str | None = Field(default=None, max_length=256)
    severity: str | None = Field(default=None, max_length=32)
    status: str | None = Field(default=None, max_length=64)
    assignee: str | None = Field(default=None, max_length=64)
    verdict: str | None = Field(default=None, max_length=128)
    confidence: int | None = Field(default=None, ge=0, le=100)
    summary: str | None = Field(default=None, max_length=16000)
    next_steps: str | None = Field(default=None, max_length=8000)


class ExposureScanRequest(_BaseSchema):
    agent_id: str = Field(default="", max_length=128)
    sensor_id: str = Field(default="", max_length=128)
    target: str = Field(default="", max_length=1024)
    active_checks: bool = False


class PqcScanRequest(_BaseSchema):
    target: str = Field(default="10.100.31.111", max_length=256)
    ports: Any = Field(default="")


class AgentUpsertRequest(_BaseSchema):
    id: str = Field(default="", max_length=128)
    name: str = Field(min_length=1, max_length=128)
    role: str = Field(default="L2 Analyst", max_length=128)
    agent_tier: str = Field(default="L2", max_length=32)
    model: str = Field(default="", max_length=128)
    base_url: str = Field(default="", max_length=512)
    system_prompt: str = Field(default="", max_length=16000)


class IntegrationMcpRequest(_BaseSchema):
    id: str = Field(default="", max_length=128)
    name: str = Field(min_length=1, max_length=128)
    url: str = Field(min_length=1, max_length=512)
    domain: str = Field(default="siem", max_length=64)
    auth_type: str = Field(default="bearer", max_length=64)


class PostureCheckRequest(_BaseSchema):
    check_type: str = Field(default="certificates", max_length=64)
    scope: str = Field(default="all", max_length=128)


class JobEnqueueRequest(_BaseSchema):
    job_type: str = Field(min_length=1, max_length=64)
    payload: dict = Field(default_factory=dict)


def parse_payload(model_cls: type[BaseModel], raw: dict | None = None) -> BaseModel:
    """Validate raw dict using Pydantic v2 model."""
    return model_cls.model_validate(raw if isinstance(raw, dict) else {})
