from datetime import datetime
from pydantic import BaseModel, Field


class EventIngestRequest(BaseModel):
    source: str
    event_type: str
    event_time: datetime
    payload: dict = Field(default_factory=dict)


class NormalizedEvent(BaseModel):
    event_id: str
    timestamp: datetime
    user: str | None = None
    src_ip: str | None = None
    src_country: str | None = None
    host: str | None = None
    action: str
    status: str | None = None
    process_name: str | None = None
    command_line: str | None = None
    destination_ip: str | None = None
    destination_domain: str | None = None
    bytes_out: int | None = None
    tags: list[str] = Field(default_factory=list)
