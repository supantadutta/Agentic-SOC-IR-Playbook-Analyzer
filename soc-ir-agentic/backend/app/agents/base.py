from dataclasses import dataclass
from typing import Any


@dataclass
class AgentResult:
    output: dict[str, Any]
    audit_trace: dict[str, Any]


def build_trace(agent: str, input_schema: str, output_schema: str, message: str, evidence_refs: list[str]):
    return {
        "agent_name": agent,
        "input_schema": input_schema,
        "output_schema": output_schema,
        "message": message,
        "evidence_refs": evidence_refs,
    }
