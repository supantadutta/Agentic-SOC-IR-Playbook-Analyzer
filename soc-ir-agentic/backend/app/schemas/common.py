from pydantic import BaseModel


class AgentTrace(BaseModel):
    agent_name: str
    input_schema: str
    output_schema: str
    message: str
    evidence_refs: list[str]
