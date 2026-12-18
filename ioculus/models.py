"""Data models shared by every IOCulus stage."""
from typing import Any, Literal

from pydantic import BaseModel, Field, model_validator

IocType = Literal["ip", "domain", "url", "md5", "sha1", "sha256"]


class Candidate(BaseModel):
    """One unique (type, value) found in a report.

    `sources` keeps EVERY JSON path where the value appeared. The evidence
    verifier later uses these paths to check the LLM's citations.
    """
    type: IocType
    value: str
    sources: list[str] = Field(default_factory=list)


class Skipped(BaseModel):
    """A value the parser saw but rejected, kept for transparency."""
    type: str
    value: str
    source: str
    reason: str


class ExtractionResult(BaseModel):
    report_file: str
    sample_sha256: str | None = None
    candidates: list[Candidate] = Field(default_factory=list)
    skipped: list[Skipped] = Field(default_factory=list)

    def counts(self) -> dict[str, int]:
        out: dict[str, int] = {}
        for c in self.candidates:
            out[c.type] = out.get(c.type, 0) + 1
        return out


Label = Literal["malicious", "benign", "uncertain"]


class Evidence(BaseModel):
    """A cited JSON path and snippet from the original CAPEv2 report."""
    path: str
    snippet: str


class Prediction(BaseModel):
    """One method's verdict on one candidate (same shape for A, B and the LLM)."""
    type: IocType
    value: str
    label: Label
    method: str = "C"          # "A", "B" or "C"
    reason: str = ""           # rationale / explanation
    evidence: list[Evidence] = Field(default_factory=list)
    verified: bool | None = None   # None = not applicable (baselines); False = failed evidence check
    verification_notes: list[str] = Field(default_factory=list)
    model: str | None = None
    prompt_version: str | None = None
    input_tokens: int | None = None
    output_tokens: int | None = None
    cached_input_tokens: int | None = None
    latency_seconds: float | None = None

    @model_validator(mode="before")
    @classmethod
    def _accept_rationale(cls, data: Any) -> Any:
        if isinstance(data, dict) and "rationale" in data:
            data = dict(data)
            rationale = data.pop("rationale")
            if not data.get("reason") and rationale:
                data["reason"] = rationale
        return data

    @property
    def rationale(self) -> str:
        return self.reason

    