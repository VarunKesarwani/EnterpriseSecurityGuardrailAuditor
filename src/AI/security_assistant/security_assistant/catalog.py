from __future__ import annotations

import json
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from langchain_core.documents import Document
from langchain_community.retrievers import BM25Retriever


def repository_root() -> Path:
    configured = os.getenv("SECURITY_AUDITOR_REPO_ROOT")
    if configured:
        return Path(configured).resolve()
    return Path(__file__).resolve().parents[4]


def _read_json(*parts: str) -> dict[str, Any]:
    path = repository_root().joinpath(*parts).resolve()
    root = repository_root().resolve()
    if root not in path.parents:
        raise ValueError("Catalog path is outside the configured repository root.")
    with path.open(encoding="utf-8") as stream:
        value = json.load(stream)
    if not isinstance(value, dict):
        raise ValueError(f"Catalog {path.name} must contain a JSON object.")
    return value


@dataclass(frozen=True)
class Catalog:
    rules: tuple[dict[str, Any], ...]
    controls: tuple[dict[str, Any], ...]
    mappings: tuple[dict[str, Any], ...]
    baseline_id: str
    baseline_version: str
    mapping_set_id: str
    mapping_version: str
    framework_id: str
    framework_version: str

    @classmethod
    def load(cls) -> "Catalog":
        baseline = _read_json("rules", "aws", "baseline.v1.0.4.json")
        control_catalog = _read_json("compliance", "cis", "aws-foundations-5.0.0.json")
        mapping = _read_json("compliance", "mappings", "aws-cis-foundations-5.0.0.v1.0.4.json")
        return cls(
            rules=tuple(x for x in baseline.get("rules", []) if isinstance(x, dict)),
            controls=tuple(x for x in control_catalog.get("controls", []) if isinstance(x, dict)),
            mappings=tuple(x for x in mapping.get("mappings", []) if isinstance(x, dict)),
            baseline_id=str(baseline["baselineId"]),
            baseline_version=str(baseline["version"]),
            mapping_set_id=str(mapping["mappingSetId"]),
            mapping_version=str(mapping["version"]),
            framework_id=str(control_catalog["frameworkId"]),
            framework_version=str(control_catalog["frameworkVersion"]),
        )

    def rule(self, rule_id: str, version: str | None = None) -> dict[str, Any] | None:
        return next((r for r in self.rules if r.get("ruleId") == rule_id and (version is None or r.get("version") == version)), None)

    def control(self, control_id: str, framework_id: str | None = None, version: str | None = None) -> dict[str, Any] | None:
        return next((c for c in self.controls if c.get("controlId") == control_id
                     and (framework_id is None or c.get("frameworkId") == framework_id)
                     and (version is None or c.get("frameworkVersion") == version)), None)

    def documents(self) -> list[Document]:
        documents: list[Document] = []
        for rule in self.rules:
            rule_id = str(rule.get("ruleId", "unknown"))
            version = str(rule.get("version", "unknown"))
            metadata = rule.get("metadata") or {}
            remediation = rule.get("remediation") or {}
            text = "\n".join(str(value) for value in (
                rule_id, metadata.get("name", ""), metadata.get("description", ""),
                metadata.get("rationale", ""), remediation.get("guidance", ""),
            ))
            documents.append(Document(page_content=text, metadata={
                "source": f"rules/aws/baseline.v1.0.4.json#{rule_id}", "version": version,
                "baseline": f"{self.baseline_id}@{self.baseline_version}", "kind": "rule",
            }))
        for control in self.controls:
            control_id = str(control.get("controlId", "unknown"))
            documents.append(Document(page_content=" ".join(str(control.get(k, "")) for k in ("controlId", "title", "description")),
                                      metadata={"source": f"compliance/cis/aws-foundations-5.0.0.json#{control_id}",
                                                "version": self.framework_version, "kind": "control"}))
        for mapping in self.mappings:
            if mapping.get("reviewStatus") != "approved":
                continue
            rule_id, control_id = str(mapping.get("ruleId", "?")), str(mapping.get("controlId", "?"))
            documents.append(Document(page_content=f"{rule_id} maps to {control_id}. {mapping.get('rationale', '')}",
                                      metadata={"source": f"compliance/mappings/aws-cis-foundations-5.0.0.v1.0.4.json#{rule_id}/{control_id}",
                                                "version": self.mapping_version, "kind": "approved_mapping"}))
        return documents

    def retriever(self) -> BM25Retriever:
        docs = self.documents()
        if not docs:
            raise ValueError("No approved rule and compliance knowledge is available.")
        return BM25Retriever.from_documents(docs, k=6)
