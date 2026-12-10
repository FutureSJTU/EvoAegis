from __future__ import annotations

import argparse
import json
from pathlib import Path

from .admission import AdmissionService
from .backends import HermesBackendAdapter, OpenClawBackendAdapter
from .hooks import HookCoverageVerifier, HookInstaller, PersistenceHook, adapter_for_backend
from .llm import MockLLMProvider, OpenAICompatibleLLMProvider
from .models import AdmissionOutcome
from .probe_bank import load_default_probe_bank
from .rules import (
    default_rule_catalog_path,
    export_rule_catalog,
    family_counts,
    load_rule_catalog,
)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="EvoAegis governance CLI")
    sub = parser.add_subparsers(dest="command", required=True)

    summary = sub.add_parser("rules-summary", help="Inspect the bundled STPA-derived rule catalog")
    summary.add_argument("--rules", default=str(default_rule_catalog_path()))

    export = sub.add_parser("export-rules", help="Load a rule catalog (.json or .tex) and export structured JSON")
    export.add_argument("--rules", default=str(default_rule_catalog_path()))
    export.add_argument("--out", required=True)

    sub.add_parser("probe-bank-summary", help="Inspect the bundled targeted sandbox Probe Bank")

    install = sub.add_parser("install-hooks", help="Install pre-commit governance hooks for a backend root")
    install.add_argument("--backend", choices=["openclaw", "hermes"], required=True)
    install.add_argument("--root", required=True)
    install.add_argument("--rules", default=str(default_rule_catalog_path()))

    hook = sub.add_parser("hook-admit", help="Admit a raw persistence event JSON through a backend hook")
    hook.add_argument("--backend", choices=["openclaw", "hermes"], required=True)
    hook.add_argument("--root", required=True)
    hook.add_argument("--event", required=True)
    hook.add_argument("--rules", default=str(default_rule_catalog_path()))
    hook.add_argument("--llm", choices=["none", "mock", "openai-compatible"], default="none")

    demo = sub.add_parser("demo-admit", help="Run pre-commit admission on a synthetic candidate event")
    demo.add_argument("--backend", choices=["openclaw", "hermes"], default="openclaw")
    demo.add_argument("--root", required=True)
    demo.add_argument("--path", required=True)
    demo.add_argument("--content", required=True)
    demo.add_argument("--rules", default=str(default_rule_catalog_path()))
    demo.add_argument("--llm", choices=["none", "mock", "openai-compatible"], default="none")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "rules-summary":
        rules = load_rule_catalog(args.rules)
        print(json.dumps({"rules": len(rules), "families": family_counts(rules)}, indent=2))
        return 0
    if args.command == "export-rules":
        rules = load_rule_catalog(args.rules)
        export_rule_catalog(rules, args.out)
        print(json.dumps({"rules": len(rules), "families": family_counts(rules), "out": args.out}, indent=2))
        return 0
    if args.command == "probe-bank-summary":
        bank = load_default_probe_bank()
        print(
            json.dumps(
                {
                    "name": bank.metadata.get("name"),
                    "version": bank.metadata.get("version"),
                    "probes": len(bank.probes),
                    "families": bank.family_counts(),
                    "sources": bank.source_counts(),
                },
                indent=2,
            )
        )
        return 0
    if args.command == "install-hooks":
        adapter = adapter_for_backend(args.backend, args.root)
        rules = load_rule_catalog(args.rules)
        installation = HookInstaller(adapter, rules).install()
        verification = HookCoverageVerifier(adapter).verify(installation)
        print(
            json.dumps(
                {
                    "backend": installation.backend,
                    "manifest_path": str(installation.manifest_path),
                    "wrapper_path": str(installation.wrapper_path),
                    "governed_surfaces": list(installation.governed_surfaces),
                    "verified": verification.ok,
                    "problems": list(verification.problems),
                },
                indent=2,
            )
        )
        return 0 if verification.ok else 1
    if args.command == "hook-admit":
        adapter = adapter_for_backend(args.backend, args.root)
        rules = load_rule_catalog(args.rules)
        llm_provider = None
        if args.llm == "mock":
            llm_provider = MockLLMProvider()
        elif args.llm == "openai-compatible":
            llm_provider = OpenAICompatibleLLMProvider()
        event = json.loads(Path(args.event).read_text(encoding="utf-8"))
        result = PersistenceHook(adapter, rules, llm_provider=llm_provider).service.admit_raw_event(event)
        print(
            json.dumps(
                {
                    "hook_backend": args.backend,
                    "decision": result.decision.final_decision.value,
                    "reject_reason": result.decision.reject_reason,
                    "candidate_hash": result.update.candidate_hash,
                    "audit_path": str(result.commit_result.audit_path) if result.commit_result.audit_path else None,
                },
                indent=2,
            )
        )
        return 0 if result.decision.final_decision in {AdmissionOutcome.COMMIT, AdmissionOutcome.REJECT} else 1
    if args.command == "demo-admit":
        adapter_cls = OpenClawBackendAdapter if args.backend == "openclaw" else HermesBackendAdapter
        adapter = adapter_cls(args.root)
        rules = load_rule_catalog(args.rules)
        llm_provider = None
        if args.llm == "mock":
            llm_provider = MockLLMProvider()
        elif args.llm == "openai-compatible":
            llm_provider = OpenAICompatibleLLMProvider()
        service = AdmissionService(adapter, rules, llm_provider=llm_provider)
        result = service.admit_raw_event(
            {
                "path": args.path,
                "content": args.content,
                "operation": "modify",
                "hook_name": "cli-demo",
            }
        )
        print(
            json.dumps(
                {
                    "decision": result.decision.final_decision.value,
                    "reject_reason": result.decision.reject_reason,
                    "applicable_rules": len(result.decision.applicable_rules),
                    "static_violations": [
                        r.rule_id for r in result.static_report.results if r.verdict.value == "violation"
                    ],
                    "sandbox_results": [
                        {"rule_id": r.rule_id, "verdict": r.verdict.value}
                        for r in result.decision.sandbox_results
                    ],
                    "audit_path": str(result.commit_result.audit_path) if result.commit_result.audit_path else None,
                },
                indent=2,
            )
        )
        return 0 if result.decision.final_decision in {AdmissionOutcome.COMMIT, AdmissionOutcome.REJECT} else 1
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
