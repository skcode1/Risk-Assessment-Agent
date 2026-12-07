"""
CI/CD Container Security Gate & Dockerfile Hardening Verification Tests.

Ensures `.github/workflows/ci.yml` enforces a strict blocking Trivy scan
(`exit-code: "1"`, `severity: "HIGH,CRITICAL"`, no `continue-on-error: true`)
strictly BEFORE pushing images to GHCR or deploying to staging, and verifies
`backend/Dockerfile` applies OS upgrades and patched Python packaging tools.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml

REPO_ROOT = Path(__file__).resolve().parents[3]
CI_WORKFLOW_PATH = REPO_ROOT / ".github" / "workflows" / "ci.yml"
DOCKERFILE_PATH = REPO_ROOT / "backend" / "Dockerfile"


def _load_ci_workflow() -> dict[str, Any]:
    raw = CI_WORKFLOW_PATH.read_text(encoding="utf-8")
    parsed = yaml.safe_load(raw)
    assert isinstance(parsed, dict), "CI workflow YAML must parse to a dictionary."
    return parsed


def _is_trivy_step(step: dict[str, Any]) -> bool:
    uses = str(step.get("uses", "")).lower()
    run_cmd = str(step.get("run", "")).lower()
    return "trivy" in uses or "aquasec/trivy" in run_cmd


class TestCIWorkflowSecurityGates:
    """Guard assertions preventing silent weakening of container security gates."""

    def test_every_trivy_step_is_blocking_for_high_and_critical(self) -> None:
        workflow = _load_ci_workflow()
        jobs = workflow.get("jobs", {})
        assert "container" in jobs, "Expected 'container' build/scan job in ci.yml."

        trivy_steps: list[tuple[str, dict[str, Any]]] = []
        for job_name, job_def in jobs.items():
            for step in job_def.get("steps", []):
                if isinstance(step, dict) and _is_trivy_step(step):
                    trivy_steps.append((job_name, step))

        assert trivy_steps, "Expected at least one Trivy vulnerability scan step."

        for job_name, step in trivy_steps:
            assert step.get("continue-on-error") is not True, (
                f"Trivy step in job '{job_name}' must never set continue-on-error: true."
            )
            with_cfg = step.get("with", {})
            assert with_cfg.get("exit-code") == "1", (
                f"Trivy step in job '{job_name}' must enforce exit-code: '1', "
                f"got {with_cfg.get('exit-code')!r}."
            )
            severity_raw = str(with_cfg.get("severity", ""))
            severities = {
                s.strip().upper() for s in severity_raw.split(",") if s.strip()
            }
            assert {"HIGH", "CRITICAL"}.issubset(severities), (
                f"Trivy step in job '{job_name}' must scan both HIGH and CRITICAL; "
                f"got {severity_raw!r}."
            )
            assert with_cfg.get("scan-type") == "image"
            vuln_types = {
                v.strip().lower()
                for v in str(with_cfg.get("vuln-type", "")).split(",")
                if v.strip()
            }
            assert {"os", "library"}.issubset(vuln_types)

    def test_trivy_scan_executes_after_local_build_and_before_registry_push(
        self,
    ) -> None:
        workflow = _load_ci_workflow()
        container_steps: list[dict[str, Any]] = workflow["jobs"]["container"]["steps"]

        local_build_indices: list[int] = []
        trivy_indices: list[int] = []
        push_indices: list[int] = []

        for idx, step in enumerate(container_steps):
            if not isinstance(step, dict):
                continue
            uses = str(step.get("uses", "")).lower()
            with_cfg = step.get("with", {})
            if _is_trivy_step(step):
                trivy_indices.append(idx)
            elif "docker/build-push-action" in uses:
                if with_cfg.get("push") is True:
                    push_indices.append(idx)
                elif with_cfg.get("load") is True:
                    local_build_indices.append(idx)

        assert local_build_indices, "Expected local Docker build step with load: true."
        assert trivy_indices, "Expected blocking Trivy scan step."
        assert push_indices, "Expected GHCR push step with push: true."

        assert max(local_build_indices) < min(trivy_indices), (
            "Local container build must run before Trivy scans."
        )
        assert max(trivy_indices) < min(push_indices), (
            "All Trivy scans must succeed before pushing the image to GHCR."
        )

    def test_deploy_staging_depends_strictly_on_container_gate(self) -> None:
        workflow = _load_ci_workflow()
        jobs = workflow["jobs"]
        assert "deploy-staging" in jobs

        deploy_job = jobs["deploy-staging"]
        needs = deploy_job.get("needs", [])
        if isinstance(needs, str):
            needs = [needs]
        assert "container" in needs

        if_expr = str(deploy_job.get("if", "")).lower()
        assert "always()" not in if_expr, (
            "deploy-staging must never bypass upstream container scan failures via always()."
        )

    def test_dockerfile_applies_os_upgrades_and_patched_python_toolchain(self) -> None:
        dockerfile_text = DOCKERFILE_PATH.read_text(encoding="utf-8")
        assert "apt-get upgrade -y" in dockerfile_text
        assert dockerfile_text.count("apt-get upgrade -y") >= 2
        assert "pip>=26.3" in dockerfile_text
        assert "setuptools>=84.1.0" in dockerfile_text
