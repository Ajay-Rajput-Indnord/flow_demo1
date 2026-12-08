"""Default role templates applied to every new tenant. Roles are the basis of server-side authority checks."""

DEFAULT_ROLES: dict[str, list[str]] = {
    "tenant_admin": ["tenant.configure", "role.manage", "user.manage", "sso.configure", "audit.read", "export.create"],
    "inspection_readiness_lead": ["readiness.read", "inspection.manage", "score.override"],
    "clinical_trial_manager": ["trial.read", "evidence.read", "evidence.review"],
    "data_manager": ["trial.read", "evidence.read", "audit.read", "audit_review.manage"],
    "quality_auditor": ["finding.manage", "capa.manage", "audit.read"],
    "sponsor_oversight_lead": ["trial.read.own"],
    "inspector": ["document.read.released", "audit.read.released"],
}
