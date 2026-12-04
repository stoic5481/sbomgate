from manager.models import PolicyDecision, ScanStatus, ValidationStatus


class PolicyEngine:
    def __init__(self, new_dependencies_require_approval: bool = True) -> None:
        self.require_approval = new_dependencies_require_approval

    def decide(self, validation: ValidationStatus, already_trusted: bool,
               scan: ScanStatus = ScanStatus.DISABLED,
               findings_handling: str = "require_approval",
               fail_closed: bool = True) -> PolicyDecision:
        if validation != ValidationStatus.VALID:
            return PolicyDecision.BLOCK
        if scan == ScanStatus.FINDINGS:
            if findings_handling == "block":
                return PolicyDecision.BLOCK
            if findings_handling == "require_approval":
                return PolicyDecision.REQUIRE_APPROVAL
        if scan in {ScanStatus.FAILED, ScanStatus.TIMEOUT, ScanStatus.INVALID_JSON,
                    ScanStatus.UNSUPPORTED} and fail_closed:
            return PolicyDecision.BLOCK
        if already_trusted:
            return PolicyDecision.ALLOW
        if self.require_approval:
            return PolicyDecision.REQUIRE_APPROVAL
        return PolicyDecision.ALLOW
