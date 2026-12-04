from manager.models import ValidationResult, ValidationStatus


def suspicious_reason(result: ValidationResult) -> str | None:
    if result.status in (ValidationStatus.PACKAGE_NOT_FOUND, ValidationStatus.VERSION_NOT_FOUND):
        return result.status.value
    return None
