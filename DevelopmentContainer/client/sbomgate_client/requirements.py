"""Client syntax validation only. Resolution and authorization belong to broker."""
from packaging.requirements import Requirement


def requirements(values):
    if not isinstance(values, list) or not 1 <= len(values) <= 100:
        raise ValueError('Supply 1–100 PyPI requirements')
    result = []
    for value in values:
        if not isinstance(value, str) or len(value) > 500 or any(ord(c) < 32 for c in value):
            raise ValueError('Invalid requirement')
        req = Requirement(value)
        if req.url:
            raise ValueError('URLs, VCS references and local paths are not supported')
        result.append(str(req))
    return result
