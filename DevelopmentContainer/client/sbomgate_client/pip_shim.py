"""Convenience pip entry point for the agent image; networking enforces the gate."""
import sys
from pathlib import Path

from .client import run, InstallationFailure


def translate(arguments):
    if not arguments or arguments[0] != 'install':
        raise ValueError('This environment supports pip install through the approval broker only')
    requested = []
    iterator = iter(arguments[1:])
    for value in iterator:
        if value in {'-r', '--requirement'}:
            filename = next(iterator, None)
            if not filename:
                raise ValueError('-r requires a requirements file')
            for line in Path(filename).read_text().splitlines():
                line = line.strip()
                if line and not line.startswith('#'):
                    if line.startswith('-'):
                        raise ValueError('Requirements file options/includes are not supported')
                    requested.append(line)
        elif value.startswith('-'):
            raise ValueError('Only PyPI requirements and -r are supported; use sbomgate-install for broker options')
        else:
            requested.append(value)
    from .requirements import requirements
    return requirements(requested)


def main():
    try:
        raise SystemExit(run([*translate(sys.argv[1:]), '--reason', 'Requested through pip install']))
    except InstallationFailure as error:
        print(error, file=sys.stderr)
        raise SystemExit(error.returncode)
    except TimeoutError as error:
        print(error, file=sys.stderr)
        raise SystemExit(3)
    except PermissionError as error:
        print(error, file=sys.stderr)
        raise SystemExit(2)
    except (ValueError, OSError, RuntimeError) as error:
        message = str(error)
        print(message if message.startswith('ERROR:') else 'ERROR: sbomgate technical failure: ' + message, file=sys.stderr)
        raise SystemExit(1)
    except KeyboardInterrupt:
        raise SystemExit(130)
