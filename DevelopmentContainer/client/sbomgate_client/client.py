"""Agent-side request/wait client. It never receives reviewer credentials."""
import argparse
import json
import math
import os
from pathlib import Path
import sys
import time
import uuid
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import Request, build_opener, ProxyHandler, HTTPRedirectHandler


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        raise ValueError('Broker redirects are not allowed')


class InstallationFailure(RuntimeError):
    def __init__(self, message, returncode):
        super().__init__(message)
        self.returncode = returncode


def installation_output(job):
    result = job.get('pip_result', {})
    print(result.get('stdout', ''), end='', file=sys.stdout, flush=True)
    print(result.get('stderr', ''), end='', file=sys.stderr, flush=True)


class Client:
    def __init__(self, url, token):
        parsed = urlsplit(url)
        if parsed.scheme not in {'http', 'https'} or not parsed.hostname or parsed.username:
            raise ValueError('Invalid broker URL')
        self.url = url.rstrip('/')
        self.token = token
        self.opener = build_opener(ProxyHandler({}), NoRedirect())

    def request(self, path, payload=None):
        request = Request(self.url + path, data=json.dumps(payload).encode() if payload is not None else None,
                          headers={'Authorization': 'Bearer ' + self.token,
                                   'Content-Type': 'application/json'})
        with self.opener.open(request, timeout=30) as response:
            return json.load(response)

    def wait(self, job, timeout, poll_interval=2):
        deadline = time.monotonic() + timeout
        request_id = job['id']
        installing = False
        previous = None
        while True:
            status = job['status']
            if status != previous:
                if status == 'PENDING':
                    print('sbomgate: waiting for human approval for ' + ', '.join(job['requirements']), file=sys.stderr, flush=True)
                else:
                    print('sbomgate: ' + status.lower(), file=sys.stderr, flush=True)
                previous = status
            if status == 'INSTALLED':
                installation_output(job)
                return job
            if status == 'DENIED':
                raise PermissionError('ERROR: sbomgate denied installation of ' + ', '.join(job['requirements']) + '.')
            if status in {'BLOCKED', 'FAILED'}:
                installation_output(job)
                result = job.get('pip_result', {})
                if result.get('returncode', 0) > 0:
                    raise InstallationFailure('ERROR: sbomgate technical failure: ' + job.get('error', status), result['returncode'])
                raise RuntimeError('ERROR: sbomgate technical failure: ' + job.get('error', status))
            if status not in {'RESOLVING', 'PENDING', 'APPROVED', 'INSTALLING'}:
                raise RuntimeError(f'Unknown broker status for request {request_id}: {status}')
            if time.monotonic() >= deadline:
                raise TimeoutError('Timed out waiting; request was not cancelled. Use --resume to check its status.')
            if status == 'APPROVED' and not installing:
                try:
                    self.request('/jobs/' + request_id + '/install', {})
                    installing = True
                except HTTPError as error:
                    # 503 means no operation was accepted. Never retry an ambiguous
                    # transport failure or a rejected authorization.
                    if error.code != 503:
                        raise RuntimeError(f'Broker installation request {request_id} failed: {error}') from error
                except (OSError, URLError) as error:
                    raise RuntimeError(f'Broker communication failed for request {request_id}; no replacement request or fallback: {error}') from error
            time.sleep(min(poll_interval, max(0, deadline - time.monotonic())))
            try:
                job = self.request('/jobs/' + request_id)
            except (OSError, URLError) as error:
                raise RuntimeError(f'Broker communication failed while waiting for request {request_id}; no replacement request or fallback: {error}') from error
            if job.get('id') != request_id:
                raise RuntimeError('Broker returned a different request ID')


def run(arguments=None):
    parser = argparse.ArgumentParser(prog='sbomgate-install')
    parser.add_argument('requirements', nargs='*', help='Full set of desired PyPI requirements')
    parser.add_argument('--resume', help='Resume waiting on an existing request ID')
    parser.add_argument('--broker', default=os.environ.get('SBOMGATE_URL', 'http://127.0.0.1:8766'))
    parser.add_argument('--token-file', default=os.environ.get('SBOMGATE_TOKEN_FILE'))
    parser.add_argument('--reason', default='')
    parser.add_argument('--requested-by', default='agent')
    parser.add_argument('--timeout', type=float, default=os.environ.get('SBOMGATE_WAIT_TIMEOUT', '1800'),
                        help='Maximum wait in seconds (default: 1800 or SBOMGATE_WAIT_TIMEOUT)')
    parser.add_argument('--poll-interval', type=float, default=os.environ.get('SBOMGATE_POLL_INTERVAL', '2'))
    parser.add_argument('--link', default='.venv', help='Create a symlink to the approved read-only environment')
    args = parser.parse_args(arguments)
    if not args.token_file:
        raise ValueError('--token-file or SBOMGATE_TOKEN_FILE is required')
    if not math.isfinite(args.timeout) or args.timeout <= 0:
        raise ValueError('Timeout must be positive and finite')
    if not math.isfinite(args.poll_interval) or args.poll_interval <= 0:
        raise ValueError('Poll interval must be positive and finite')
    if bool(args.resume) == bool(args.requirements):
        raise ValueError('Supply requirements or --resume, but not both')
    link = Path(args.link)
    if link.exists() or link.is_symlink():
        raise ValueError(f'{link} already exists; choose a new --link path')
    client = Client(args.broker, Path(args.token_file).read_text().strip())
    if args.resume:
        if str(uuid.UUID(args.resume)) != args.resume:
            raise ValueError('Invalid request ID')
        job = client.request('/jobs/' + args.resume)
    else:
        from .requirements import requirements
        job = client.request('/jobs', {'requirements': requirements(args.requirements),
                                     'reason': args.reason, 'requested_by': args.requested_by})
    print('Request ID:', job['id'], file=sys.stderr, flush=True)
    job = client.wait(job, args.timeout, args.poll_interval)
    environment = Path(job['environment'])
    if not (environment / 'bin/python').exists():
        raise ValueError('Approved environment is not mounted at the same path in this container')
    link.symlink_to(environment, target_is_directory=True)
    print(f'Approved environment: {link}')
    print(f'Use: {link}/bin/python (executables are in {link}/bin)')
    print(f'Build SBOM: {link}/bom.json')
    return 0


def main():
    try:
        raise SystemExit(run())
    except InstallationFailure as error:
        print(error, file=sys.stderr)
        raise SystemExit(error.returncode)
    except TimeoutError as error:
        print(error, file=sys.stderr)
        raise SystemExit(3)
    except PermissionError as error:
        print(error, file=sys.stderr)
        raise SystemExit(2)
    except (ValueError, OSError, URLError, RuntimeError) as error:
        message = str(error)
        print(message if message.startswith('ERROR:') else 'ERROR: sbomgate technical failure: ' + message, file=sys.stderr)
        raise SystemExit(1)
    except KeyboardInterrupt:
        raise SystemExit(130)


if __name__ == '__main__':
    main()
