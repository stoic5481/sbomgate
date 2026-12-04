"""Reviewer CLI: run only from a trusted host terminal, never inside the agent."""
import argparse
import fcntl
import json
import sys
import time

from .core import Broker
from .server import create_server


def text(value):
    # Registry metadata and agent explanations are untrusted terminal content.
    return json.dumps(value, ensure_ascii=True)


def review(job):
    print('\nDEPENDENCY INSTALLATION APPROVAL')
    for key in ('id', 'status', 'project', 'requested_by', 'reason', 'requirements'):
        print(f'{key}: {text(job[key])}')
    print('A new isolated environment will contain the following exact artifacts:')
    print('GuardDog coverage: local wheel contents; registry metadata rules are not included.')
    for artifact in job['artifacts']:
        kind = 'direct' if artifact['direct'] else 'transitive'
        print(f"\n{text(artifact['name'])} == {text(artifact['version'])} ({kind})")
        print('Registry:', text(artifact.get('registry', 'VERIFIED (resolved PyPI wheel)')))
        print('PyPI:')
        for key, value in artifact.get('pypi', {'metadata_error': 'Not collected for this request'}).items():
            print(' ', key + ':', text(value))
        print('Trust:', 'PREVIOUSLY TRUSTED' if artifact.get('trust') else 'NEW / UNTRUSTED')
        print('SBOM:', 'PRESENT (exact artifact)' if artifact.get('sbom_present') else 'NOT PRESENT')
        print('File:', text(artifact['filename']))
        print('Source:', text(artifact['source']))
        print('SHA256:', artifact['sha256'])
        scan = artifact['scan']
        print('GuardDog:', scan['status'], '| scanner:', text(scan['scanner_version']),
              '| scanned:', text(scan['scanned_at']))
        print('Ruleset:', text(scan['ruleset_version']))
        if scan.get('error'):
            print('Scanner error (advisory):', text(scan['error']))
        if not scan['findings']:
            print('No findings reported. This is not a guarantee of safety.')
        for finding in scan['findings']:
            print(' -', text(finding['rule']), text(finding.get('severity')), text(finding['message']))
        try:
            raw = json.loads(scan.get('raw_json') or '{}')
            for rule, matches in raw.get('results', {}).items():
                if matches:
                    print('Detailed findings:', text(rule), text(matches))
        except (ValueError, AttributeError):
            print('Raw scanner evidence:', text(scan.get('raw_json')))
    print('\nApproval applies to this complete installation. Denial releases no environment.')


def prompt(broker, job, user):
    broker.store.event(job, 'EVIDENCE_PRESENTED')
    review(job)
    while True:
        decision = input('[A] Approve / [D] Deny / [S] Skip (default S): ').strip().lower()
        if decision in {'', 's'}:
            print(f"SKIPPED request {job['id']}; it remains pending. Restart the watcher to review it again.", flush=True)
            return
        if decision in {'a', 'd'}:
            break
        print('Decision not applied: enter A, D, or S, then press Enter.', flush=True)
    result = broker.decide(job['id'], decision == 'a', user,
                           reviewed_scan_ids=[a['scan']['id'] for a in job['artifacts']])
    print(f"{result['status']} request {job['id']}", flush=True)


def run(arguments=None):
    parser = argparse.ArgumentParser(prog='sbomgate-broker')
    parser.add_argument('--config', default='config.toml')
    commands = parser.add_subparsers(dest='command', required=True)
    serve = commands.add_parser('serve')
    serve.add_argument('--host', default='127.0.0.1')
    serve.add_argument('--port', type=int, default=8766)
    watch = commands.add_parser('review', help='watch for requests and prompt the human reviewer')
    watch.add_argument('--user', required=True, help='audit label; host access is the authentication boundary')
    watch.add_argument('--once', action='store_true')
    inspect = commands.add_parser('show')
    inspect.add_argument('request_id')
    inspect.add_argument('--raw', action='store_true')
    args = parser.parse_args(arguments)
    broker = Broker(args.config)
    if args.command == 'serve':
        with (broker.store.root / 'server.lock').open('a') as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            # No second server may race recovery or active installations.
            with broker.store.connect() as db:
                jobs = [json.loads(row[0]) for row in db.execute('SELECT payload FROM jobs')]
            for job in jobs:
                if job['status'] in {'RESOLVING', 'INSTALLING'}:
                    job.update(status='FAILED', error='Broker restarted during operation; submit again')
                    broker.store.save(job, 'INTERRUPTED')
                elif job['status'] == 'INSTALLED':
                    (broker.environments / job['id']).chmod(0o755)
            server = create_server(broker, args.host, args.port)
            print(f'Broker listening on {args.host}:{args.port}', flush=True)
            try:
                server.serve_forever()
            finally:
                server.server_close()
    elif args.command == 'show':
        job = broker.store.get(args.request_id)
        if args.raw or job['status'] in {'RESOLVING', 'BLOCKED', 'FAILED'}:
            print(json.dumps(job, indent=2, ensure_ascii=True))
        else:
            review(job)
    else:
        if not sys.stdin.isatty():
            raise ValueError('Human review requires an interactive terminal')
        print('Waiting for dependency requests. Ctrl-C exits.', flush=True)
        seen = set()
        while True:
            for job in broker.store.pending():
                fingerprint = (job['id'], tuple(item['scan']['id'] for item in job['artifacts']))
                if fingerprint not in seen:
                    try:
                        prompt(broker, job, args.user)
                        seen.add(fingerprint)
                    except (ValueError, PermissionError) as error:
                        print('Decision not applied:', error)
            if args.once:
                break
            time.sleep(1)
    return 0


def main():
    try:
        raise SystemExit(run())
    except (KeyboardInterrupt, EOFError):
        raise SystemExit(130)
    except (OSError, ValueError, KeyError) as error:
        print('error:', error, file=sys.stderr)
        raise SystemExit(1)


if __name__ == '__main__':
    main()
