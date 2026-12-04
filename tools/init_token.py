"""Create a request-only local token without overwriting an existing one."""
from pathlib import Path
import secrets
root = Path(__file__).resolve().parents[1]
folder = root / '.secrets'
folder.mkdir(mode=0o700, exist_ok=True)
token = folder / 'agent-token'
if token.exists():
    print('Existing request token preserved.')
else:
    with token.open('x') as f:
        f.write(secrets.token_hex(32) + '\n')
    token.chmod(0o644)  # Readable by container UIDs; grants requests, never approval.
    print('Created .secrets/agent-token (ignored by Git).')
