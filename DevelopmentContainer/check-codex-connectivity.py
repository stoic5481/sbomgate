"""Exercise Codex device-auth without completing login or displaying a device code."""
import re
import subprocess

process = subprocess.Popen(['codex', 'login', '--device-auth'], stdout=subprocess.PIPE,
                           stderr=subprocess.STDOUT, text=True)
try:
    output, _ = process.communicate(timeout=15)
except subprocess.TimeoutExpired:
    process.terminate()
    output, _ = process.communicate(timeout=5)
output = re.sub(r'\x1b\[[0-9;]*m', '', output)
assert 'https://auth.openai.com/codex/device' in output, 'Codex did not reach device-auth prompt'
assert re.search(r'\b[A-Z0-9]{4}-[A-Z0-9]{5}\b', output), 'No device authorization code received'
print('PASS: Codex obtained device authorization through the gateway; login not completed')
