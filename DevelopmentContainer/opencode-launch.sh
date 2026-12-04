#!/bin/sh
set -eu
# OpenTUI extracts a native .so. Docker tmpfs mounts stay noexec; use the existing
# development-only state volume rather than weakening /tmp or home restrictions.
native_tmp="$HOME/.local/state/opencode/native-tmp"
mkdir -p "$native_tmp"
chmod 700 "$native_tmp"
export TMPDIR="$native_tmp"
exec /opt/opencode-original "$@"
