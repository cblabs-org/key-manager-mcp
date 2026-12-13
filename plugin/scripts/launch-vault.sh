#!/usr/bin/env sh
# Key Manager MCP (c) 2026 CB Labs
# https://github.com/matthewmcneill/key-manager-mcp
# SPDX-License-Identifier: Apache-2.0
# Module: plugin/scripts/launch-vault.sh
# Description: POSIX stdio wrapper delegating cleanly to launch_vault.py (or falling back
#              to a verified key-manager-mcp virtualenv) without emitting stdout noise.
set -eu

SCRIPT_DIR=$(CDPATH= cd -P -- "$(dirname -- "$0")" && pwd)
if [ -f "${SCRIPT_DIR}/launch_vault.py" ]; then
  if command -v python3 >/dev/null 2>&1; then
    exec python3 "${SCRIPT_DIR}/launch_vault.py"
  elif [ -x /usr/bin/python3 ]; then
    exec /usr/bin/python3 "${SCRIPT_DIR}/launch_vault.py"
  fi
fi

resolve_realpath() {
  target="$1"
  if command -v realpath >/dev/null 2>&1; then
    realpath "$target" 2>/dev/null && return 0
  fi
  if command -v python3 >/dev/null 2>&1; then
    python3 -c 'import os,sys; print(os.path.realpath(sys.argv[1]))' "$target" 2>/dev/null && return 0
  fi
  if [ -x /usr/bin/python3 ]; then
    /usr/bin/python3 -c 'import os,sys; print(os.path.realpath(sys.argv[1]))' "$target" 2>/dev/null && return 0
  fi
  printf '%s\n' "$target"
}

check_python_has_km() {
  py="$1"
  [ -x "$py" ] && "$py" -c "import key_manager" >/dev/null 2>&1
}

PYTHON_BIN=""
REPO_DIR=""

# 1. Explicit KEY_MANAGER_REPO_ROOT override
if [ -n "${KEY_MANAGER_REPO_ROOT:-}" ]; then
  if check_python_has_km "${KEY_MANAGER_REPO_ROOT}/.venv/bin/python"; then
    PYTHON_BIN="${KEY_MANAGER_REPO_ROOT}/.venv/bin/python"
  elif check_python_has_km "${KEY_MANAGER_REPO_ROOT}/.venv/bin/python3"; then
    PYTHON_BIN="${KEY_MANAGER_REPO_ROOT}/.venv/bin/python3"
  fi
  REPO_DIR="${KEY_MANAGER_REPO_ROOT}"
fi

# 2. Sibling .venv relative to resolved PLUGIN_ROOT (or this script's parent dir)
if [ -z "$PYTHON_BIN" ]; then
  if [ -n "${PLUGIN_ROOT:-}" ] && [ -d "${PLUGIN_ROOT}" ]; then
    PHYSICAL_PLUGIN=$(CDPATH= cd -P -- "${PLUGIN_ROOT}" 2>/dev/null && pwd || true)
    CANDIDATE_ROOT=$(CDPATH= cd -P -- "${PHYSICAL_PLUGIN}/.." 2>/dev/null && pwd || true)
  else
    SCRIPT_DIR=$(CDPATH= cd -P -- "$(dirname -- "$0")" && pwd)
    CANDIDATE_ROOT=$(CDPATH= cd -P -- "${SCRIPT_DIR}/../.." 2>/dev/null && pwd || true)
  fi

  if [ -n "$CANDIDATE_ROOT" ] && [ -f "${CANDIDATE_ROOT}/pyproject.toml" ] && grep -Eq 'name *= *["'\'']key-manager-mcp["'\'']' "${CANDIDATE_ROOT}/pyproject.toml"; then
    if check_python_has_km "${CANDIDATE_ROOT}/.venv/bin/python"; then
      PYTHON_BIN="${CANDIDATE_ROOT}/.venv/bin/python"
      REPO_DIR="${REPO_DIR:-$CANDIDATE_ROOT}"
    elif check_python_has_km "${CANDIDATE_ROOT}/.venv/bin/python3"; then
      PYTHON_BIN="${CANDIDATE_ROOT}/.venv/bin/python3"
      REPO_DIR="${REPO_DIR:-$CANDIDATE_ROOT}"
    else
      REPO_DIR="${REPO_DIR:-$CANDIDATE_ROOT}"
    fi
  fi
fi

# 3. Resolve ~/.local/bin/key-manager or PATH key-manager symlink to locate sibling .venv/bin/python
if [ -z "$PYTHON_BIN" ]; then
  KM_BIN=""
  if [ -x "${HOME}/.local/bin/key-manager" ]; then
    KM_BIN="${HOME}/.local/bin/key-manager"
  elif KM_FROM_PATH=$(command -v key-manager 2>/dev/null); then
    KM_BIN="$KM_FROM_PATH"
  fi

  if [ -n "$KM_BIN" ]; then
    KM_REAL=$(resolve_realpath "$KM_BIN")
    KM_BINDIR=$(dirname -- "$KM_REAL")
    if check_python_has_km "${KM_BINDIR}/python"; then
      PYTHON_BIN="${KM_BINDIR}/python"
    elif check_python_has_km "${KM_BINDIR}/python3"; then
      PYTHON_BIN="${KM_BINDIR}/python3"
    fi
    if [ -z "$REPO_DIR" ]; then
      MAYBE_REPO=$(CDPATH= cd -P -- "${KM_BINDIR}/../.." 2>/dev/null && pwd || true)
      if [ -n "$MAYBE_REPO" ] && [ -f "${MAYBE_REPO}/pyproject.toml" ]; then
        REPO_DIR="$MAYBE_REPO"
      fi
    fi
  fi
fi

if [ -n "$PYTHON_BIN" ]; then
  exec "$PYTHON_BIN" -m key_manager.server
fi

# 4. Fallback to uv (when repo root is known) or python3 with key_manager installed
UV_BIN=""
if command -v uv >/dev/null 2>&1; then
  UV_BIN=$(command -v uv)
elif [ -x "${HOME}/.local/bin/uv" ]; then
  UV_BIN="${HOME}/.local/bin/uv"
elif [ -x "/opt/homebrew/bin/uv" ]; then
  UV_BIN="/opt/homebrew/bin/uv"
fi

if [ -n "$UV_BIN" ] && [ -n "$REPO_DIR" ] && [ -f "${REPO_DIR}/pyproject.toml" ]; then
  exec "$UV_BIN" run --directory "$REPO_DIR" python -m key_manager.server
fi

if command -v python3 >/dev/null 2>&1 && check_python_has_km "$(command -v python3)"; then
  exec python3 -m key_manager.server
fi

echo "key-manager launch-vault.sh: unable to locate Python environment for key_manager.server. Set KEY_MANAGER_REPO_ROOT or run uv sync in key-manager-mcp." >&2
exit 1
