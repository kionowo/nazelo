#!/bin/sh
# init-agent.sh — Boot-time init script for nazelo-guest-agent.
#
# Installed to /etc/local.d/nazelo-agent.start (Alpine OpenRC local service).
# The agent binds directly to AF_VSOCK port 1024 — no socat bridge needed.

set -eu

AGENT_BIN="/usr/local/bin/nazelo-guest-agent"

# Start the agent in the background
"$AGENT_BIN" &
AGENT_PID=$!

echo "[init-agent] nazelo-guest-agent ready (pid=${AGENT_PID}, vsock:1024)"
