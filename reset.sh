#!/usr/bin/env bash
# reset.sh — Reset Sealer to a clean state for demo or development.
# Usage: ./reset.sh
set -e

echo "🗑  Removing database..."
rm -f sealer.db sealer.db-wal sealer.db-journal

echo "🗑  Removing extracted repo tarballs..."
rm -rf /tmp/sealer-repo-* 2>/dev/null || true

echo "✅ Sealer reset complete. Run 'make dev' to start fresh."
