#!/bin/sh
# Applies any pending Alembic migrations before starting the main process.
# This is now the ONLY thing that creates/alters database schema -- the app
# itself no longer calls Base.metadata.create_all(), so there is exactly one
# source of truth for schema state (Alembic), never two systems racing.
set -e

echo "Running database migrations..."
alembic upgrade head

exec "$@"
