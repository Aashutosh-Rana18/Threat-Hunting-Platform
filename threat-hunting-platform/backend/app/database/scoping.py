"""Shared query-scoping helpers.

Every read path that fetches a tenant-owned row must filter by
``organization_id`` before returning it to the caller. This module holds the
single implementation so route modules don't reimplement (and potentially
forget) the same check.
"""


def _scoped(query, model, org_id: str | None):
    """Scope ``query`` to rows belonging to ``org_id``.

    If the caller has no organization (should not normally happen), the
    query returns nothing rather than silently falling back to showing
    everyone's data.
    """
    if not org_id:
        return query.filter(model.id == None)  # noqa: E711 -- intentionally empty result set
    return query.filter(model.organization_id == org_id)
