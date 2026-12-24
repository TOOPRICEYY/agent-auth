"""Admin API: approver apps (phone, Mac) see and change the broker through signed calls.

See protocol/ADMIN.md. `admin_for(broker).dispatch(raw_envelope, transport)`
is the single entry point every transport uses.
"""

from agent_auth.admin_api import import_ops as _import_ops  # noqa: F401  imports sealed on the phone
from agent_auth.admin_api import mac_ops as _mac_ops  # noqa: F401  vault, policy, pairing, health
from agent_auth.admin_api import ops as _ops  # noqa: F401  registers the handlers
from agent_auth.admin_api import update_ops as _update_ops  # noqa: F401  updates approved on the phone
from agent_auth.admin_api.core import REGISTRY, AdminAPI, AdminError, Ctx, Scope, admin_for, op

__all__ = ["REGISTRY", "AdminAPI", "AdminError", "Ctx", "Scope", "admin_for", "op"]
