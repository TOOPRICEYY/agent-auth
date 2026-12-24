"""The broker daemon: a web app on this computer that the agent, the Chrome extension and the approver apps talk to.

Each file has one job and adds its own addresses to `core.app`:

  core          the app, the check every request passes first, and the broker behind it
  browsing      the browsers that agent-auth itself runs
  logins        which stored login a request is for
  callers       work that ends when whoever asked for it has gone
  lifecycle     what starts and stops with the daemon
  sessions      the agent's own browser sessions
  asks          the agent asks for a sign-in in the user's Chrome
  wishes        the extension picks that up and says how it went
  fills         the extension asks for a login to type into the page
  handing_over  signing in with agent-auth's own browser and handing the session over
  passkeys      signing with a passkey, and making one
  admin_calls   the approver apps

core uses none of the others, and logins, browsing and callers use only core. What a file needs of another it takes by the
file's name (`core._broker()`), so there is one copy of every value that changes while the daemon runs.
"""

from agent_auth.daemon import (  # noqa: F401 - each adds its addresses to the app
    admin_calls,
    asks,
    browsing,
    callers,
    core,
    fills,
    handing_over,
    lifecycle,
    logins,
    passkeys,
    sessions,
    wishes,
)
from agent_auth.daemon.core import app  # noqa: F401
