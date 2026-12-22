/**
 * Which screen an outside link opens.
 *
 * Anything on this phone can open an agentauth:// link, a web page included,
 * so a link may only ever bring up a screen, never do something. A pairing
 * link is shown with the computer's address and waits for a tap. The codes
 * that say "this device is in front of me" (a browser's, another approver's)
 * open the scanner and are not read from the link: only the camera can vouch
 * for them.
 */
export function screenForLink(link: string): string {
  const match = /^agentauth:\/\/\/?([a-z-]+)?(?:\/([^?#]*))?(?:\?[^#]*)?(?:#(.*))?$/i.exec(link);
  // Not one of ours: the router's own paths (a development build's address, "/") pass as they are.
  if (!match) return /^[a-z][a-z0-9+.-]*:\/\//i.test(link) ? "/" : link;
  const [, what = "", rest = "", code = ""] = match;
  switch (what.toLowerCase()) {
    case "approval":
      // The id only finds the request; what is shown comes from the relay, verified.
      return /^[A-Za-z0-9_-]{1,64}$/.test(rest) ? `/approval/${rest}` : "/";
    case "pair":
      return /^[A-Za-z0-9_-]+$/.test(code) ? `/pair?code=${code}` : "/pair";
    case "browser":
      return "/pair?mode=browser";
    default:
      return "/";
  }
}
