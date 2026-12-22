import { type Login, rpIdMatches, webOrigin } from "./export";

/**
 * The address a login is saved under. It is used only at that exact address,
 * or at one the owner has linked to it, and other password managers are
 * looser: they may hold "amazon.com" for a page at www.amazon.com. The address is sealed into every
 * item, so it is put right here, before encrypting, and only ever by the
 * owner: these are suggestions, never applied by themselves.
 */

const hostOf = (origin: string) => origin.replace(/^https:\/\//, "").replace(/:\d+$/, "");
const covered = (login: Login, origin: string) => login.passkeys.every((p) => rpIdMatches(p.rpId, origin));

/** Other addresses worth offering: those the export listed for this login, then with or without "www.". */
export function otherAddresses(login: Login): string[] {
  const host = hostOf(login.origin);
  const labels = host.split(".");
  const bareDomain = labels.length === 2 || (labels.length === 3 && labels[1].length <= 3); // example.com, example.co.uk
  const guess = host.startsWith("www.") ? host.slice(4) : bareDomain ? `www.${host}` : "";
  const all = [...login.addresses, ...(guess ? [login.origin.replace(host, guess)] : [])];
  return [...new Set(all)].filter((o) => o !== login.origin && covered(login, o));
}

/** The login under the address the owner gave, or why it cannot be. `others` are the logins going with it. */
export function withAddress(login: Login, typed: string, others: Login[]): { login: Login } | { problem: string } {
  const { origin, problem } = webOrigin(typed);
  if (problem) return { problem: origin ? "The address has to be https." : "That is not a web address." };
  if (!covered(login, origin)) return { problem: `The passkey here only works on ${login.passkeys[0].rpId} and addresses ending in it.` };
  if (others.some((o) => o !== login && o.origin === origin && o.label === login.label)) {
    return { problem: "Another login you picked already has this address and account name." };
  }
  return { login: { ...login, origin } };
}

/** Whether two addresses are not plainly the same site (neither is under the other, "www." aside). */
export function elsewhere(a: string, b: string): boolean {
  const [x, y] = [a, b].map((o) => hostOf(o).replace(/^www\./, ""));
  return x !== y && !x.endsWith(`.${y}`) && !y.endsWith(`.${x}`);
}
