/** Where each customer has a name of their own under the same last two parts. */
const SHARED = /\.(github\.io|gitlab\.io|pages\.dev|workers\.dev|vercel\.app|netlify\.app|herokuapp\.com|web\.app|firebaseapp\.com|azurewebsites\.net|cloudfront\.net|amazonaws\.com|myshopify\.com|blogspot\.com)$/;
// The likes of bank.co.uk and shop.com.au, where the last two parts belong to no one.
const COUNTRY = /\.(com?|org|net|gov|edu|ac|or|ne|go|gob|gouv)\.[a-z]{2}$/;

/** The host of an address, without its port. */
export const hostName = (address: string): string => address.toLowerCase().replace(/^https?:\/\//, "").replace(/[:/].*$/, "");

/**
 * Whether two hosts belong to one site, as far as their names tell. Not the
 * whole public suffix list: only good for choosing how loud a warning is.
 */
export function sameSite(a: string, b: string): boolean {
  if (a === b) return true;
  if (/^[\d.]+$/.test(a) || /^[\d.]+$/.test(b)) return false;
  const site = (host: string) => host.split(".").slice(COUNTRY.test(host) || SHARED.test(host) ? -3 : -2).join(".");
  return a.includes(".") && site(a) === site(b);
}
