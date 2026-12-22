import { screenForLink } from "@/linking";

/** A link that opened the app from outside it (a push click, the system camera), as the screen to show. */
export function redirectSystemPath({ path }: { path: string; initial: boolean }): string {
  return screenForLink(path);
}
