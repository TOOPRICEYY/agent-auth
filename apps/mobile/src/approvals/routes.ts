import type { Found } from "./inbox";

export type RequestKind = Found["kind"];

const ROUTES = {
  approval: "/approval/[id]",
  transfer: "/transfer/[id]",
  fill: "/fill/[id]",
  session: "/session/[id]",
  handoff: "/handoff/[id]",
} as const;

export const routeFor = (kind: RequestKind) => ROUTES[kind];
