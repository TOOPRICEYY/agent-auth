import { createContext, useContext } from "react";

/** Set by RequestFrame, whose buttons and the keyboard cover part of a request. */
export const Reveal = createContext<() => void>(() => undefined);

/** For a text box in the frame to call when it gets the focus, so that it is not left behind the buttons. */
export const useReveal = () => useContext(Reveal);
