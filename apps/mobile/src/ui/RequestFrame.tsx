import { type ReactNode, createContext, useCallback, useContext, useEffect, useRef, useState } from "react";
import {
  Keyboard,
  Platform,
  Pressable,
  ScrollView,
  type ScrollViewInstance,
  StyleSheet,
  Text,
  TextInput,
  View,
  type ViewInstance,
  useWindowDimensions,
} from "react-native";
import { useSafeAreaInsets } from "react-native-safe-area-context";

import { pageLine } from "@/fill/ask";

import { clock, rs } from "./request";
import { useTheme } from "./theme";

/** How much of the screen the keyboard covers. The number pad has no key to close it, so the buttons move above it. */
function useKeyboardHeight(): number {
  const [height, setHeight] = useState(0);
  const { height: screen } = useWindowDimensions();
  useEffect(() => {
    const ios = Platform.OS === "ios";
    const shown = Keyboard.addListener(ios ? "keyboardWillChangeFrame" : "keyboardDidShow", (e) =>
      setHeight(ios ? Math.max(0, screen - e.endCoordinates.screenY) : 0),
    );
    const hidden = Keyboard.addListener(ios ? "keyboardWillHide" : "keyboardDidHide", () => setHeight(0));
    return () => {
      shown.remove();
      hidden.remove();
    };
  }, [screen]);
  return height;
}

/** Whether the keyboard is up, when the buttons' part of the screen has to be as small as it can. */
const Crowded = createContext(false);

/** The reason and buttons share the screen with the request, so with large text they grow less than the rest. */
export const FOOTER_SCALE = 1.3;

const Reveal = createContext<() => void>(() => undefined);

/** For a text box in the frame to call when it gets the focus, so that it is not left behind the buttons. */
export const useReveal = () => useContext(Reveal);

/**
 * A request screen whose reason and buttons never scroll away. While part of
 * the request has not been on screen yet, a line above the buttons says so.
 */
export function RequestFrame({ children, footer }: { children: ReactNode; footer: ReactNode }) {
  const theme = useTheme();
  const insets = useSafeAreaInsets();
  const keyboard = useKeyboardHeight();
  const scroll = useRef<ScrollViewInstance>(null);
  const area = useRef<ViewInstance>(null);
  const sizes = useRef({ content: 0, view: 0, y: 0 });
  const [below, setBelow] = useState(false);

  const measure = useCallback((change: Partial<typeof sizes.current>) => {
    Object.assign(sizes.current, change);
    const { content, view, y } = sizes.current;
    // With no room left at all the line would make itself come and go.
    if (view > 40) setBelow(content - view - y > 24);
  }, []);

  const reveal = useCallback(() => {
    // Once the space above the keyboard has been laid out.
    setTimeout(() => {
      const box = TextInput.State.currentlyFocusedInput();
      if (!box) return;
      area.current?.measureInWindow((_x, top, _w, height) =>
        box.measureInWindow((_bx, y, _bw, h) => {
          const hidden = y + h + 16 - (top + height);
          if (hidden > 0) scroll.current?.scrollTo({ y: sizes.current.y + hidden, animated: true });
        }),
      );
    }, 80);
  }, []);
  useEffect(() => {
    if (keyboard > 0) reveal();
  }, [keyboard, reveal]);

  return (
    <View style={[rs.fill, { paddingBottom: keyboard }]}>
      <View ref={area} style={rs.fill}>
        <ScrollView
          ref={scroll}
          style={rs.fill}
          contentContainerStyle={rs.scroll}
          keyboardShouldPersistTaps="handled"
          keyboardDismissMode="on-drag"
          scrollEventThrottle={32}
          onLayout={(e) => measure({ view: e.nativeEvent.layout.height })}
          onContentSizeChange={(_, content) => measure({ content })}
          onScroll={(e) => measure({ y: e.nativeEvent.contentOffset.y })}
        >
          <Reveal.Provider value={reveal}>{children}</Reveal.Provider>
        </ScrollView>
      </View>
      <View
        style={[
          styles.footer,
          { backgroundColor: theme.card, borderColor: theme.border, paddingBottom: 12 + (keyboard > 0 ? 0 : insets.bottom) },
        ]}
      >
        {below && keyboard === 0 ? (
          <Pressable
            accessibilityRole="button"
            hitSlop={14}
            onPress={() => scroll.current?.scrollTo({ y: sizes.current.y + sizes.current.view * 0.8, animated: true })}
          >
            <Text maxFontSizeMultiplier={FOOTER_SCALE} style={[rs.small, rs.bold, { color: theme.accent, textAlign: "center" }]}>More to read ↓</Text>
          </Pressable>
        ) : null}
        <Crowded.Provider value={keyboard > 0}>{footer}</Crowded.Provider>
      </View>
    </View>
  );
}

// Longer than this it takes more than three lines on the narrowest iPhone.
const SHORT = 100;

/** The reason a request came with, short enough to leave room for the request and whole at a tap. */
export function ReasonLine({ reason, label }: { reason: string | undefined; label: string }) {
  const theme = useTheme();
  const crowded = useContext(Crowded);
  const [opened, setOpened] = useState(false);
  const said = pageLine(reason);
  // Letters of other scripts can be several times as wide, so they always get the choice.
  const long = said.length > SHORT || /[^\u0000-\u024f\u2010-\u2026]/.test(said);
  const whole = opened && !crowded;
  const words = (
    <Text
      maxFontSizeMultiplier={FOOTER_SCALE}
      style={[rs.left, styles.reason, { color: theme.text }]}
      numberOfLines={crowded ? 1 : whole ? undefined : 3}
    >
      {said ? `“${said}”` : "No reason was given."}
    </Text>
  );
  return (
    <View style={[styles.reasonBox, { borderColor: theme.muted }]}>
      <Text maxFontSizeMultiplier={FOOTER_SCALE} style={[rs.small, { color: theme.muted }]}>
        {label}
      </Text>
      {whole ? (
        <ScrollView style={styles.whole} scrollsToTop={false}>
          {words}
        </ScrollView>
      ) : (
        words
      )}
      {long && !crowded ? (
        <Pressable accessibilityRole="button" hitSlop={14} onPress={() => setOpened(!opened)}>
          <Text maxFontSizeMultiplier={FOOTER_SCALE} style={[rs.small, rs.bold, { color: theme.accent }]}>
            {whole ? "Show less" : "Show all of it"}
          </Text>
        </Pressable>
      ) : null}
    </View>
  );
}

/** What went wrong or is still going on, never so tall that it takes the buttons off the screen. */
export function FooterNote({ children }: { children: ReactNode }) {
  return (
    <ScrollView style={styles.note} scrollsToTop={false}>
      {children}
    </ScrollView>
  );
}

/** Which site this is about and how long is left, still in view at the end of a long request. */
export function SiteLine({ origin, secondsLeft }: { origin: string; secondsLeft: number }) {
  const theme = useTheme();
  return (
    <View style={styles.site}>
      {/* Cut at the front: who owns an address is at its end. */}
      <Text maxFontSizeMultiplier={FOOTER_SCALE} style={[rs.small, rs.bold, styles.shrink, { color: theme.text }]} numberOfLines={1} ellipsizeMode="head">
        {origin}
      </Text>
      <Text maxFontSizeMultiplier={FOOTER_SCALE} style={[rs.small, { color: secondsLeft <= 30 ? theme.deny : theme.muted }]}>
        expires in {clock(secondsLeft)}
      </Text>
    </View>
  );
}

const styles = StyleSheet.create({
  footer: { borderTopWidth: StyleSheet.hairlineWidth, paddingHorizontal: 16, paddingTop: 10, gap: 8 },
  reasonBox: { borderLeftWidth: 3, paddingLeft: 10, gap: 2 },
  reason: { fontSize: 17, lineHeight: 22, fontWeight: "600" },
  // Ends half way through a line, which shows that there is more.
  whole: { maxHeight: 187 },
  note: { flexGrow: 0, maxHeight: 88 },
  site: { flexDirection: "row", justifyContent: "space-between", gap: 12 },
  shrink: { flexShrink: 1 },
});
