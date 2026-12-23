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

import { rs } from "./request";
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
    setBelow(view > 0 && content - view - y > 24);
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
            hitSlop={8}
            onPress={() => scroll.current?.scrollTo({ y: sizes.current.y + sizes.current.view * 0.8, animated: true })}
          >
            <Text style={[rs.small, rs.bold, { color: theme.accent, textAlign: "center" }]}>More to read ↓</Text>
          </Pressable>
        ) : null}
        {footer}
      </View>
    </View>
  );
}

// Longer than this it takes more than three lines on the narrowest iPhone.
const SHORT = 100;

/** The reason a request came with, short enough to leave room for the request and whole at a tap. */
export function ReasonLine({ reason, label }: { reason: string | undefined; label: string }) {
  const theme = useTheme();
  const [whole, setWhole] = useState(false);
  const said = reason?.trim().replace(/\s*\n\s*/g, " ");
  const long = (said?.length ?? 0) > SHORT;
  const words = (
    <Text style={[rs.left, styles.reason, { color: theme.warnText }]} numberOfLines={long && !whole ? 3 : undefined}>
      {said ? `“${said}”` : "No reason was given."}
    </Text>
  );
  return (
    <View style={[styles.reasonBox, { backgroundColor: theme.warnBg }]}>
      <Text style={[rs.small, { color: theme.warnText }]}>{label}</Text>
      {whole ? <ScrollView style={styles.whole}>{words}</ScrollView> : words}
      {long ? (
        <Pressable accessibilityRole="button" hitSlop={10} onPress={() => setWhole(!whole)}>
          <Text style={[rs.small, rs.bold, { color: theme.warnText }]}>{whole ? "Show less" : "Show all of it"}</Text>
        </Pressable>
      ) : null}
    </View>
  );
}

const styles = StyleSheet.create({
  footer: { borderTopWidth: StyleSheet.hairlineWidth, paddingHorizontal: 16, paddingTop: 10, gap: 8 },
  reasonBox: { borderRadius: 10, paddingHorizontal: 12, paddingVertical: 8, gap: 2 },
  reason: { fontSize: 17, lineHeight: 22, fontWeight: "600" },
  whole: { maxHeight: 200 },
});
