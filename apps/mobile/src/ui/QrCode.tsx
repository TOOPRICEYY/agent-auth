import { View } from "react-native";
import { encode } from "uqr";

/**
 * A QR code drawn with plain views: no native module, nothing to link.
 * Always dark on white with a quiet margin, whatever the theme, because that
 * is what scanners read most reliably.
 */
export function QrCode({ value, size }: { value: string; size: number }) {
  const { data } = encode(value, { ecc: "M", border: 2 });
  const cell = Math.floor(size / data.length);
  return (
    <View style={{ backgroundColor: "#FFFFFF", alignSelf: "center" }} accessibilityLabel="This phone's code">
      {data.map((row, y) => (
        <View key={y} style={{ flexDirection: "row" }}>
          {row.map((dark, x) => (
            <View key={x} style={{ width: cell, height: cell, backgroundColor: dark ? "#000000" : "#FFFFFF" }} />
          ))}
        </View>
      ))}
    </View>
  );
}
