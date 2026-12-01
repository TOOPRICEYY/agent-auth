import { useColorScheme } from "react-native";

const light = {
  bg: "#F6F7F9",
  card: "#FFFFFF",
  text: "#101418",
  muted: "#5B6672",
  border: "#DDE2E8",
  accent: "#1F6FEB",
  approve: "#1A7F4B",
  deny: "#C0392B",
  warnBg: "#FFF4D6",
  warnText: "#6B4E00",
};

const dark: typeof light = {
  bg: "#0D1117",
  card: "#161B22",
  text: "#E6EDF3",
  muted: "#9BA7B4",
  border: "#2B333D",
  accent: "#58A6FF",
  approve: "#3FB97A",
  deny: "#F0705F",
  warnBg: "#3A2F0B",
  warnText: "#F2D27A",
};

export type Theme = typeof light;

export const useTheme = (): Theme => (useColorScheme() === "dark" ? dark : light);
