import { router } from "expo-router";
import { useEffect } from "react";

import { isPending, onExport } from "../../modules/credential-exchange";

/** Opens the import screen when another password manager exports to this app, including when that started it. */
export function ImportListener() {
  useEffect(() => {
    const open = () => router.navigate("/import");
    const stop = onExport(open);
    if (isPending()) open();
    return stop;
  }, []);
  return null;
}
