// SPDX-License-Identifier: AGPL-3.0-or-later
import { readFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";

// Loads the bundled browser login script (dist/login.js) that ships beside the
// compiled server. Pass this as `loginScript` to createGateway().
export async function defaultLoginScript(): Promise<string> {
  const path = fileURLToPath(new URL("./login.js", import.meta.url));
  return readFile(path, "utf8");
}