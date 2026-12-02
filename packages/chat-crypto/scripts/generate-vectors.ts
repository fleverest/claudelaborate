// Writes test/vectors.json from the independent node:crypto implementation.
// Run with `npm run vectors` (Node 22.6+ for TypeScript type stripping).
import { writeFileSync } from "node:fs";
import { generateVectors } from "../test/vectors-node.ts";

const path = new URL("../test/vectors.json", import.meta.url);
writeFileSync(path, `${JSON.stringify(generateVectors(), null, 2)}\n`);
console.log(`wrote ${path.pathname}`);
