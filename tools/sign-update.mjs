// Sign a checksum file with the release key (PEM in SPECTRE_SIGNING_KEY).
// Output: 128 hex chars (ECDSA P-256 r || s), one line.
import { sign } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";

const key = process.env.SPECTRE_SIGNING_KEY;
if (!key) {
  console.error("SPECTRE_SIGNING_KEY is missing");
  process.exit(1);
}
const sumsPath = process.argv[2] ?? "SHA256SUMS.txt";
const sigPath = process.argv[3] ?? "SHA256SUMS.txt.sig";
const data = readFileSync(sumsPath);
const sig = sign("sha256", data, { key, dsaEncoding: "ieee-p1363" });
writeFileSync(sigPath, sig.toString("hex") + "\n");
console.log("signed " + sumsPath + " -> " + sigPath);
