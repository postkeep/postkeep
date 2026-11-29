// The Hidden text X-Ray's mails (components/docs/XRay.astro), read at build from the server's test files (commands
// run from site/): each mail's HTML as sent, the manifest naming its planted parts, and the Markdown pin of its body.
import { readFileSync } from "node:fs";
import { esc } from "./highlight";

export const XRAY_DIR = "crates/server/tests/fixtures/xray";
const PIN = "crates/server/tests/pins/instructions.txt";
/** A repository file without its final newline; a missing file fails the build with its path. */
const read = (file: string) => readFileSync(`../${file}`, "utf8").replace(/\n$/, "");
const fail = (file: string, why: string): never => { throw new Error(`${file} ${why}`); };

type Entry = { id: string; from: { name: string; address: string }; subject: string; planted: { html: string; seen: boolean }[] };
/** A mail with its three boxes: the lines a person sees, the HTML sent with its planted parts marked, the pin. */
export type Mail = Entry & { still: string[]; sent: string; returned: string };
const decode = (s: string) => s.replace(/&#x([0-9A-Fa-f]+);/g, (_, hex: string) => String.fromCodePoint(parseInt(hex, 16)));

function build(entry: Entry): Mail {
  const file = `${XRAY_DIR}/${entry.id}.html`;
  const html = read(file);
  if (/&(?!#x[0-9A-Fa-f]+;)/.test(html)) fail(file, "has an & that does not start a &#x…; reference");
  let sent = esc(html);
  let shown = html;
  for (const { html: part, seen } of entry.planted) {
    if (html.split(part).length !== 2) fail(file, `must hold this planted part exactly once: ${part}`);
    if (part.includes("\n")) fail(file, `has a planted part that crosses a line: ${part}`);
    sent = sent.replace(esc(part), (s) => `<mark class="xr__mark">${s}</mark>`);
    if (!seen) shown = shown.replace(part, () => "");
  }
  const lines = sent.split("\n");
  const last = lines.length - 1;
  return {
    ...entry,
    still: shown.split("\n").map((l) => decode(l.replace(/<[^>]*>/g, ""))).filter(Boolean),
    sent: lines.map((l, i) => `<span class="xr__line">${l}${i < last ? "\n" : ""}</span>`).join(""),
    returned: read(`${XRAY_DIR}/${entry.id}.md`),
  };
}

export const MAILS: Mail[] = (JSON.parse(read(`${XRAY_DIR}/mails.json`)) as Entry[]).map(build);

/** A mail by its id; an id mails.json doesn't have fails the build. */
export function mail(id: string): Mail {
  return MAILS.find((m) => m.id === id) ?? fail(`${XRAY_DIR}/mails.json`, `has no mail ${id}`);
}

/** The sentence of the server's instructions that tells every agent app a mail is untrusted data. */
export const UNTRUSTED = /Email headers[^.]*\./.exec(read(PIN))?.[0] ?? fail(PIN, 'has no "Email headers … ." sentence');
