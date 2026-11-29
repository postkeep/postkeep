#!/usr/bin/env bun
// Writes the generated regions of README.md, docs/clients.md and llms-install.md (run in site/: bun run regions).
// A region is the text between "<!-- generated:NAME -->" and "<!-- /generated -->", each marker on its own line,
// and is made from src/data/clients.json and the copy deck's slots. Edit the source, never the region.
// {url} is the hosted address, or the example address where a self-hosted server is meant; {name} is the
// server's name; {repo} and {slug} are the repository's URL and its path on GitHub.
// render() is pure: the facts test imports it and checks that every file is current.
import { readFileSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { t } from "../src/lib/copy";
import { SITE } from "../src/lib/data";
import data from "../src/data/clients.json";

type Snippet = { lang: "sh" | "json"; text: string };
type Entry = { name: string; group: "apps" | "other"; how: string; snippet?: Snippet; link?: keyof typeof LINKS; after?: string };

const ROOT = resolve(import.meta.dir, "../..");
const { name, hosted } = data;
const clients = data.clients as Entry[];
const example = t("home.install.connect.url");
const config = encodeURIComponent(btoa(JSON.stringify({ url: hosted })));
/** One-click installs, as `https://` links built from the name and the hosted address only. */
const LINKS = {
  cursor: `https://cursor.com/install-mcp?name=${name}&config=${config}`,
  vscode: `https://vscode.dev/redirect?url=${encodeURIComponent(`vscode:mcp/install?${encodeURIComponent(JSON.stringify({ name, type: "http", url: hosted }))}`)}`,
  lmstudio: `https://lmstudio.ai/install-mcp?name=${name}&config=${config}`,
};

const fill = (text: string, url: string) =>
  text.replaceAll("{url}", url).replaceAll("{name}", name).replaceAll("{repo}", SITE.source.web).replaceAll("{slug}", SITE.source.web.replace("https://github.com/", ""));
/** The heading id the site and GitHub give a heading. */
const anchor = (title: string) => title.toLowerCase().replace(/[^a-z0-9 -]/g, "").replaceAll(" ", "-");
const block = (s: Snippet, url: string) => `\`\`\`${s.lang}\n${fill(s.text, url)}\n\`\`\``;
const lines = (s: Snippet) => fill(s.text, hosted).split("\n").map((line) => `\`${line}\``);

/** An app's section of docs/clients.md: how, the example block, what follows, then the postkeep Cloud line. */
const section = (c: Entry, level: string) =>
  [
    `${level} ${c.name}`,
    fill(c.how, example),
    c.snippet && block(c.snippet, example),
    c.after && fill(c.after, example),
    c.link ? `On postkeep Cloud: [Add to ${c.name}](${LINKS[c.link]}).` : c.snippet && `On postkeep Cloud:\n\n${block(c.snippet, hosted)}`,
  ].filter(Boolean).join("\n\n");
const group = (g: Entry["group"], level: string) => clients.filter((c) => c.group === g).map((c) => section(c, level)).join("\n\n");

const row = (c: Entry) => {
  const to = `docs/clients.md#${anchor(c.name)}`;
  const cell = c.link ? `[Add to ${c.name}](${LINKS[c.link]})` : c.snippet?.lang === "sh" ? lines(c.snippet).join("<br>") : c.snippet ? `[JSON entry](${to})` : `Paste \`${hosted}\``;
  return `| [${c.name}](${to}) | ${cell} |`;
};

const REGIONS: Record<string, Record<string, () => string>> = {
  "docs/clients.md": {
    hosted: () => `On postkeep Cloud the address is \`${hosted}\`. You sign in to your postkeep account, and one connection covers every mailbox you add there. The notes below about one mailbox for each connection and about \`/account\` are for a server you run.`,
    apps: () => group("apps", "##"),
    other: () => group("other", "###"),
  },
  "README.md": {
    cloud: () => `**postkeep Cloud** is the hosted service. ${t("compare.cloud.good[0]")} Add \`${hosted}\` to your agent app ([steps for each app](docs/clients.md)), or start at [postkeep.ai](${SITE.cloud.url}).`,
    clients: () => ["| Agent app | Add postkeep Cloud |", "| --- | --- |", ...clients.map(row)].join("\n"),
  },
  "llms-install.md": {
    clients: () => `postkeep Cloud's address is \`${hosted}\`.\n\n${clients.filter((c) => c.snippet).map((c) => `- ${c.name}: ${lines(c.snippet!).join(" && ")}`).join("\n")}`,
  },
};
/** The files with generated regions. */
export const FILES = Object.keys(REGIONS);

/** `text` of `file` with each region written out; an unknown, missing, repeated or unclosed region is an error. */
export function render(file: string, text: string): string {
  const regions = REGIONS[file];
  if (!regions) throw new Error(`regions: ${file} has no generated regions`);
  const seen = new Set<string>();
  const out = text.replace(/^<!-- generated:(\S+) -->\n[\s\S]*?^<!-- \/generated -->$/gm, (_, key: string) => {
    const make = regions[key];
    if (!make) throw new Error(`regions: ${file} has an unknown region "${key}"`);
    seen.add(key);
    return `<!-- generated:${key} -->\n\n${make()}\n\n<!-- /generated -->`;
  });
  for (const key of Object.keys(regions)) if (!seen.has(key)) throw new Error(`regions: ${file} is missing its region "${key}"`);
  if ((text.match(/^<!-- \/?generated/gm) ?? []).length !== 2 * seen.size) throw new Error(`regions: ${file} has a repeated, unclosed or stray marker`);
  return out;
}

if (import.meta.main) {
  for (const file of FILES) {
    const path = join(ROOT, file);
    writeFileSync(path, render(file, readFileSync(path, "utf8")));
  }
}
