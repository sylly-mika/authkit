// WHY: this uses the package the way an installing app does: from the packed
// file, with no bundler.
import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { packPackage } from "./pack.mjs";

const root = resolve(import.meta.dirname, "..");
const failures = [];

const FORBIDDEN_SCRIPTS = ["preinstall", "install", "postinstall", "prepare", "prepack", "postpack"];
const MODULES = ["gate", "index", "labels", "page", "styles", "window"];
const FILES = [
  "package.json",
  "README.md",
  "LICENSE",
  ...MODULES.flatMap((name) => [`dist/${name}.js`, `dist/${name}.d.ts`]),
];
const EXPORTS = "SignInWindow,createSessionGate,defaultLabels";
const LINKED = ["react", "react-dom", "@types/react", "@types/react-dom"];

const PROBE_MJS = `import * as kit from "@sylly-mika/authkit";
import react from "react";
import server from "react-dom/server";

export const names = Object.keys(kit).sort();
export const html = server.renderToString(
  react.createElement(kit.SignInWindow, {
    gate: kit.createSessionGate(),
    signIn: async () => ({ userId: "u1", accept() {} }),
    onLeave() {},
  }),
);
`;

const PROBE_TS = `import { createSessionGate, defaultLabels, SignInWindow } from "@sylly-mika/authkit";
import type { SessionGate, SessionUser, SignInResult, SignInWindowLabels, SignInWindowProps } from "@sylly-mika/authkit";

const user: SessionUser = { id: "u1", email: "pat@example.com" };
const gate: SessionGate = createSessionGate({ ignore: (url) => url.endsWith("/login") });
gate.setUser(user);
export const send: typeof fetch = gate.wrap(fetch);
const labels: SignInWindowLabels = defaultLabels;
const result: SignInResult = { userId: "u1", accept: () => {} };
// @ts-expect-error a result needs accept
const partial: SignInResult = { userId: "u1" };
const props: SignInWindowProps = {
  gate,
  signIn: async () => result,
  onLeave: () => {},
  errorText: (error) => String(error),
  labels: { title: "x" },
  className: "x",
  reload: () => {},
};
export const used = [SignInWindow, labels, partial, props];
`;

function checkScripts() {
  const pkg = JSON.parse(readFileSync(join(root, "package.json"), "utf8"));
  for (const name of FORBIDDEN_SCRIPTS) {
    if (pkg.scripts && name in pkg.scripts) {
      failures.push(`package.json has a "${name}" script; an install would run it`);
    }
  }
}

function pack(tmp) {
  const info = packPackage(["--offline", "--ignore-scripts", "--pack-destination", tmp]);
  const paths = info.files.map((f) => f.path);
  for (const p of paths) {
    if (!FILES.includes(p)) failures.push(`packed file not allowed: ${p}`);
  }
  for (const p of FILES) {
    if (!paths.includes(p)) failures.push(`packed file missing: ${p}`);
  }
  return join(tmp, info.filename);
}

function makeApp(tmp, tarball) {
  const app = join(tmp, "app");
  const pkgDir = join(app, "node_modules", "@sylly-mika", "authkit");
  mkdirSync(pkgDir, { recursive: true });
  mkdirSync(join(app, "node_modules", "@types"), { recursive: true });
  execFileSync("tar", ["-xzf", tarball, "-C", pkgDir, "--strip-components=1"]);
  for (const dep of LINKED) {
    symlinkSync(join(root, "node_modules", dep), join(app, "node_modules", dep), "dir");
  }
  writeFileSync(join(app, "package.json"), JSON.stringify({ name: "authkit-probe", private: true, type: "module" }));
  writeFileSync(join(app, "probe.mjs"), PROBE_MJS);
  writeFileSync(join(app, "probe.ts"), PROBE_TS);
  return { app, pkgDir };
}

function checkModules(pkgDir) {
  const dist = join(pkgDir, "dist");
  for (const file of readdirSync(dist).filter((f) => f.endsWith(".js"))) {
    const source = readFileSync(join(dist, file), "utf8");
    for (const [, spec] of source.matchAll(/(?:\bfrom\s*|^import\s*|\bimport\(\s*)["']([^"']+)["']/gm)) {
      if (!spec.startsWith("./") && !/^(react|react-dom)(\/|$)/.test(spec)) {
        failures.push(`dist/${file} imports ${spec}, which is not a peer`);
      }
    }
  }
  if (!readFileSync(join(dist, "window.js"), "utf8").startsWith('"use client";')) {
    failures.push('dist/window.js does not start with "use client"');
  }
}

async function checkRuntime(app) {
  try {
    const probe = await import(pathToFileURL(join(app, "probe.mjs")).href);
    if (probe.names.join(",") !== EXPORTS) failures.push(`runtime exports are ${probe.names.join(",")}`);
    if (probe.html !== "") failures.push("the window rendered markup while no session had ended");
  } catch (err) {
    failures.push(`runtime import failed: ${err instanceof Error ? err.message : String(err)}`);
  }
}

function checkTypes(app) {
  const tsc = join(root, "node_modules", "typescript", "bin", "tsc");
  for (const [resolution, module] of [["nodenext", "nodenext"], ["bundler", "esnext"]]) {
    const config = join(app, `tsconfig.${resolution}.json`);
    writeFileSync(
      config,
      JSON.stringify({
        compilerOptions: {
          strict: true,
          noEmit: true,
          target: "ES2022",
          lib: ["ES2022", "DOM", "DOM.Iterable"],
          module,
          moduleResolution: resolution,
          jsx: "react-jsx",
          skipLibCheck: true,
          types: [],
        },
        files: ["probe.ts"],
      }),
    );
    try {
      execFileSync(process.execPath, [tsc, "-p", config], { cwd: app, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] });
    } catch (err) {
      failures.push(`types (${resolution}) failed:\n${err.stdout || err.message}`);
    }
  }
}

const tmp = mkdtempSync(join(tmpdir(), "authkit-pack-"));
try {
  checkScripts();
  const { app, pkgDir } = makeApp(tmp, pack(tmp));
  checkModules(pkgDir);
  await checkRuntime(app);
  checkTypes(app);
} catch (err) {
  failures.push(`check:pack stopped: ${err.stderr || err.message}`);
} finally {
  rmSync(tmp, { recursive: true, force: true });
}

if (failures.length > 0) {
  console.error("check:pack: FAILED");
  for (const f of failures) console.error(`- ${f}`);
  process.exit(1);
}
console.log("check:pack: ok");
