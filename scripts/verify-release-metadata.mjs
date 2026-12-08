import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const rootDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

function assert(condition, message) {
  if (!condition) {
    throw new Error(message);
  }
}

const packageJson = JSON.parse(fs.readFileSync(path.join(rootDir, "package.json"), "utf8"));
assert(
  packageJson.name === "@ritualdev-lab/dbshield",
  `Unexpected npm package name: ${packageJson.name}`,
);
assert(
  packageJson.private !== true,
  "Canonical repository package.json must not be marked private",
);
assert(
  packageJson.license === "MIT",
  `Expected package.json license to be MIT, got: ${packageJson.license}`,
);
assert(
  packageJson.repository?.url === "git+https://github.com/RitualDev-Lab/DBShield.git",
  `Unexpected repository.url: ${packageJson.repository?.url}`,
);

const rootLicense = fs.readFileSync(path.join(rootDir, "LICENSE"), "utf8");
assert(rootLicense.startsWith("MIT License"), "Root LICENSE must contain the MIT License");

const serverJson = JSON.parse(fs.readFileSync(path.join(rootDir, "server.json"), "utf8"));
assert(
  serverJson.version === packageJson.version,
  `server.json version (${serverJson.version}) != package.json version (${packageJson.version})`,
);
const npmPkg = serverJson.packages?.find(
  (pkg) => pkg.registryType === "npm" && pkg.identifier === packageJson.name,
);
assert(npmPkg, `server.json missing npm entry for ${packageJson.name}`);
assert(
  npmPkg.version === packageJson.version,
  `server.json npm package version (${npmPkg.version}) != package.json version (${packageJson.version})`,
);

const cliTs = fs.readFileSync(path.join(rootDir, "src", "cli.ts"), "utf8");
assert(
  cliTs.includes(`const VERSION = "${packageJson.version}";`),
  `src/cli.ts VERSION does not match ${packageJson.version}`,
);

const pyProject = fs.readFileSync(path.join(rootDir, "sdks", "python", "pyproject.toml"), "utf8");
assert(
  /^name = "dbshield-defense"$/m.test(pyProject),
  'sdks/python/pyproject.toml name must be "dbshield-defense"',
);
assert(
  /^license = \{ text = "MIT" \}$/m.test(pyProject),
  'sdks/python/pyproject.toml license must be { text = "MIT" }',
);
assert(
  pyProject.includes('"License :: OSI Approved :: MIT License"'),
  "sdks/python/pyproject.toml must include MIT License classifier",
);
assert(
  /^Repository = "https:\/\/github\.com\/RitualDev-Lab\/DBShield"$/m.test(pyProject),
  "sdks/python/pyproject.toml Repository URL must point to RitualDev-Lab/DBShield",
);

const pyLicense = fs.readFileSync(path.join(rootDir, "sdks", "python", "LICENSE"), "utf8");
assert(pyLicense.startsWith("MIT License"), "sdks/python/LICENSE must contain the MIT License");

const pyVersionMatch = pyProject.match(/^version = "([^"]+)"$/m);
assert(pyVersionMatch, "Missing version in sdks/python/pyproject.toml");
const pyInit = fs.readFileSync(
  path.join(rootDir, "sdks", "python", "dbshield", "__init__.py"),
  "utf8",
);
assert(
  pyInit.includes(`__version__ = "${pyVersionMatch[1]}"`),
  `sdks/python/dbshield/__init__.py __version__ must match ${pyVersionMatch[1]}`,
);

const githubRepo = process.env.GITHUB_REPOSITORY;
if (githubRepo) {
  assert(
    githubRepo === "RitualDev-Lab/DBShield",
    `Refusing canonical publish from non-canonical repository: ${githubRepo}`,
  );
}

console.log(
  `Verified canonical release metadata for ${packageJson.name}@${packageJson.version} and dbshield-defense@${pyVersionMatch[1]}`,
);
