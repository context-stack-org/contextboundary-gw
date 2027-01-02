import { execFile } from "node:child_process";
import { chmod, lstat, mkdir, readFile, realpath, writeFile } from "node:fs/promises";
import { basename, dirname, isAbsolute, relative, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";

const execute = promisify(execFile);
const workspace = fileURLToPath(new URL("../..", import.meta.url));

async function outsideRepo(path) {
  const full = resolve(path);
  const base = await realpath(dirname(full));
  const location = relative(await realpath(workspace), base);
  if (location !== ".." && !location.startsWith(".." + sep) && !isAbsolute(location))
    throw new Error("Use a private directory outside both the checkout and its parent folder.");
  return resolve(base, basename(full));
}

function windowsPathCommand(path, command) {
  return execute("powershell.exe", ["-NoProfile", "-NonInteractive", "-Command",
    "$ErrorActionPreference='Stop';$p='" + path.replaceAll("'", "''") + "';" + command],
  { windowsHide: true });
}

export async function makePrivateDirectory(path) {
  const full = await outsideRepo(path);
  await mkdir(full, { mode: 0o700 });
  if (process.platform === "win32") {
    await windowsPathCommand(full, "$sid=[Security.Principal.WindowsIdentity]::GetCurrent().User;" +
      "$section=[Security.AccessControl.AccessControlSections]::Access;" +
      "$a=[IO.Directory]::GetAccessControl($p,$section);" +
      "$a.SetSecurityDescriptorSddlForm('D:P(A;OICI;FA;;;' + $sid.Value + ')',$section);" +
      "[IO.Directory]::SetAccessControl($p,$a)");
  } else await chmod(full, 0o700);
  return full;
}

export async function privateJson(path) {
  const full = await outsideRepo(path);
  const info = await lstat(full);
  if (!info.isFile()) throw new Error("Expected a regular private file.");
  if (process.platform === "win32") {
    await windowsPathCommand(full, "$sid=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value;" +
      "$a=[IO.File]::GetAccessControl($p);" +
      "if($a.GetOwner([Security.Principal.SecurityIdentifier]).Value -ne $sid){throw 'Wrong private file owner'};" +
      "foreach($r in $a.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])){" +
      "if($r.AccessControlType -eq 'Allow' -and $r.IdentityReference.Value -ne $sid){throw 'Private file access is too broad'}}");
  } else if (info.uid !== process.getuid() || info.mode & 0o077) {
    throw new Error("Private file access is too broad.");
  }
  return readJson(full);
}

export async function readJson(path) {
  const bytes = await readFile(path);
  const utf16 = bytes[0] === 255 && bytes[1] === 254;
  return JSON.parse(bytes.toString(utf16 ? "utf16le" : "utf8").replace(/^\uFEFF/u, ""));
}

export function writePrivate(path, data) {
  return writeFile(path, JSON.stringify(data, null, 2) + "\n", { mode: 0o600, flag: "wx" });
}
