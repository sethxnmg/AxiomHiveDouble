import { execFile } from "child_process";
import { promisify } from "util";

const execFileAsync = promisify(execFile);

export interface ScanResult {
  target: string;
  stdout: string;
  stderr: string;
}

export async function runNmap(target: string, args: string[] = ["-sV", "-T4"]): Promise<ScanResult> {
  if (!target || target.includes(";") || target.includes("&")) {
    throw new Error("Invalid target.");
  }
  const { stdout, stderr } = await execFileAsync("nmap", [target, ...args]);
  return { target, stdout, stderr };
}
