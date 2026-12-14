/**
 * KRY Identity Shield 1.0 — Node.js / Electron Binding (B2B Desktop SaaS & AI Trial Anti-Abuse)
 * Wraps KRY_DemoApp.exe / KRY_AntiSpoof.dll cleanly with zero native C++ build toolchain needed.
 */

const { execFile } = require("child_process");
const path = require("path");

class KryAntiSpoofElectron {
  constructor(binDir = path.resolve(__dirname, "..", "..", "x64", "Release")) {
    this.demoExe = path.join(binDir, "KRY_DemoApp.exe");
    this.cliExe = path.join(binDir, "KRY_AntiSpoof_CLI.exe");
  }

  collectLocalAudit() {
    return new Promise((resolve, reject) => {
      execFile(this.demoExe, [], { timeout: 25000 }, (err, stdout, stderr) => {
        if (err) return reject(new Error(stderr || err.message));
        const match = stdout.match(/\{[\s\S]*?"reason":"[^"]*"\}/);
        if (!match) return reject(new Error("Could not parse SDK JSON output"));
        try {
          resolve(JSON.parse(match[0]));
        } catch (e) {
          reject(e);
        }
      });
    });
  }

  verifyWithServer(port, accountId) {
    return new Promise((resolve) => {
      execFile(
        this.demoExe,
        ["--verify-server", String(port), String(accountId)],
        { timeout: 35000 },
        (err, stdout) => {
          const m = stdout.match(/decision=(\d+)\s+exit=(\d+)\s+trust=(\d+)\s+summary=(\S+)/);
          resolve({
            allowed: !err && m && (m[1] === "0" || m[1] === "1"),
            decision: m ? Number(m[1]) : 5,
            exitCode: m ? Number(m[2]) : (err ? err.code : 1),
            trustScore: m ? Number(m[3]) : 0,
            summary: m ? m[4] : "VERIFY_FAILED",
          });
        }
      );
    });
  }
}

module.exports = { KryAntiSpoofElectron };
