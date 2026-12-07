#!/usr/bin/env node

import packageJson from "../package.json";

function printHelp(): void {
  console.log(`Axiom Hive CLI v${packageJson.version}

Usage:
  axiom-hive <command>
  npm run cli -- <command>

Commands:
  demo       Run the defensive workflow demonstration
  surveil    Run passive live surveillance against reserved targets
  tabletop   Run the MCP security tabletop and write tabletop-report.json
  artifacts  Generate deployment-artifact Markdown files
  help       Show this help message
  version    Show the CLI version

Options:
  --help     Show command-specific help
`);
}

async function main(): Promise<void> {
  const [command = "help", ...args] = process.argv.slice(2);

  if (args.includes("--help") || args.includes("-h")) {
    printHelp();
    return;
  }

  switch (command) {
    case "demo": {
      const { runDemo } = await import("./demo");
      await runDemo();
      break;
    }
    case "surveil": {
      const { runLiveSurveillance } = await import("./surveillance/liveDemo");
      await runLiveSurveillance();
      break;
    }
    case "tabletop": {
      const { main: runTabletop } = await import("./tabletop/runner");
      runTabletop();
      break;
    }
    case "artifacts": {
      const { generateArtifacts } = await import("./tabletop/artifacts");
      const written = generateArtifacts();
      console.log(`Wrote ${written.length} deployment artifacts to ${process.cwd()}\\deployment-artifacts`);
      for (const name of written) console.log(`  - ${name}`);
      break;
    }
    case "help":
    case "--help":
    case "-h":
      printHelp();
      break;
    case "version":
    case "--version":
    case "-v":
      console.log(packageJson.version);
      break;
    default:
      console.error(`Unknown command: ${command}`);
      printHelp();
      process.exitCode = 1;
  }
}

main().catch((err: unknown) => {
  console.error("AxiomHive CLI failed:", err);
  process.exitCode = 1;
});
