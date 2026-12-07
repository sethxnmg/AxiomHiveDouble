# Axiom Hive

Axiom Hive is a TypeScript defensive swarm-agent framework designed around mission coordination, non-escalatory decision-making, and explicit ethical guardrails.

The repository provides a small working example plus reusable in-memory components for coordinating agents ("demons"), distributing tasks, routing messages, checking ethical alignment, indexing repositories, and classifying web sources.

> [!IMPORTANT]
> Axiom Hive is a defensive, non-escalatory framework. It contains a real passive
> surveillance implementation against live network targets (`npm run surveil`) in
> addition to the synthetic demo and tabletop, which model workflows with local
> sample data and status reporting. Surveillance is passive observation only
> (DNS, TCP port reachability, HTTP headers, TLS certificate, ping); no payloads,
> no exploitation, and no active interaction beyond a standard connection probe.
> All observations pass through the ethics gate and response guardrails.

## Features

- **Mission coordination** — create missions, assign tasks and demons, track dependencies and status.
- **Demon process management** — spawn agents, assign work, track state, heartbeat, retries, and failures.
- **Message bus** — publish commands and status messages with acknowledgments, retries, and dead-letter handling.
- **Ethics assessment** — evaluate text against supportive, harmful, and non-escalatory criteria.
- **Task alignment monitoring** — compare completed tasks against mission objectives and ethical boundaries.
- **Response guardrails** — detect and sanitize unsupported or commander-style authority language.
- **Web-source classification** — classify technical sources and assign an accuracy score.
- **Repository indexing** — record basic repository metadata and file counts.

## Defensive Operations Documentation

- [HCDAW v1.1 stage schemas and validation](docs/HCDAW_V1_1_SCHEMA.md)
- [Defensive Operations and MCP Requirements](docs/DEFENSIVE_OPERATIONS_AND_MCP_REQUIREMENTS.md)
- [Axiom Hive Architecture and Tabletop Guide](docs/AXIOM_HIVE_ARCHITECTURE_AND_TABLETOP_GUIDE.md)
- [Deployment artifacts](deployment-artifacts/README.md)
- [Section 10 traceability](deployment-artifacts/section-10-traceability.md)

## Requirements

- Node.js 18 or newer
- npm

## Installation

```bash
git clone https://github.com/sethxnmg/AxiomHiveDouble.git
cd AxiomHiveDouble
npm install
```

## Usage

Run the example mission directly with `ts-node`:

```bash
npm run dev
```

Run it as compiled JavaScript:

```bash
npm run build
npm start
```

The demo creates a defensive surveillance mission, adds two agents, runs ethics checks, executes sample surveillance and mitigation tasks, and produces an alignment report.

## Available Scripts

| Command | Description |
| --- | --- |
| `npm run dev` | Run the TypeScript entry point with `ts-node` |
| `npm run build` | Compile source files into `dist/` |
| `npm start` | Run the compiled entry point |
| `npm run typecheck` | Check types without emitting JavaScript |
| `npm run lint` | Lint TypeScript files |
| `npm run cli -- <command>` | Run the Axiom Hive CLI through `ts-node` |
| `npm run demo` | Run the defensive workflow demonstration |
| `npm run surveil` | Run passive live surveillance against reserved targets |
| `npm run tabletop` | Run the MCP tabletop and write the report |
| `npm run artifacts` | Generate deployment-artifact Markdown files |

## CLI

After building, the package exposes an `axiom-hive` executable:

```bash
npm run build
npm run cli -- help
npm run cli -- demo
npm run cli -- surveil
npm run cli -- tabletop
npm run cli -- artifacts

node dist/cli.js help
node dist/cli.js demo
node dist/cli.js surveil
node dist/cli.js tabletop
node dist/cli.js artifacts
```

## Project Structure

```text
src/
├── cli.ts                   # Command-line interface
├── index.ts                 # Demo entry point and example mission workflow
├── demo.ts                  # Defensive workflow demonstration
├── types.ts                 # Shared mission, task, agent, and reporting types
├── demonManager.ts          # Agent lifecycle and task assignment
├── messageBus.ts            # In-memory message delivery and acknowledgments
├── missionCoordinator.ts    # Mission and task state coordination
├── ethics.ts                # Ethics and non-escalation assessment
├── guardrails.ts            # Authority and response-language validation
├── taskAlignmentMonitor.ts  # Objective and ethical alignment reports
├── webSourceClassifier.ts   # Web-source quality classification
├── repositoryIndexer.ts     # Repository metadata indexing
├── demons/                  # Demon-related modules
├── ethics/                  # Ethics modules
├── feedback/                # Feedback modules
├── messagebus/              # Message bus modules
├── missions/                # Mission modules
├── repos/                   # Repository modules
├── sources/                 # Source modules
├── surveillance/            # Surveillance modules
└── tabletop/                # MCP tabletop harness, policy, telemetry, and reporting
```

## Core Concepts

### Mission

A mission defines the objective, requirements, priority, assigned agents, tasks, and ethical boundaries. Missions move through pending, active, completed, and other task lifecycle states.

### Demon

A demon is an in-memory process representing an agent with capabilities, status, retries, and one current task.

### Ethics assessment

Before a mission or task proceeds, the framework evaluates the text for harmful and supportive language and checks it against configured ethical boundaries.

### Alignment monitoring

The alignment monitor produces a report containing:

- Whether the mission objective was represented by the tasks
- The number of aligned and drifted tasks
- Per-demon compliance
- Recorded violations

## Development

```bash
npm install
npm run typecheck
npm run lint
npm run build
npm run dev
```

Run the CLI through `ts-node` or build and execute the compiled entry point:

```bash
npm run cli -- help
npm run cli -- demo
npm run cli -- tabletop
npm run cli -- artifacts

npm run build
node dist/cli.js help
```

## Configuration

The project is configured for strict TypeScript compilation targeting ES2022:

- CommonJS modules
- `src/` as the source root
- `dist/` as the build output
- Declaration and source map generation

## Contributing

Contributions should preserve the project's defensive and non-escalatory goals.

1. Fork the repository.
2. Create a focused feature branch.
3. Run type checking and linting.
4. Add or update tests when behavior changes.
5. Open a pull request with the purpose and expected behavior clearly described.

## License

No license is currently specified. Add a license before using or distributing this project in environments that require explicit terms.
