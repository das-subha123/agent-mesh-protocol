/**
 * `@agentmesh/cli` — the ADD Protocol command line tool.
 *
 * Exported programmatically as well as via the `agent-mesh` binary, so the
 * local mesh daemon can be started from a test or an example script without
 * spawning a process.
 */

export {
  createIdentity,
  displayPath,
  ensureIgnored,
  identityExists,
  identityPath,
  loadIdentity,
  manifestPath,
  saveIdentity,
  stateDir,
  writeManifest,
  IDENTITY_FILE,
  STATE_DIR,
  type StoredIdentity,
} from './identity.js';

export {
  renderInit,
  renderKeygen,
  runInit,
  type InitOptions,
  type InitResult,
  type KeygenResult,
} from './commands/init.js';

export {
  inspectArtifact,
  parseArtifact,
  renderInspect,
  type ArtifactKind,
  type EnvelopeReport,
  type InspectResult,
} from './commands/inspect.js';

export {
  renderDevBanner,
  startDevServer,
  type DevOptions,
  type DevServer,
  type MeshEvent,
} from './commands/dev.js';

export * as output from './output.js';
