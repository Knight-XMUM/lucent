export type ProtocolKind = "openai" | "anthropic" | "ollama" | "custom";
export type TransportVia = "router" | "direct";

export type HopKind =
  | "hostProcess"
  | "localRouter"
  | "localRelay"
  | "dockerContainer"
  | "remoteEndpoint";

export interface RoutingProvider {
  id: string;
  slug: string;
  name: string;
  protocol: ProtocolKind;
  upstreamUrl: string;
  localBaseUrl: string;
  isDefault: boolean;
  enabled: boolean;
  blockOnSecret: boolean;
  autoDetectedSource: string | null;
}

export interface ChainHop {
  id: string;
  kind: HopKind;
  label: string;
  detail: string;
  pid: number | null;
  containerId: string | null;
  containerNetwork: string | null;
  listenPort: number | null;
  routerTarget?: string | null;
  txBytesPerSec: number;
  rxBytesPerSec: number;
  blockedOrPaused: boolean;
  networkDisconnected: boolean;
  probeEnvHint: string | null;
}

export interface PipelineBlock {
  id: string;
  appGroupId: string;
  summaryChain: string[];
  hasDockerHop: boolean;
  hopCount: number;
  finalTarget: string;
  activeConnCount: number;
  blocked: boolean;
  hops: ChainHop[];
}

export interface ChainHopAction {
  kind:
    | "processStop"
    | "dockerPause"
    | "dockerNetDisconnect"
    | "routerBlockTarget"
    | "blockWholePipeline"
    /** Resume whatever the burst auto-freeze stopped for `appGroupId` (targetId = group id). */
    | "resumeAutoFrozen";
  targetId: string;
  appGroupId?: string;
  enable: boolean;
}

export interface ProcessNode {
  pid: number;
  ppid: number;
  appGroupId: string;
  name: string;
  cmdSummary: string;
  activeConnCount: number;
  routedConnCount: number;
  directConnCount: number;
  stopped: boolean;
  /**
   * Frozen by Lucent itself (manual pause or burst auto-freeze), as opposed to merely stopped
   * at the OS level (e.g. Ctrl+Z in a terminal). App-level "Resume" only targets these.
   */
  stoppedByLucent: boolean;
  txBytesPerSec: number;
  rxBytesPerSec: number;
  totalTxBytes: number;
  totalRxBytes: number;
  cpuUsagePct: number;
  memoryMb: number;
}

export interface ConnectionEdge {
  id: string;
  pid: number;
  appGroupId: string;
  processName: string;
  via: TransportVia;
  localAddr: string;
  remoteAddr: string;
  resolvedHost: string | null;
  isTunFakeIp: boolean;
  targetId: string;
  targetLabel: string;
  state: string;
}

export interface EndpointNode {
  id: string;
  label: string;
  subtitle: string;
  via: TransportVia;
  isConfiguredProvider: boolean;
  providerSlug: string | null;
  resolvedHost: string | null;
  isTunFakeIp: boolean;
  activeConnCount: number;
  routedReqCount: number;
  totalTxBytes: number;
  totalRxBytes: number;
}

export interface AppGroupNode {
  id: string;
  name: string;
  pids: number[];
  primaryVia: TransportVia;
  primaryTarget: string;
  extraTargetCount: number;
  activeConnCount: number;
  routedReqCount: number;
  txBytesPerSec: number;
  rxBytesPerSec: number;
  totalTxBytes: number;
  totalRxBytes: number;
  cpuUsagePct: number;
  memoryMb: number;
  anyStopped: boolean;
  isDockerStack: boolean;
  chainSummary: string[];
  hasChainedBlock: boolean;
  pipelineBlocks: PipelineBlock[];
  burstTxBytes10s: number;
  burstAlert: boolean;
  autoResumeRemainingSecs?: number | null;
}

export interface NetworkInterfaceStat {
  name: string;
  txBytesPerSec: number;
  rxBytesPerSec: number;
  isTunProxy: boolean;
}

export interface ApiTrafficRecord {
  id: string;
  timestampMs: number;
  providerSlug: string;
  providerName: string;
  method: string;
  path: string;
  model: string | null;
  reqBytes: number;
  respBytes: number;
  status: number;
  latencyMs: number;
  blocked: boolean;
  inFlight: boolean;
  flags: string[];
}

export interface AppErrorPayload {
  code: string;
  message: string;
  action: string;
  messageEn?: string;
  actionEn?: string;
  detail: string;
}

export interface PlatformCapabilities {
  processFreezeSupported: boolean;
  perPidNetRatesSupported: boolean;
  platform: string;
}

export interface SelfMetrics {
  cpuUsagePct: number;
  memoryMb: number;
  pollIntervalMs: number;
  socketProbeBackend: string;
  windowVisible: boolean;
}

export interface MonitorSnapshot {
  listenAddr: string;
  updatedAtMs: number;
  totalTxBytesPerSec: number;
  totalRxBytesPerSec: number;
  inFlightCount: number;
  dockerAvailable: boolean;
  activeContainerCount: number;
  blockedTargets: string[];
  burstThresholdMb: number;
  autoFreezeOnBurst: boolean;
  autoResumeSecs: number;
  capabilities?: PlatformCapabilities;
  selfMetrics?: SelfMetrics;
  appGroups: AppGroupNode[];
  interfaceStats: NetworkInterfaceStat[];
  processes: ProcessNode[];
  endpoints: EndpointNode[];
  connections: ConnectionEdge[];
  recentTraffic: ApiTrafficRecord[];
  providers: RoutingProvider[];
}

export interface UpsertProviderInput {
  slug: string;
  name: string;
  protocol: ProtocolKind;
  upstreamUrl: string;
  isDefault: boolean;
  blockOnSecret: boolean;
}
