import {
  createContext,
  useCallback,
  useContext,
  useState,
  type Dispatch,
  type ReactNode,
  type SetStateAction,
} from "react";
import type {
  AiDiagnosisReport,
  DiagnosticDigest,
  DiskScanReport,
  HealthAiReport,
  HealthReport,
  PackageVulnerabilityReport,
  SecurityAuditReport,
  UnifiedCorrelationBundle,
  UnifiedCorrelationReport,
} from "../types/systrim";

interface ScanCacheContextValue {
  correlationReport: UnifiedCorrelationReport | null;
  setCorrelationReport: Dispatch<
    SetStateAction<UnifiedCorrelationReport | null>
  >;
  healthReport: HealthReport | null;
  setHealthReport: Dispatch<SetStateAction<HealthReport | null>>;
  healthAiReport: HealthAiReport | null;
  setHealthAiReport: Dispatch<SetStateAction<HealthAiReport | null>>;
  securityReport: SecurityAuditReport | null;
  setSecurityReport: Dispatch<SetStateAction<SecurityAuditReport | null>>;
  packageVulns: Record<string, PackageVulnerabilityReport>;
  setPackageVulns: Dispatch<
    SetStateAction<Record<string, PackageVulnerabilityReport>>
  >;
  vulnsCheckedForTimestamp: string | null;
  setVulnsCheckedForTimestamp: Dispatch<SetStateAction<string | null>>;
  diagnosticDigest: DiagnosticDigest | null;
  setDiagnosticDigest: Dispatch<SetStateAction<DiagnosticDigest | null>>;
  diagnosticAiReport: AiDiagnosisReport | null;
  setDiagnosticAiReport: Dispatch<SetStateAction<AiDiagnosisReport | null>>;
  diskReport: DiskScanReport | null;
  setDiskReport: Dispatch<SetStateAction<DiskScanReport | null>>;
  applyUnifiedBundle: (bundle: UnifiedCorrelationBundle) => void;
}

const ScanCacheContext = createContext<ScanCacheContextValue | null>(null);

export function ScanCacheProvider({ children }: { children: ReactNode }) {
  const [correlationReport, setCorrelationReport] =
    useState<UnifiedCorrelationReport | null>(null);
  const [healthReport, setHealthReport] = useState<HealthReport | null>(null);
  const [healthAiReport, setHealthAiReport] = useState<HealthAiReport | null>(
    null
  );
  const [securityReport, setSecurityReport] =
    useState<SecurityAuditReport | null>(null);
  const [packageVulns, setPackageVulns] = useState<
    Record<string, PackageVulnerabilityReport>
  >({});
  const [vulnsCheckedForTimestamp, setVulnsCheckedForTimestamp] = useState<
    string | null
  >(null);
  const [diagnosticDigest, setDiagnosticDigest] =
    useState<DiagnosticDigest | null>(null);
  const [diagnosticAiReport, setDiagnosticAiReport] =
    useState<AiDiagnosisReport | null>(null);
  const [diskReport, setDiskReport] = useState<DiskScanReport | null>(null);

  const applyUnifiedBundle = useCallback((bundle: UnifiedCorrelationBundle) => {
    setCorrelationReport(bundle.report);
    setHealthReport(bundle.health);
    setSecurityReport(bundle.security);
    setPackageVulns({});
    setVulnsCheckedForTimestamp(null);
    setDiagnosticDigest(bundle.diagnostics);
    setDiagnosticAiReport(null);
    setDiskReport(bundle.disk);
  }, []);

  return (
    <ScanCacheContext.Provider
      value={{
        correlationReport,
        setCorrelationReport,
        healthReport,
        setHealthReport,
        healthAiReport,
        setHealthAiReport,
        securityReport,
        setSecurityReport,
        packageVulns,
        setPackageVulns,
        vulnsCheckedForTimestamp,
        setVulnsCheckedForTimestamp,
        diagnosticDigest,
        setDiagnosticDigest,
        diagnosticAiReport,
        setDiagnosticAiReport,
        diskReport,
        setDiskReport,
        applyUnifiedBundle,
      }}
    >
      {children}
    </ScanCacheContext.Provider>
  );
}

export function useScanCache(): ScanCacheContextValue {
  const ctx = useContext(ScanCacheContext);
  if (!ctx) {
    throw new Error("useScanCache must be used inside <ScanCacheProvider>");
  }
  return ctx;
}
