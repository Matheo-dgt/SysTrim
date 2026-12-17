import { useEffect, useState } from "react";
import {
  AlertTriangle,
  ArrowUpCircle,
  Bug,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Clock,
  Cpu,
  ExternalLink,
  FolderOpen,
  Globe,
  HelpCircle,
  Loader2,
  Lock,
  Package,
  ShieldAlert,
  ShieldCheck,
  Trash2,
  Unlock,
} from "lucide-react";
import { useScanCache } from "../context/ScanCacheContext";
import { toAiConfig, type AiSettings } from "../lib/aiSettings";
import {
  blockListeningPort,
  checkPackagesVulnerabilities,
  getPackageDetails,
  runSecurityAudit,
  unblockListeningPort,
  uninstallPackage,
  updateDriver,
  upgradePackage,
} from "../lib/tauri";
import type {
  CheckStatus,
  CveSeverity,
  PackageDetails,
} from "../types/systrim";
import { DriverUpdateModal } from "./DriverUpdateModal";
import { Badge, type BadgeTone } from "./ui/Badge";
import { Button } from "./ui/Button";
import { EmptyState } from "./ui/EmptyState";
import { Panel } from "./ui/Panel";
import { ToastBanner } from "./ui/ToastBanner";

const CHECK_BADGE: Record<
  CheckStatus,
  { label: string; tone: BadgeTone; icon: typeof CheckCircle2 }
> = {
  pass: { label: "Conforme", tone: "safe", icon: CheckCircle2 },
  warn: { label: "À vérifier", tone: "warn", icon: AlertTriangle },
  fail: { label: "Critique", tone: "danger", icon: ShieldAlert },
  unknown: { label: "Indéterminé", tone: "neutral", icon: HelpCircle },
};

const CVE_BADGE: Record<
  CveSeverity,
  { label: string; tone: BadgeTone }
> = {
  critical: { label: "CVE Critique", tone: "danger" },
  high: { label: "Faille élevée", tone: "danger" },
  medium: { label: "Faille modérée", tone: "warn" },
  low: { label: "Risque faible", tone: "cobalt" },
  none: { label: "Aucune CVE connue", tone: "safe" },
  unknown: { label: "Non évalué", tone: "neutral" },
};

interface SecurityViewProps {
  aiSettings: AiSettings;
}

export function SecurityView({ aiSettings }: SecurityViewProps) {
  const {
    securityReport: report,
    setSecurityReport: setReport,
    packageVulns,
    setPackageVulns,
    vulnsCheckedForTimestamp,
    setVulnsCheckedForTimestamp,
  } = useScanCache();
  const [scanning, setScanning] = useState(false);
  const [checkingCves, setCheckingCves] = useState(false);
  const [busyPackageId, setBusyPackageId] = useState<string | null>(null);
  const [expandedPkgId, setExpandedPkgId] = useState<string | null>(null);
  const [confirmUninstallId, setConfirmUninstallId] = useState<string | null>(
    null
  );
  const [detailsCache, setDetailsCache] = useState<
    Record<string, PackageDetails>
  >({});
  const [loadingDetailsId, setLoadingDetailsId] = useState<string | null>(null);
  const [showDriverModal, setShowDriverModal] = useState(false);
  const [busyPortKey, setBusyPortKey] = useState<string | null>(null);
  const [notice, setNotice] = useState<{
    message: string;
    tone: "success" | "error";
  } | null>(null);

  // Analyse CVE automatique (NIST NVD + enrichissement IA si configurée) dès qu'un rapport contient des logiciels obsolètes
  useEffect(() => {
    if (!report || report.outdated_packages.length === 0) return;
    if (vulnsCheckedForTimestamp === report.generated_at) return;

    let cancelled = false;
    setCheckingCves(true);
    setVulnsCheckedForTimestamp(report.generated_at);

    const hasAiReady =
      aiSettings.provider === "ollama"
        ? Boolean(aiSettings.endpoint.trim())
        : Boolean(aiSettings.apiKey.trim());

    void checkPackagesVulnerabilities(
      report.outdated_packages,
      hasAiReady ? toAiConfig(aiSettings) : null
    )
      .then((results) => {
        if (cancelled) return;
        const map: Record<string, (typeof results)[number]> = {};
        for (const item of results) {
          map[item.package_id] = item;
        }
        setPackageVulns(map);
      })
      .catch(() => {
        // Dégradation silencieuse si hors-ligne
      })
      .finally(() => {
        if (!cancelled) setCheckingCves(false);
      });

    return () => {
      cancelled = true;
    };
  }, [
    report,
    vulnsCheckedForTimestamp,
    aiSettings,
    setPackageVulns,
    setVulnsCheckedForTimestamp,
  ]);

  const handleTogglePortBlock = async (
    protocol: string,
    port: number,
    currentlyBlocked: boolean
  ) => {
    const key = `${protocol}:${port}`;
    setBusyPortKey(key);
    setNotice(null);
    try {
      const res = currentlyBlocked
        ? await unblockListeningPort(protocol, port)
        : await blockListeningPort(protocol, port);
      setNotice({ tone: "success", message: res.message });
      setReport((prev) => {
        if (!prev) return prev;
        return {
          ...prev,
          listening_ports: prev.listening_ports.map((item) =>
            item.port === port &&
            item.protocol.toUpperCase() === protocol.toUpperCase()
              ? { ...item, blocked_by_systrim: res.blocked }
              : item
          ),
        };
      });
    } catch (err) {
      setNotice({ tone: "error", message: String(err) });
    } finally {
      setBusyPortKey(null);
    }
  };

  const handleScan = async () => {
    setScanning(true);
    setNotice(null);
    try {
      const res = await runSecurityAudit();
      setReport(res);
    } catch (err) {
      setNotice({
        tone: "error",
        message: `Échec de l'audit sécurité : ${String(err)}`,
      });
    } finally {
      setScanning(false);
    }
  };

  const handleUpgrade = async (packageId: string) => {
    setBusyPackageId(packageId);
    setNotice(null);
    try {
      const msg = await upgradePackage(packageId);
      setNotice({ tone: "success", message: msg });
      const refreshed = await runSecurityAudit();
      setReport(refreshed);
    } catch (err) {
      setNotice({ tone: "error", message: String(err) });
    } finally {
      setBusyPackageId(null);
    }
  };

  const handleUninstall = async (packageId: string) => {
    setBusyPackageId(packageId);
    setConfirmUninstallId(null);
    setNotice(null);
    try {
      const msg = await uninstallPackage(packageId);
      setNotice({ tone: "success", message: msg });
      setExpandedPkgId(null);
      setReport((prev) =>
        prev
          ? {
              ...prev,
              outdated_packages: prev.outdated_packages.filter(
                (p) => p.package_id !== packageId
              ),
            }
          : prev
      );
    } catch (err) {
      setNotice({ tone: "error", message: String(err) });
    } finally {
      setBusyPackageId(null);
    }
  };

  const handleTogglePackage = async (name: string, packageId: string) => {
    if (expandedPkgId === packageId) {
      setExpandedPkgId(null);
      setConfirmUninstallId(null);
      return;
    }
    setExpandedPkgId(packageId);
    setConfirmUninstallId(null);
    if (detailsCache[packageId]) return;

    setLoadingDetailsId(packageId);
    try {
      const details = await getPackageDetails(name, packageId);
      setDetailsCache((prev) => ({ ...prev, [packageId]: details }));
    } catch {
      // Silencieux : l'UI affiche un état neutre si indisponible
    } finally {
      setLoadingDetailsId(null);
    }
  };

  const handleUpdateDriver = async (deviceName: string) => {
    setNotice(null);
    try {
      const msg = await updateDriver(deviceName);
      setNotice({ tone: "success", message: msg });
    } catch (err) {
      setNotice({ tone: "error", message: String(err) });
    }
  };

  const oldDriversCount = report
    ? report.drivers.filter((d) => d.is_old).length
    : 0;
  const exposedPortsCount = report
    ? report.listening_ports.filter((p) => p.exposed_externally).length
    : 0;

  return (
    <div className="space-y-6">
      {/* Control bar */}
      <Panel className="p-5">
        <div className="flex flex-col gap-4 sm:flex-row sm:items-center sm:justify-between">
          <div>
            <h2 className="text-base font-semibold text-ink">
              Audit sécurité, logiciels obsolètes et pilotes
            </h2>
            <p className="mt-1 max-w-[66ch] text-sm leading-relaxed text-ink-muted">
              Vérifie les protections natives de votre OS, recense les logiciels
              en attente de mise à jour officielle (winget / apt), contrôle l&apos;âge
              des pilotes matériels et liste les ports réseau en écoute.
            </p>
          </div>

          <Button
            variant="primary"
            size="md"
            onClick={() => void handleScan()}
            disabled={scanning}
          >
            <ShieldCheck className="h-4 w-4" aria-hidden="true" />
            {scanning ? "Audit en cours..." : "Lancer l'audit complet"}
          </Button>
        </div>
      </Panel>

      {notice && (
        <ToastBanner
          tone={notice.tone}
          message={notice.message}
          onDismiss={() => setNotice(null)}
        />
      )}

      {!report && !scanning && (
        <EmptyState
          icon={<ShieldCheck className="h-5 w-5" aria-hidden="true" />}
          title="Aucun audit sécurité exécuté"
          description="Lancez un audit en lecture seule pour contrôler votre pare-feu, vos logiciels obsolètes, vos pilotes GPU/réseau anciens et vos ports réseau ouverts."
          action={
            <Button
              variant="primary"
              size="sm"
              onClick={() => void handleScan()}
            >
              Démarrer l&apos;audit
            </Button>
          }
        />
      )}

      {report && (
        <>
          {/* Summary strip */}
          <Panel className="grid divide-y divide-line sm:grid-cols-2 sm:divide-y-0 lg:grid-cols-4 lg:divide-x">
            <div className="p-4">
              <p className="text-xs text-ink-muted">Score d&apos;hygiène</p>
              <p
                className={`mt-1 font-mono text-2xl font-bold tabular-nums ${
                  report.security_score >= 85
                    ? "text-safe"
                    : report.security_score >= 65
                      ? "text-warn"
                      : "text-danger"
                }`}
              >
                {report.security_score} / 100
              </p>
              <p className="mt-0.5 text-xs text-ink-subtle">
                Calculé sur les contrôles réels
              </p>
            </div>

            <div className="p-4">
              <p className="text-xs text-ink-muted">Logiciels à mettre à jour</p>
              <p className="mt-1 font-mono text-2xl font-bold text-ink tabular-nums">
                {report.outdated_packages.length}
              </p>
              <p className="mt-0.5 text-xs text-ink-subtle">
                Via dépôt officiel ({report.os_family === "windows" ? "winget" : "apt"})
              </p>
            </div>

            <div className="p-4">
              <p className="text-xs text-ink-muted">Pilotes de plus de 18 mois</p>
              <p className="mt-1 font-mono text-2xl font-bold text-warn tabular-nums">
                {oldDriversCount}
              </p>
              <p className="mt-0.5 text-xs text-ink-subtle tabular-nums">
                Sur {report.drivers.length} pilotes inspectés
              </p>
            </div>

            <div className="p-4">
              <p className="text-xs text-ink-muted">Ports réseau exposés</p>
              <p className="mt-1 font-mono text-2xl font-bold text-ink tabular-nums">
                {exposedPortsCount}
              </p>
              <p className="mt-0.5 text-xs text-ink-subtle">
                En écoute sur 0.0.0.0 ou ::
              </p>
            </div>
          </Panel>

          {/* 1. Hygiene Checks */}
          <section aria-labelledby="hygiene-heading">
            <h3
              id="hygiene-heading"
              className="mb-2.5 text-sm font-semibold text-ink"
            >
              Protections système ({report.hygiene_checks.length})
            </h3>
            <Panel className="divide-y divide-line overflow-hidden">
              {report.hygiene_checks.map((check) => {
                const badge = CHECK_BADGE[check.status];
                const Icon = badge.icon;
                return (
                  <div
                    key={check.id}
                    className="flex flex-col gap-2 px-5 py-3.5 sm:flex-row sm:items-start sm:justify-between"
                  >
                    <div>
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="text-sm font-semibold text-ink">
                          {check.name}
                        </span>
                        <Badge tone={badge.tone}>
                          <Icon className="h-3 w-3" aria-hidden="true" />
                          {badge.label}
                        </Badge>
                      </div>
                      <p className="mt-1 max-w-[70ch] text-xs text-ink-muted">
                        {check.detail}
                      </p>
                      {check.status !== "pass" && (
                        <p className="mt-1 max-w-[70ch] text-xs font-medium text-ink">
                          Recommandation : {check.recommendation}
                        </p>
                      )}
                    </div>
                  </div>
                );
              })}
            </Panel>
          </section>

          {/* 2. Outdated Software */}
          <section aria-labelledby="packages-heading">
            <div className="mb-2.5 flex flex-wrap items-center justify-between gap-2">
              <h3
                id="packages-heading"
                className="flex items-center gap-2 text-sm font-semibold text-ink"
              >
                <Package
                  className="h-4 w-4 text-ink-subtle"
                  aria-hidden="true"
                />
                Logiciels obsolètes ({report.outdated_packages.length})
              </h3>
              {checkingCves ? (
                <span className="inline-flex items-center gap-1.5 text-xs text-cobalt">
                  <Loader2
                    className="h-3.5 w-3.5 animate-spin"
                    aria-hidden="true"
                  />
                  Analyse automatique des failles (CVE / NVD)...
                </span>
              ) : (
                Object.keys(packageVulns).length > 0 && (
                  <Badge tone="cobalt">
                    <Bug className="h-3 w-3" aria-hidden="true" />
                    Analyse CVE automatique active
                  </Badge>
                )
              )}
            </div>
            {report.outdated_packages.length === 0 ? (
              <Panel className="flex items-center gap-2.5 p-4 text-sm text-safe">
                <CheckCircle2 className="h-4 w-4" aria-hidden="true" />
                <span>
                  Tous les logiciels suivis par le gestionnaire de paquets sont
                  à jour.
                </span>
              </Panel>
            ) : (
              <Panel className="divide-y divide-line overflow-hidden">
                {report.outdated_packages.map((pkg) => {
                  const isExpanded = expandedPkgId === pkg.package_id;
                  const details = detailsCache[pkg.package_id];
                  const isLoadingDetails = loadingDetailsId === pkg.package_id;
                  const isConfirmingUninstall =
                    confirmUninstallId === pkg.package_id;
                  const vuln = packageVulns[pkg.package_id];
                  const cveMeta = vuln ? CVE_BADGE[vuln.highest_severity] : null;
                  const isHighCve =
                    vuln &&
                    (vuln.highest_severity === "critical" ||
                      vuln.highest_severity === "high");

                  return (
                    <div
                      key={pkg.package_id}
                      className={
                        isHighCve
                          ? "border-l-2 border-l-danger bg-danger-soft/20"
                          : ""
                      }
                    >
                      <div className="flex flex-wrap items-center justify-between gap-3 px-5 py-3.5 transition-colors hover:bg-chassis/40">
                        <button
                          type="button"
                          onClick={() =>
                            void handleTogglePackage(pkg.name, pkg.package_id)
                          }
                          aria-expanded={isExpanded}
                          className="flex min-w-0 flex-1 items-start gap-2.5 text-left"
                        >
                          {isExpanded ? (
                            <ChevronDown
                              className="mt-0.5 h-4 w-4 shrink-0 text-cobalt"
                              aria-hidden="true"
                            />
                          ) : (
                            <ChevronRight
                              className="mt-0.5 h-4 w-4 shrink-0 text-ink-subtle"
                              aria-hidden="true"
                            />
                          )}
                          <div className="min-w-0">
                            <div className="flex flex-wrap items-center gap-2">
                              <span className="text-sm font-semibold text-ink">
                                {pkg.name}
                              </span>
                              <Badge tone="neutral" mono>
                                {pkg.package_id}
                              </Badge>
                              {cveMeta && (
                                <Badge tone={cveMeta.tone}>
                                  <Bug className="h-3 w-3" aria-hidden="true" />
                                  {cveMeta.label}
                                  {vuln.cves.length > 0
                                    ? ` (${vuln.cves.length})`
                                    : ""}
                                </Badge>
                              )}
                            </div>
                            <p className="mt-1 font-mono text-xs text-ink-muted">
                              {pkg.installed_version} →{" "}
                              <span className="font-semibold text-safe">
                                {pkg.available_version}
                              </span>
                            </p>
                            {vuln?.ai_summary && !isExpanded && (
                              <p className="mt-1 max-w-[70ch] text-xs text-ink-muted">
                                {vuln.ai_summary}
                              </p>
                            )}
                          </div>
                        </button>

                        <Button
                          variant="secondary"
                          size="sm"
                          disabled={busyPackageId !== null}
                          onClick={() => void handleUpgrade(pkg.package_id)}
                        >
                          <ArrowUpCircle
                            className="h-3.5 w-3.5"
                            aria-hidden="true"
                          />
                          {busyPackageId === pkg.package_id
                            ? "Traitement..."
                            : "Mettre à jour"}
                        </Button>
                      </div>

                      {isExpanded && (
                        <div className="border-t border-line bg-chassis/50 px-5 py-4 pl-11">
                          {isLoadingDetails ? (
                            <p className="text-xs text-ink-muted">
                              Lecture des informations système du logiciel...
                            </p>
                          ) : (
                            <div className="space-y-3">
                              <div className="grid gap-3 text-xs sm:grid-cols-3">
                                <div>
                                  <span className="flex items-center gap-1 text-ink-subtle">
                                    <Clock
                                      className="h-3 w-3"
                                      aria-hidden="true"
                                    />
                                    Dernière utilisation
                                  </span>
                                  <p className="mt-0.5 font-mono font-semibold text-ink">
                                    {details?.last_used ??
                                      "Date trop ancienne / non suivie"}
                                  </p>
                                  <p className="text-[11px] text-ink-subtle">
                                    {details?.last_used_source ??
                                      "Non suivi par l'OS"}
                                  </p>
                                </div>

                                <div>
                                  <span className="text-ink-subtle">
                                    Installation & éditeur
                                  </span>
                                  <p className="mt-0.5 font-mono text-ink">
                                    {details?.install_date ??
                                      "Date trop ancienne / non renseignée"}
                                  </p>
                                  <p className="text-[11px] text-ink-subtle">
                                    {details?.publisher ?? "Éditeur non renseigné"}
                                  </p>
                                </div>

                                <div>
                                  <span className="text-ink-subtle">
                                    Taille estimée
                                  </span>
                                  <p className="mt-0.5 font-mono font-semibold text-ink tabular-nums">
                                    {details?.estimated_size_mb !== null &&
                                    details?.estimated_size_mb !== undefined
                                      ? `${details.estimated_size_mb} Mo`
                                      : "Non renseignée"}
                                  </p>
                                </div>
                              </div>

                              {vuln &&
                                (vuln.ai_summary || vuln.cves.length > 0) && (
                                  <div className="rounded-md border border-line bg-surface p-3.5">
                                    <div className="flex flex-wrap items-center justify-between gap-2">
                                      <p className="flex items-center gap-1.5 text-xs font-semibold text-ink">
                                        <Bug
                                          className="h-3.5 w-3.5 text-danger"
                                          aria-hidden="true"
                                        />
                                        Vulnérabilités &amp; risque sécurité
                                      </p>
                                      <Badge tone="neutral">
                                        {vuln.source === "nvd_and_ai"
                                          ? "NIST NVD + Synthèse IA"
                                          : vuln.source === "nvd"
                                            ? "Base officielle NIST NVD"
                                            : vuln.source === "ai_estimate"
                                              ? "Estimation IA"
                                              : "Vérifié"}
                                      </Badge>
                                    </div>
                                    {vuln.ai_summary && (
                                      <p className="mt-1.5 text-xs leading-relaxed text-ink-muted">
                                        {vuln.ai_summary}
                                      </p>
                                    )}
                                    {vuln.cves.length > 0 && (
                                      <div className="mt-2.5 space-y-1.5">
                                        {vuln.cves.map((cve) => (
                                          <div
                                            key={cve.id}
                                            className="rounded border border-line bg-chassis/60 px-2.5 py-2 text-xs"
                                          >
                                            <div className="flex flex-wrap items-center justify-between gap-2">
                                              <a
                                                href={cve.reference_url}
                                                target="_blank"
                                                rel="noreferrer"
                                                className="inline-flex items-center gap-1 font-mono font-semibold text-cobalt hover:underline"
                                              >
                                                {cve.id}
                                                <ExternalLink
                                                  className="h-3 w-3"
                                                  aria-hidden="true"
                                                />
                                              </a>
                                              {cve.cvss_score !== null && (
                                                <Badge
                                                  tone={
                                                    CVE_BADGE[cve.severity].tone
                                                  }
                                                  mono
                                                >
                                                  CVSS {cve.cvss_score}
                                                </Badge>
                                              )}
                                            </div>
                                            <p className="mt-1 text-[11px] leading-relaxed text-ink-muted">
                                              {cve.description}
                                            </p>
                                          </div>
                                        ))}
                                      </div>
                                    )}
                                  </div>
                                )}

                              {details?.install_location && (
                                <p className="flex items-center gap-1.5 truncate font-mono text-[11px] text-ink-subtle">
                                  <FolderOpen
                                    className="h-3 w-3 shrink-0"
                                    aria-hidden="true"
                                  />
                                  {details.install_location}
                                </p>
                              )}

                              <div className="flex flex-wrap items-center justify-end gap-2 border-t border-line pt-3">
                                {isConfirmingUninstall ? (
                                  <>
                                    <span className="text-xs font-medium text-danger">
                                      Désinstaller {pkg.name} ?
                                    </span>
                                    <Button
                                      variant="secondary"
                                      size="sm"
                                      onClick={() =>
                                        setConfirmUninstallId(null)
                                      }
                                    >
                                      Annuler
                                    </Button>
                                    <Button
                                      variant="danger"
                                      size="sm"
                                      disabled={busyPackageId !== null}
                                      onClick={() =>
                                        void handleUninstall(pkg.package_id)
                                      }
                                    >
                                      <Trash2
                                        className="h-3.5 w-3.5"
                                        aria-hidden="true"
                                      />
                                      Confirmer la désinstallation
                                    </Button>
                                  </>
                                ) : (
                                  <Button
                                    variant="danger"
                                    size="sm"
                                    disabled={busyPackageId !== null}
                                    onClick={() =>
                                      setConfirmUninstallId(pkg.package_id)
                                    }
                                  >
                                    <Trash2
                                      className="h-3.5 w-3.5"
                                      aria-hidden="true"
                                    />
                                    Désinstaller
                                  </Button>
                                )}
                              </div>
                            </div>
                          )}
                        </div>
                      )}
                    </div>
                  );
                })}
              </Panel>
            )}
          </section>

          {/* 3. Drivers */}
          <section aria-labelledby="drivers-heading">
            <div className="mb-2.5 flex flex-wrap items-center justify-between gap-2">
              <h3
                id="drivers-heading"
                className="flex items-center gap-2 text-sm font-semibold text-ink"
              >
                <Cpu className="h-4 w-4 text-ink-subtle" aria-hidden="true" />
                Pilotes matériels critiques ({report.drivers.length})
              </h3>
              {oldDriversCount > 0 && (
                <Button
                  variant="primary"
                  size="sm"
                  onClick={() => setShowDriverModal(true)}
                >
                  <ArrowUpCircle className="h-3.5 w-3.5" aria-hidden="true" />
                  Mettre à jour tous les pilotes anciens ({oldDriversCount})
                </Button>
              )}
            </div>
            <Panel className="divide-y divide-line overflow-hidden">
              {report.drivers.map((drv, idx) => (
                <div
                  key={`${drv.device_name}-${idx}`}
                  className="flex flex-col gap-2 px-5 py-3.5 sm:flex-row sm:items-center sm:justify-between"
                >
                  <div>
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="text-sm font-semibold text-ink">
                        {drv.device_name}
                      </span>
                      <Badge tone="neutral">{drv.device_class}</Badge>
                      {drv.is_old && <Badge tone="warn">Ancien</Badge>}
                    </div>
                    <p className="mt-1 font-mono text-xs text-ink-muted">
                      {drv.provider} — v{drv.version}
                      {drv.driver_date ? ` (${drv.driver_date})` : ""}
                    </p>
                    {drv.note && (
                      <p className="mt-1 text-xs text-ink-subtle">{drv.note}</p>
                    )}
                  </div>

                  <div className="flex shrink-0 items-center gap-2">
                    {drv.age_months !== null && (
                      <Badge tone={drv.is_old ? "warn" : "safe"} mono>
                        {drv.age_months} mois
                      </Badge>
                    )}
                    <Button
                      variant="secondary"
                      size="sm"
                      onClick={() => void handleUpdateDriver(drv.device_name)}
                    >
                      <ArrowUpCircle
                        className="h-3.5 w-3.5"
                        aria-hidden="true"
                      />
                      Mettre à jour
                    </Button>
                  </div>
                </div>
              ))}
            </Panel>
          </section>

          {/* 4. Listening Ports — Cyber Audit View */}
          <section aria-labelledby="ports-heading">
            <div className="mb-2.5 flex flex-wrap items-center justify-between gap-2">
              <h3
                id="ports-heading"
                className="flex items-center gap-2 text-sm font-semibold text-ink"
              >
                <Globe className="h-4 w-4 text-ink-subtle" aria-hidden="true" />
                Ports réseau en écoute · Audit Cyber (
                {report.listening_ports.length})
              </h3>
              <div className="flex flex-wrap items-center gap-1.5">
                {report.listening_ports.filter(
                  (p) => p.risk_level === "critical_exposed"
                ).length > 0 && (
                  <Badge tone="danger" mono>
                    {
                      report.listening_ports.filter(
                        (p) => p.risk_level === "critical_exposed"
                      ).length
                    }{" "}
                    exposé(s) à risque
                  </Badge>
                )}
                {report.listening_ports.filter(
                  (p) => p.risk_level === "warn_exposed"
                ).length > 0 && (
                  <Badge tone="warn" mono>
                    {
                      report.listening_ports.filter(
                        (p) => p.risk_level === "warn_exposed"
                      ).length
                    }{" "}
                    LAN à vérifier
                  </Badge>
                )}
                <Badge tone="safe" mono>
                  {
                    report.listening_ports.filter(
                      (p) => p.risk_level === "safe_local"
                    ).length
                  }{" "}
                  local(aux)
                </Badge>
              </div>
            </div>
            <Panel className="divide-y divide-line overflow-hidden">
              {report.listening_ports.map((p, idx) => {
                const isCritical = p.risk_level === "critical_exposed";
                const isWarn = p.risk_level === "warn_exposed";
                return (
                  <div
                    key={`${p.protocol}-${p.address}-${p.port}-${idx}`}
                    className={`flex flex-col gap-2 px-5 py-3.5 text-xs sm:flex-row sm:items-start sm:justify-between ${
                      isCritical
                        ? "border-l-2 border-l-danger bg-danger-soft/35"
                        : isWarn
                          ? "bg-warn-soft/20"
                          : "bg-surface"
                    }`}
                  >
                    <div className="min-w-0">
                      <div className="flex flex-wrap items-center gap-2">
                        <span
                          className={`font-mono font-semibold ${
                            isCritical ? "text-danger" : "text-ink"
                          }`}
                        >
                          {p.protocol} {p.address}:{p.port}
                        </span>
                        <Badge tone="neutral">{p.service_hint}</Badge>
                        <span className="font-mono text-ink-muted">
                          {p.process_name}
                        </span>
                      </div>
                      <p
                        className={`mt-1 max-w-[74ch] leading-relaxed ${
                          isCritical ? "text-ink" : "text-ink-muted"
                        }`}
                      >
                        {p.risk_reason}
                      </p>
                    </div>

                    <div className="flex shrink-0 flex-wrap items-center gap-2">
                      {p.blocked_by_systrim ? (
                        <Badge tone="safe">
                          <Lock className="h-3 w-3" aria-hidden="true" />
                          Bloqué (Pare-feu SysTrim)
                        </Badge>
                      ) : isCritical ? (
                        <Badge tone="danger">
                          <ShieldAlert className="h-3 w-3" aria-hidden="true" />
                          Exposé · Risque élevé
                        </Badge>
                      ) : isWarn ? (
                        <Badge tone="warn">
                          <AlertTriangle
                            className="h-3 w-3"
                            aria-hidden="true"
                          />
                          Exposé LAN
                        </Badge>
                      ) : (
                        <Badge tone="safe">
                          <ShieldCheck className="h-3 w-3" aria-hidden="true" />
                          Local uniquement
                        </Badge>
                      )}

                      {p.can_block && (
                        <Button
                          variant={
                            p.blocked_by_systrim
                              ? "secondary"
                              : isCritical
                                ? "danger"
                                : "secondary"
                          }
                          size="sm"
                          disabled={busyPortKey === `${p.protocol}:${p.port}`}
                          onClick={() =>
                            void handleTogglePortBlock(
                              p.protocol,
                              p.port,
                              p.blocked_by_systrim
                            )
                          }
                        >
                          {p.blocked_by_systrim ? (
                            <>
                              <Unlock
                                className="h-3.5 w-3.5"
                                aria-hidden="true"
                              />
                              {busyPortKey === `${p.protocol}:${p.port}`
                                ? "Déblocage..."
                                : "Débloquer"}
                            </>
                          ) : (
                            <>
                              <Lock
                                className="h-3.5 w-3.5"
                                aria-hidden="true"
                              />
                              {busyPortKey === `${p.protocol}:${p.port}`
                                ? "Blocage..."
                                : "Bloquer le port"}
                            </>
                          )}
                        </Button>
                      )}
                    </div>
                  </div>
                );
              })}
            </Panel>
          </section>
          {showDriverModal && (
            <DriverUpdateModal
              oldDrivers={report.drivers.filter((d) => d.is_old)}
              onClose={() => setShowDriverModal(false)}
            />
          )}
        </>
      )}
    </div>
  );
}
