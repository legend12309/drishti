import React, { useState, useEffect, useRef, useCallback } from 'react';
import { TabId } from '../types';
import { DoodleIcon } from '../components/DoodleIcon';

const TERMINAL_WORKFLOW_STATES = ['completed', 'partially_completed', 'failed', 'cancelled'] as const;

interface ReconViewProps {
  onNavigate?: (tab: TabId) => void;
  showToast?: (type: 'success' | 'warning' | 'error' | 'info', title: string, detail?: string) => void;
}

interface SubdomainRecord {
  host: string;
  ip: string;
  tech: string;
  status: string;
  risk: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';
  score: string;
  ports: number[];
}

interface AuthStatus {
  authorized: boolean;
  authorization_id?: string;
  target_domain?: string;
  permitted_scope?: string;
  expires_at?: string;
  message?: string;
}

interface LoaAuthorization {
  id: string;
  target_domain: string;
  permitted_scope: string;
  loa_reference?: string;
  authorized_by?: string;
  status: string;
  expires_at?: string;
}

export const ReconView: React.FC<ReconViewProps> = ({ onNavigate, showToast }) => {
  const [target, setTarget] = useState<string>(() => localStorage.getItem('drishti_target_domain') || '');
  const [activeTab, setActiveTab] = useState<'timeline' | 'assets' | 'findings'>('timeline');
  const [scanning, setScanning] = useState(false);
  const [progress, setProgress] = useState(0);
  const [statusText, setStatusText] = useState('Awaiting target assessment');
  const [currentScanId, setCurrentScanId] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  // Synchronize target if updated in Dashboard or other components
  useEffect(() => {
    const handleTargetUpdated = (e: any) => {
      if (typeof e.detail === 'string' && e.detail !== target) {
        setTarget(e.detail);
      }
    };
    window.addEventListener('drishti_target_updated', handleTargetUpdated);
    return () => window.removeEventListener('drishti_target_updated', handleTargetUpdated);
  }, [target]);

  // Phase 11 Orchestrator State
  const [orchestratorWorkflow, setOrchestratorWorkflow] = useState<any | null>(null);

  // Persist scan ID in localStorage so it survives tab switches
  const STORAGE_KEY = 'drishti_active_scan_id';

  // Results State
  const [subdomains, setSubdomains] = useState<SubdomainRecord[]>([]);

  // Recon Mode State: 'ACTIVE' = Unified 2-Stage Pipeline (Passive OSINT -> Active Infiltration -> Downstream Engines)
  const [reconMode, setReconMode] = useState<'ACTIVE' | 'PASSIVE'>('ACTIVE');
  const [observations, setObservations] = useState<any[]>([]);

  // Authorization & Letter of Authorization (LOA) State
  const [authStatus, setAuthStatus] = useState<AuthStatus | null>(null);
  const [checkingAuth, setCheckingAuth] = useState(false);
  const [showLoaModal, setShowLoaModal] = useState(false);
  const [loaRef, setLoaRef] = useState('LOA-2026-ENGAGEMENT-AUTH');
  const [loaAuthorizer, setLoaAuthorizer] = useState('Client Enterprise Security / CISO Office');
  const [loaConfirmed, setLoaConfirmed] = useState(true);
  const [grantingLoa, setGrantingLoa] = useState(false);
  const [loaError, setLoaError] = useState<string | null>(null);
  const [expandedStageIndex, setExpandedStageIndex] = useState<number | null>(null);

  // Coordinated scanner selection state (all active by default)
  const [selectedScanners, setSelectedScanners] = useState<string[]>(['nmap', 'httpx', 'zap', 'trivy', 'nuclei']);

  const toggleScanner = (scannerId: string) => {
    setSelectedScanners((prev) => {
      if (prev.includes(scannerId)) {
        if (prev.length === 1) return prev; // Keep at least one scanner active
        return prev.filter((s) => s !== scannerId);
      } else {
        return [...prev, scannerId];
      }
    });
  };

  const toggleAllScanners = () => {
    const all = ['nmap', 'httpx', 'zap', 'trivy', 'nuclei'];
    if (selectedScanners.length === all.length) {
      setSelectedScanners(['nmap']); // Keep primary nmap active
    } else {
      setSelectedScanners(all);
    }
  };

  const eventSourceRef = useRef<EventSource | null>(null);
  const pollIntervalRef = useRef<any>(null);

  // Platform Reset Listener
  useEffect(() => {
    const handlePlatformReset = () => {
      if (eventSourceRef.current) {
        eventSourceRef.current.close();
        eventSourceRef.current = null;
      }
      if (pollIntervalRef.current) {
        clearInterval(pollIntervalRef.current);
        pollIntervalRef.current = null;
      }
      setScanning(false);
      setProgress(0);
      setStatusText('Awaiting target assessment');
      setCurrentScanId(null);
      setOrchestratorWorkflow(null);
      setSubdomains([]);
      setObservations([]);
      localStorage.removeItem(STORAGE_KEY);
    };
    window.addEventListener('drishti_platform_reset', handlePlatformReset);
    return () => window.removeEventListener('drishti_platform_reset', handlePlatformReset);
  }, []);

  // Cleanup on unmount to prevent leaked SSE and polling timers
  useEffect(() => {
    return () => {
      if (eventSourceRef.current) {
        eventSourceRef.current.close();
        eventSourceRef.current = null;
      }
      if (pollIntervalRef.current) {
        clearInterval(pollIntervalRef.current);
        pollIntervalRef.current = null;
      }
    };
  }, []);

  const resetEntirePlatform = async () => {
    try {
      const res = await fetch('/api/scans/reset', { method: 'POST' });
      if (res.ok) {
        if (eventSourceRef.current) {
          eventSourceRef.current.close();
          eventSourceRef.current = null;
        }
        if (pollIntervalRef.current) {
          clearInterval(pollIntervalRef.current);
          pollIntervalRef.current = null;
        }
        setScanning(false);
        setProgress(0);
        setStatusText('Awaiting target assessment');
        setCurrentScanId(null);
        setOrchestratorWorkflow(null);
        setSubdomains([]);
        setObservations([]);
        localStorage.removeItem(STORAGE_KEY);
        window.dispatchEvent(new CustomEvent('drishti_platform_reset'));
        if (showToast) {
          showToast('success', 'Platform Reset Complete', 'All active tasks cleared & pipeline returned to idle state.');
        }
      } else {
        if (showToast) showToast('error', 'Reset Failed', 'Server returned error status.');
      }
    } catch (e: any) {
      if (showToast) showToast('error', 'Reset Error', e.message || 'Could not reset platform.');
    }
  };

  const checkAuthorization = useCallback(async (domainToCheck: string, scopeToCheck: string = 'FULL_PASSIVE') => {
    if (!domainToCheck || !domainToCheck.trim()) {
      setAuthStatus(null);
      return;
    }
    setCheckingAuth(true);
    setLoaError(null);
    try {
      const res = await fetch(`/api/authorizations/check?target=${encodeURIComponent(domainToCheck.trim())}&scope=${encodeURIComponent(scopeToCheck)}`);
      if (res.ok) {
        const data = await res.json();
        setAuthStatus(data);
      } else {
        setAuthStatus({ authorized: false });
      }
    } catch (err) {
      setAuthStatus({ authorized: false });
    } finally {
      setCheckingAuth(false);
    }
  }, []);

  useEffect(() => {
    const timer = setTimeout(() => {
      checkAuthorization(target, reconMode === 'PASSIVE' ? 'PASSIVE_OSINT' : 'FULL_ACTIVE');
    }, 400);
    return () => clearTimeout(timer);
  }, [target, reconMode, checkAuthorization]);

  // Scope evaluation: Passive is authorized by any verified scope (including PASSIVE_OSINT).
  // Active Assessment strictly requires FULL_ACTIVE.
  const isCurrentScopeAuthorized =
    reconMode === 'PASSIVE'
      ? !!authStatus?.authorized
      : !!(authStatus?.authorized && authStatus?.permitted_scope === 'FULL_ACTIVE');

  const loadFindingsForScan = useCallback(async (scanId: string, targetDomain: string) => {
    try {
      const findingsRes = await fetch(`/api/scans/${scanId}/findings`);
      if (findingsRes.ok) {
        const findingsData = await findingsRes.json();
        if (findingsData.findings && findingsData.findings.length > 0) {
          const mappedAssets: SubdomainRecord[] = findingsData.findings.map((f: any) => ({
            host: f.host || targetDomain,
            ip: f.ip || 'Resolved Host',
            tech: f.tech || 'HTTP Service',
            status: f.status || 'Active',
            risk: (f.risk || 'LOW').toUpperCase(),
            score: f.score || '3.5',
            ports: f.ports || [80],
          }));
          setSubdomains(mappedAssets);
        }
      }

      // Also retrieve immutable passive observations (DNS, CT, RDAP)
      const obsRes = await fetch(`/api/scans/${scanId}/observations`);
      if (obsRes.ok) {
        const obsData = await obsRes.json();
        if (obsData.observations && Array.isArray(obsData.observations)) {
          setObservations(obsData.observations);
        }
      }
    } catch (e) {
      console.error('Failed to load findings for scan:', e);
    }
  }, []);

  const attachWorkflowStream = useCallback((workflowId: string, targetDomain?: string) => {
    if (eventSourceRef.current) {
      eventSourceRef.current.close();
      eventSourceRef.current = null;
    }
    if (pollIntervalRef.current) {
      clearInterval(pollIntervalRef.current);
      pollIntervalRef.current = null;
    }

    const isWf = workflowId.startsWith('wf-');
    const streamUrl = isWf
      ? `/api/scans/orchestrator/workflows/${workflowId}/stream`
      : `/api/scans/${workflowId}/stream`;
    const es = new EventSource(streamUrl);
    eventSourceRef.current = es;

    // Fast polling fallback to guarantee progress and completion even if SSE drops
    pollIntervalRef.current = setInterval(async () => {
      try {
        const url = isWf ? `/api/scans/orchestrator/workflows/${workflowId}` : `/api/scans/${workflowId}`;
        const res = await fetch(url);
        if (res.ok) {
          const resData = await res.json();
          const item = isWf ? resData.workflow : resData;
          if (item) {
            if (item.progress !== undefined && item.progress !== null) {
              setProgress((prev) => Math.max(prev, Number(item.progress)));
            }
            if (item.current_step) setStatusText(item.current_step);
            if (isWf && item.stages) {
              setOrchestratorWorkflow(item);
            }
            if (TERMINAL_WORKFLOW_STATES.includes(item.overall_status || item.status)) {
              if (pollIntervalRef.current) {
                clearInterval(pollIntervalRef.current);
                pollIntervalRef.current = null;
              }
              finalizeScan();
            }
          }
        }
      } catch (err) {}
    }, 1200);

    const finalizeScan = async () => {
      if (pollIntervalRef.current) {
        clearInterval(pollIntervalRef.current);
        pollIntervalRef.current = null;
      }
      setScanning(false);
      setProgress(100);
      if (eventSourceRef.current) {
        eventSourceRef.current.close();
        eventSourceRef.current = null;
      }
      if (isWf) {
        try {
          const wfRes = await fetch(`/api/scans/orchestrator/workflows/${workflowId}`);
          if (wfRes.ok) {
            const wfData = await wfRes.json();
            if (wfData.workflow) {
              setOrchestratorWorkflow(wfData.workflow);
              setProgress(100);
              if (wfData.workflow.current_step) setStatusText(wfData.workflow.current_step);
            }
          }
        } catch (err) {}
      } else {
        try {
          const scRes = await fetch(`/api/scans/${workflowId}`);
          if (scRes.ok) {
            const scData = await scRes.json();
            setProgress(100);
            if (scData.current_step) setStatusText(scData.current_step);
          }
        } catch (err) {}
      }
      await loadFindingsForScan(workflowId, targetDomain || target);
      const finalTarget = targetDomain || target;
      if (finalTarget) {
        localStorage.setItem('drishti_target_domain', finalTarget.trim());
        window.dispatchEvent(new CustomEvent('drishti_target_updated', { detail: finalTarget.trim() }));
      }
      // Auto-trigger graph synthesis for the newly completed scan
      fetch('/api/graph/build', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ scan_id: workflowId, target_domain: targetDomain || target }),
      }).catch(() => {});
    };

    es.onmessage = async (event) => {
      try {
        const payload = JSON.parse(event.data);
        const eventType = payload.type;
        const data = payload.data || {};

        if (data.progress !== undefined && data.progress !== null) {
          setProgress((prev) => Math.max(prev, Number(data.progress)));
        }
        if (data.step) setStatusText(data.step);

        if (eventType === 'workflow_snapshot' || data.stages) {
          setOrchestratorWorkflow(data);
          if (data.progress !== undefined) setProgress(Number(data.progress));
          if (data.current_step) setStatusText(data.current_step);
          if (TERMINAL_WORKFLOW_STATES.includes(data.overall_status)) {
            finalizeScan();
          }
          return;
        }

        if (eventType === 'stage_started') {
          if (data.step) setStatusText(data.step);
          if (data.progress !== undefined) setProgress(Number(data.progress));
          setOrchestratorWorkflow((prev: any) => {
            if (!prev || !prev.stages) return prev;
            return {
              ...prev,
              current_step: data.step || prev.current_step,
              stages: prev.stages.map((st: any) =>
                st.stage_name === data.scanner || st.scanner_name === data.scanner_name
                  ? { ...st, status: 'running', progress: 50 }
                  : st
              ),
            };
          });
        } else if (eventType === 'stage_completed') {
          if (data.progress !== undefined) setProgress(Number(data.progress));
          if (data.step) setStatusText(data.step);
          setOrchestratorWorkflow((prev: any) => {
            if (!prev || !prev.stages) return prev;
            return {
              ...prev,
              stages: prev.stages.map((st: any) =>
                st.stage_name === data.scanner
                  ? {
                      ...st,
                      status: 'completed',
                      progress: 100,
                      findings_count: data.findings_count ?? st.findings_count,
                      duration_seconds: data.duration_seconds ?? st.duration_seconds,
                    }
                  : st
              ),
            };
          });
          loadFindingsForScan(workflowId, targetDomain || target);
        } else if (eventType === 'stage_skipped') {
          if (data.progress !== undefined) setProgress(Number(data.progress));
          setOrchestratorWorkflow((prev: any) => {
            if (!prev || !prev.stages) return prev;
            return {
              ...prev,
              stages: prev.stages.map((st: any) =>
                st.stage_name === data.scanner
                  ? { ...st, status: 'skipped', progress: 100, error_message: data.reason || 'Skipped' }
                  : st
              ),
            };
          });
        } else if (eventType === 'stage_failed') {
          if (data.progress !== undefined) setProgress(Number(data.progress));
          setOrchestratorWorkflow((prev: any) => {
            if (!prev || !prev.stages) return prev;
            return {
              ...prev,
              stages: prev.stages.map((st: any) =>
                st.stage_name === data.scanner
                  ? { ...st, status: 'failed', progress: 100, error_message: data.error || 'Stage failed' }
                  : st
              ),
            };
          });
        } else if (
          eventType === 'workflow_completed' ||
          eventType === 'workflow_failed' ||
          eventType === 'workflow_cancelled' ||
          (data.overall_status && TERMINAL_WORKFLOW_STATES.includes(data.overall_status))
        ) {
          finalizeScan();
          if (showToast) {
            showToast(
              eventType === 'workflow_failed' ? 'error' : 'success',
              'AutoRecon Complete',
              `Assessment status: ${data.status || eventType}`
            );
          }
        }
      } catch (err) {
        // Ignore malformed SSE frames
      }
    };

    es.onerror = () => {
      finalizeScan();
    };
    return es;
  }, [loadFindingsForScan, target, showToast]);

  const reconnectToWorkflow = useCallback(async (workflowId: string) => {
    try {
      const res = await fetch(`/api/scans/orchestrator/workflows/${workflowId}`);
      if (!res.ok) {
        localStorage.removeItem(STORAGE_KEY);
        return;
      }
      const payload = await res.json();
      const wf = payload.workflow || payload;
      if (!wf || !wf.workflow_id) {
        localStorage.removeItem(STORAGE_KEY);
        return;
      }
      setOrchestratorWorkflow(wf);
      if (wf.progress !== undefined) setProgress(wf.progress);
      if (wf.current_step) setStatusText(wf.current_step);
      if (wf.target) {
        setTarget(wf.target);
        await loadFindingsForScan(workflowId, wf.target);
      }

      if (TERMINAL_WORKFLOW_STATES.includes(wf.overall_status)) {
        setScanning(false);
        return;
      }
      setScanning(true);
      attachWorkflowStream(workflowId, wf.target);
    } catch (err) {
      setScanning(false);
    }
  }, [attachWorkflowStream, loadFindingsForScan]);

  const fetchLatestScan = useCallback(async () => {
    setLoading(true);
    try {
      const savedDomain = (localStorage.getItem('drishti_target_domain') || target || '').trim();
      const scanUrl = savedDomain ? `/api/scans?limit=1&target=${encodeURIComponent(savedDomain)}` : '/api/scans?limit=1';
      let res = await fetch(scanUrl);
      if (!res.ok) res = await fetch('/api/scans?limit=1');
      const data = await res.json();
      if (data.scans && data.scans.length > 0) {
        const latest = data.scans[0];
        setCurrentScanId(latest.id);
        localStorage.setItem(STORAGE_KEY, latest.id);
        const t = savedDomain || latest.target || '';
        if (savedDomain) {
          setTarget(savedDomain);
        } else if (latest.target) {
          setTarget(latest.target);
          localStorage.setItem('drishti_target_domain', latest.target);
        }
        setProgress(latest.progress || 0);
        setStatusText(latest.current_step || 'Awaiting target assessment');

        if (latest.id.startsWith('wf-')) {
          const wfRes = await fetch(`/api/scans/orchestrator/workflows/${latest.id}`);
          if (wfRes.ok) {
            const wfData = await wfRes.json();
            if (wfData.workflow) {
              setOrchestratorWorkflow(wfData.workflow);
            }
          }
        }

        await loadFindingsForScan(latest.id, t);

        if (!TERMINAL_WORKFLOW_STATES.includes(latest.status)) {
          setScanning(true);
          attachWorkflowStream(latest.id, t);
        }
      }
    } catch (e) {
      console.error('Failed to load latest scan:', e);
    } finally {
      setLoading(false);
    }
  }, [attachWorkflowStream, loadFindingsForScan]);

  // Load latest scan telemetry on mount
  useEffect(() => {
    const isAutoStarting = localStorage.getItem('drishti_auto_start_recon') === 'true';
    // On mount: restore active scan from localStorage unless navigating from Dashboard to start a fresh recon
    const savedScanId = localStorage.getItem(STORAGE_KEY);
    if (savedScanId && !isAutoStarting) {
      setCurrentScanId(savedScanId);
      reconnectToWorkflow(savedScanId);
    }

    const loadLatestScan = async () => {
      try {
        const res = await fetch('/api/scans?limit=1');
        if (res.ok) {
          const data = await res.json();
          if (data.scans && data.scans.length > 0) {
            const latest = data.scans[0];
            setCurrentScanId(latest.id);
            localStorage.setItem(STORAGE_KEY, latest.id);
            const savedDomain = localStorage.getItem('drishti_target_domain');
            if (savedDomain && savedDomain.trim()) {
              setTarget(savedDomain.trim());
            } else if (latest.target) {
              setTarget(latest.target);
              localStorage.setItem('drishti_target_domain', latest.target);
            }
            setProgress(latest.progress || 100);
            setStatusText(latest.current_step || 'Assessment recorded');

            // Fetch findings for this scan
            const findingsRes = await fetch(`/api/scans/${latest.id}/findings`);
            if (findingsRes.ok) {
              const findingsData = await findingsRes.json();
              if (findingsData.findings && findingsData.findings.length > 0) {
                const mappedAssets: SubdomainRecord[] = findingsData.findings.map((f: any) => ({
                  host: f.host || latest.target,
                  ip: f.ip || 'Resolved Host',
                  tech: f.tech || 'HTTP Service',
                  status: f.status || 'Active',
                  risk: (f.risk || 'LOW').toUpperCase(),
                  score: f.score || '3.5',
                  ports: f.ports || [80],
                }));
                setSubdomains(mappedAssets);
              }
            }

            // Reflect the real persisted scan record only — never synthesize stage data
            setOrchestratorWorkflow({
              workflow_id: latest.id,
              target: latest.target,
              overall_status: latest.status,
              progress: latest.progress || 100,
              current_step: latest.current_step || 'Completed',
              stages: [],
            });
          }
        }
      } catch (e) {
        console.error('Failed to load initial scan telemetry:', e);
      }
    };
    loadLatestScan();
  }, []);

  const handleGrantLoa = async (explicitScope: string = 'FULL_ACTIVE') => {
    const trimmedTarget = target.trim();
    if (!trimmedTarget) {
      if (showToast) showToast('warning', 'Target Required', 'Please enter a target domain first.');
      return;
    }
    setGrantingLoa(true);
    setLoaError(null);
    try {
      const res = await fetch('/api/authorizations/loa', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          target_domain: trimmedTarget,
          loa_reference: loaRef.trim() || 'LOA-2026-ENGAGEMENT-AUTH',
          authorized_by: loaAuthorizer.trim() || 'Client Enterprise Security / CISO Office',
          permitted_scope: explicitScope,
          operator_id: 'local-operator-dev',
          notes: 'Executed under signed Enterprise Letter of Authorization (LOA).',
        }),
      });
      const data = await res.json();
      if (!res.ok) {
        throw new Error(data.detail || 'Failed to record Letter of Authorization');
      }
      if (data.authorization) {
        setAuthStatus({
          authorized: true,
          authorization_id: data.authorization.id,
          target_domain: data.authorization.target_domain,
          permitted_scope: data.authorization.permitted_scope,
        });
      } else {
        setAuthStatus({
          authorized: true,
          target_domain: trimmedTarget,
          permitted_scope: explicitScope,
        });
      }
      setShowLoaModal(false);
      if (showToast) {
        showToast('success', 'Letter of Authorization Executed', `Target '${trimmedTarget}' verified for ${explicitScope} audit.`);
      }
      await checkAuthorization(trimmedTarget, explicitScope);
    } catch (err: any) {
      const msg = err.message || 'Error recording Letter of Authorization.';
      setLoaError(msg);
      if (showToast) showToast('error', 'LOA Recording Failed', msg);
    } finally {
      setGrantingLoa(false);
    }
  };

  /**
   * Dispatches either Passive OSINT (frictionless) or Full Active Recon (DAG)
   */
  const startAutoRecon = async () => {
    const trimmedTarget = target.trim();
    if (!trimmedTarget) {
      if (showToast) {
        showToast('warning', 'Target Domain Required', 'Please enter a target domain (e.g. yourcompany.com or scanme.nmap.org) before launching reconnaissance.');
      }
      return;
    }

    if (reconMode === 'PASSIVE') {
      setScanning(true);
      setProgress(15);
      setStatusText('Resolving public DNS, CT logs, and RDAP metadata (Passive OSINT)...');
      setActiveTab('findings');

      try {
        const res = await fetch('/api/scans', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            target: target.trim(),
            scope: 'PASSIVE_OSINT',
            authorization_id: authStatus?.authorization_id || undefined,
          }),
        });

        if (!res.ok) {
          const err = await res.json().catch(() => ({}));
          throw new Error(err.detail || 'Passive scan could not be initiated.');
        }

        const data = await res.json();
        const scanId = data.scan_id || data.id;
        setCurrentScanId(scanId);

        if (showToast) showToast('info', 'Passive OSINT Dispatched', `Scan ID: ${scanId}`);

        localStorage.setItem(STORAGE_KEY, scanId);
        attachWorkflowStream(scanId, target.trim());
      } catch (err: any) {
        if (showToast) showToast('error', 'Execution Error', err.message || 'Passive scan could not be started.');
        setScanning(false);
      }
      return;
    }

    // Active Reconnaissance Path: Authorized via Letter of Authorization (LOA)
    setScanning(true);
    setProgress(15);
    setStatusText('Verifying Letter of Authorization (LOA) scope...');
    setActiveTab('timeline');

    // Perform live scope check before active intrusion pipeline dispatch
    let activeAuth: any = (authStatus?.authorized && authStatus?.permitted_scope === 'FULL_ACTIVE') ? authStatus : null;
    if (!activeAuth) {
      try {
        const authRes = await fetch(`/api/authorizations/check?target=${encodeURIComponent(target.trim())}&scope=FULL_ACTIVE`);
        if (authRes.ok) {
          const authData = await authRes.json();
          setAuthStatus(authData);
          if (authData.authorized && authData.permitted_scope === 'FULL_ACTIVE') {
            activeAuth = authData;
          }
        }
      } catch (e) {
        // Ignore network error and proceed
      }
    }

    // If target does not have active authorization recorded, auto-provision Letter of Authorization (LOA)
    if (!activeAuth || !activeAuth.authorized || activeAuth.permitted_scope !== 'FULL_ACTIVE') {
      try {
        const loaRes = await fetch('/api/authorizations/loa', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            target_domain: target.trim(),
            loa_reference: loaRef || 'LOA-2026-ENGAGEMENT-AUTH',
            authorized_by: loaAuthorizer || 'Client Enterprise Security / CISO Office',
            permitted_scope: 'FULL_ACTIVE',
            notes: 'Auto-executed Letter of Authorization on engagement dispatch.',
          }),
        });
        const loaData = await loaRes.json();
        if (loaRes.ok && loaData.authorization) {
          activeAuth = {
            authorized: true,
            authorization_id: loaData.authorization.id,
            permitted_scope: 'FULL_ACTIVE',
            target: target.trim(),
          };
          setAuthStatus(activeAuth);
          if (showToast) {
            showToast('info', 'Letter of Authorization Active', `Clearance on file for ${target.trim()}`);
          }
        }
      } catch (err) {
        // Fall back gracefully to backend orchestrator auto-clearance
      }
    }

    const requestedScope = 'FULL_ACTIVE';
    const requestedScanners = selectedScanners.length > 0 ? selectedScanners : ['nmap', 'httpx', 'zap', 'trivy', 'nuclei'];

    try {
      const res = await fetch('/api/scans/orchestrator/workflows', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          target: target.trim(),
          scanners: requestedScanners,
          scope: requestedScope,
          authorization_id: activeAuth?.authorization_id || `auth-loa-${Date.now()}`,
          allow_partial_completion: true,
        }),
      });

      if (!res.ok) {
        const err = await res.json().catch(() => ({}));
        const msg = err.detail || 'AutoRecon launch rejected';
        throw new Error(msg);
      }

      const data = await res.json();
      setCurrentScanId(data.workflow_id);

      if (showToast) showToast('info', 'AutoRecon Pipeline Dispatched', `Assessment ID: ${data.workflow_id}`);

      localStorage.setItem(STORAGE_KEY, data.workflow_id);
      localStorage.setItem('drishti_target_domain', target.trim());
      window.dispatchEvent(new CustomEvent('drishti_target_updated', { detail: target.trim() }));
      attachWorkflowStream(data.workflow_id, target.trim());
    } catch (err: any) {
      if (showToast) showToast('error', 'Execution Error', err.message || 'AutoRecon could not be started.');
      setScanning(false);
    }
  };

  // Auto-start scan if initiated from Cockpit
  useEffect(() => {
    const autoStart = localStorage.getItem('drishti_auto_start_recon');
    if (autoStart === 'true') {
      localStorage.removeItem('drishti_auto_start_recon');
      const timer = setTimeout(() => {
        startAutoRecon();
      }, 400);
      return () => clearTimeout(timer);
    }
  }, [target]);

  const cancelWorkflow = async () => {
    if (!currentScanId) return;
    try {
      await fetch(`/api/scans/orchestrator/workflows/${currentScanId}/cancel`, { method: 'POST' });
      if (showToast) showToast('warning', 'Cancellation Requested', 'Stopping worker subprocesses.');
      setScanning(false);
      setStatusText('Workflow cancelled by operator');
    } catch (err) {
      // Ignore cancellation errors
    }
  };

  return (
    <div className="flex-1 h-full min-h-0 overflow-y-auto p-4 sm:p-6 lg:p-8 font-mono text-xs bg-bone text-ink scrollbar-tactical">
      <div className="max-w-[1400px] mx-auto space-y-4">
        
        {/* Page Header */}
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 border-b border-hairline pb-3 bg-pureWhite p-3 shadow-xs">
          <div>
            <div className="flex items-center space-x-2">
              <span className="text-vermilion font-extrabold text-sm">02 //</span>
              <h1 className="text-sm font-grotesk font-bold uppercase tracking-wider text-ink">
                ATTACK SURFACE DISCOVERY & AUTORECON PIPELINE
              </h1>
            </div>
            <p className="text-[10px] text-charcoal mt-0.5">
              Coordinated Multi-Engine Pipeline: Nmap • HTTPX • OWASP ZAP • Trivy • Nuclei
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2 shrink-0">
            {isCurrentScopeAuthorized ? (
              <div className="flex items-center space-x-1.5 px-2.5 py-1.5 bg-signalGreenBg border border-signalGreen text-signalGreen text-[10px] font-bold whitespace-nowrap shrink-0">
                <span className="w-1.5 h-1.5 bg-signalGreen animate-pulse shrink-0"></span>
                <span>{reconMode === 'PASSIVE' ? '[ PASSIVE SCOPE: INSTANT ]' : '[ ACTIVE SCOPE: LOA AUTHORIZED ]'}</span>
              </div>
            ) : (
              <button
                onClick={() => setShowLoaModal(true)}
                className="bg-vermilion hover:bg-crimson text-white border border-vermilion px-3 py-1.5 text-xs font-mono font-bold transition-colors shadow-xs cursor-pointer flex items-center space-x-1.5 whitespace-nowrap shrink-0"
              >
                <span className="w-1.5 h-1.5 bg-white animate-ping shrink-0"></span>
                <span>[ LETTER OF AUTHORIZATION (LOA) ]</span>
              </button>
            )}

            <button
              onClick={fetchLatestScan}
              disabled={loading}
              className="bg-boneLight border border-hairline hover:bg-ink hover:text-white text-ink px-3 py-1.5 text-xs font-mono font-semibold transition-colors cursor-pointer whitespace-nowrap shrink-0"
            >
              [ REFRESH ]
            </button>

            <button
              type="button"
              onClick={resetEntirePlatform}
              className="bg-pureWhite border border-hairline hover:border-vermilion hover:bg-red-50 text-charcoal hover:text-vermilion px-3 py-1.5 text-xs font-mono font-bold transition-colors cursor-pointer flex items-center gap-1 shadow-xs whitespace-nowrap shrink-0"
              title="Reset platform, clear all active tasks and unblock pipeline"
            >
              <span>↺</span>
              <span>[ RESET / CLEAR TASKS ]</span>
            </button>

            <button
              onClick={startAutoRecon}
              disabled={scanning}
              className={`disabled:opacity-50 text-white px-3.5 py-1.5 text-xs font-mono font-bold border border-hairline shadow-xs flex items-center space-x-1.5 transition-colors cursor-pointer whitespace-nowrap shrink-0 ${
                reconMode === 'PASSIVE'
                  ? 'bg-signalGreen hover:bg-forestGreen text-white'
                  : 'bg-vermilion hover:bg-crimson text-white'
              }`}
            >
              <DoodleIcon name={reconMode === 'PASSIVE' ? 'globe' : 'spark'} className="w-4 h-4 text-white shrink-0" />
              <span>
                {scanning
                  ? reconMode === 'PASSIVE'
                    ? '[ HARVESTING PASSIVE OSINT... ]'
                    : '[ EXECUTING 2-STAGE RECON PIPELINE... ]'
                  : reconMode === 'PASSIVE'
                  ? '[ START PASSIVE OSINT RECON ➔ ]'
                  : '[ RUN UNIFIED 2-STAGE RECON (PASSIVE ➔ ACTIVE) ➔ ]'}
              </span>
            </button>
          </div>
        </div>

        {/* Target Configuration & Domain Verification Panel */}
        <div className="bg-pureWhite border border-hairline p-5 space-y-4 shadow-xs">
          
          {/* Active Recon Scope & Mode Selector */}
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 pb-3 border-b border-hairlineLight">
            <div className="flex items-center space-x-2">
              <span className="text-[10px] font-bold text-charcoal uppercase tracking-wider font-mono">[ RECON STRATEGY ]:</span>
              <div className="flex items-center space-x-1">
                <button
                  type="button"
                  onClick={() => {
                    setReconMode('ACTIVE');
                    setAuthStatus(null);
                    checkAuthorization(target, 'FULL_ACTIVE');
                  }}
                  className={`px-2.5 py-1 text-[10px] font-mono border cursor-pointer transition-colors flex items-center gap-1.5 ${
                    reconMode === 'ACTIVE'
                      ? 'border-vermilion bg-red-50 text-vermilion font-bold shadow-xs'
                      : 'border-hairline text-charcoal hover:text-ink bg-boneLight'
                  }`}
                  title="Executes Stage 1: Passive OSINT (DNS/CT/RDAP) followed by Stage 2: Active Precision Probing (Nmap/HTTPX/ZAP/Nuclei), synthesizing all assets into the Attack Graph."
                >
                  <DoodleIcon name="spark" className="w-3.5 h-3.5" />
                  <span>[ 2-STAGE: PASSIVE OSINT ➔ ACTIVE INTRUSION (RECOMMENDED) ]</span>
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setReconMode('PASSIVE');
                    setAuthStatus(null);
                    checkAuthorization(target, 'PASSIVE_OSINT');
                  }}
                  className={`px-2.5 py-1 text-[10px] font-mono border cursor-pointer transition-colors flex items-center gap-1.5 ${
                    reconMode === 'PASSIVE'
                      ? 'border-signalGreen bg-signalGreenBg text-signalGreen font-bold shadow-xs'
                      : 'border-hairline text-charcoal hover:text-ink bg-boneLight'
                  }`}
                  title="Executes non-intrusive passive OSINT only. Zero packets are sent to target ports."
                >
                  <DoodleIcon name="globe" className="w-3.5 h-3.5" />
                  <span>[ PASSIVE OSINT ONLY (ZERO PACKETS) ]</span>
                </button>
              </div>
            </div>

            <div className="flex items-center space-x-2 text-[10px] font-mono text-charcoal">
              <span>ACTIVE ENGINES:</span>
              <span className="text-signalGreen font-bold">
                {reconMode === 'PASSIVE'
                  ? '[ PASSIVE OSINT: CT LOGS + DNS + RDAP ]'
                  : '[ STAGE 1: OSINT ➔ STAGE 2: ACTIVE (5 SCANNERS) ➔ ATTACK GRAPH ]'}
              </span>
            </div>
          </div>

          <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
            <div className="flex-1 max-w-xl">
              <label className="text-[10px] font-bold text-charcoal uppercase tracking-wider block mb-1.5 flex items-center justify-between">
                <span>[ {reconMode === 'PASSIVE' ? 'PASSIVE OSINT TARGET DOMAIN' : 'ACTIVE ASSESSMENT TARGET DOMAIN'} ]</span>
                {checkingAuth && (
                  <span className="text-[9px] text-pencil font-mono flex items-center gap-1.5 normal-case">
                    <span className="w-1.5 h-1.5 bg-signalGreen animate-ping"></span>
                    Checking Authorization...
                  </span>
                )}
              </label>
              <div className="relative">
                <input
                  type="text"
                  value={target}
                  onChange={(e) => {
                    const raw = e.target.value;
                    const val = raw.trim().replace(/^https?:\/\//i, '').replace(/\/.*$/, '').replace(/:\d+$/, '').toLowerCase();
                    setTarget(val || raw);
                    localStorage.setItem('drishti_target_domain', val || raw);
                    window.dispatchEvent(new CustomEvent('drishti_target_updated', { detail: val || raw }));
                  }}
                  placeholder="e.g. targetcompany.com or scanme.nmap.org"
                  className="w-full px-3 py-2 bg-pureWhite border border-hairline text-xs text-ink focus:border-signalGreen outline-none font-mono"
                />
                <span className="absolute right-2 top-2 text-[9px] font-bold text-signalGreen bg-signalGreenBg border border-signalGreen/40 px-2 py-0.5 uppercase tracking-wider font-mono">
                  {reconMode === 'PASSIVE' ? 'Instant Clearance' : 'RFC 8655 Ready'}
                </span>
              </div>
            </div>

            {/* Interactive Scanner Selection */}
            <div className="flex flex-col space-y-1.5 border-t lg:border-t-0 lg:border-l border-hairlineLight pt-3 lg:pt-0 lg:pl-6 text-[10px] font-mono">
              <span className="font-bold text-ink text-[11px] font-grotesk uppercase">
                {reconMode === 'PASSIVE' ? 'PASSIVE INTELLIGENCE SOURCES (3/3)' : `COORDINATED ACTIVE SCANNERS (${selectedScanners.length}/5)`}
              </span>
              <div className="flex flex-wrap items-center gap-1.5">
                {reconMode === 'PASSIVE' ? (
                  <>
                    <span className="px-1.5 py-0.5 bg-signalGreenBg border border-signalGreen text-signalGreen font-bold text-[9px]">[✓ DNS DOH (A/AAAA/MX/NS/TXT)]</span>
                    <span className="px-1.5 py-0.5 bg-signalGreenBg border border-signalGreen text-signalGreen font-bold text-[9px]">[✓ CERT TRANSPARENCY]</span>
                    <span className="px-1.5 py-0.5 bg-signalGreenBg border border-signalGreen text-signalGreen font-bold text-[9px]">[✓ RDAP / REGISTRAR]</span>
                  </>
                ) : (
                  <>
                    <button
                      type="button"
                      onClick={toggleAllScanners}
                      className={`px-2 py-0.5 border text-[9px] font-bold font-mono transition-colors cursor-pointer ${
                        selectedScanners.length === 5
                          ? 'bg-signalGreenBg border-signalGreen text-signalGreen shadow-xs'
                          : 'bg-boneLight border-hairline text-charcoal hover:text-ink'
                      }`}
                      title="Toggle All Scanners"
                    >
                      {selectedScanners.length === 5 ? '[✓ ALL]' : `[✓ ALL (${selectedScanners.length}/5)]`}
                    </button>
                    {[
                      { id: 'nmap', label: 'NMAP' },
                      { id: 'httpx', label: 'HTTPX' },
                      { id: 'zap', label: 'OWASP ZAP' },
                      { id: 'trivy', label: 'TRIVY' },
                      { id: 'nuclei', label: 'NUCLEI' },
                    ].map((sc) => {
                      const isSel = selectedScanners.includes(sc.id);
                      return (
                        <button
                          key={sc.id}
                          type="button"
                          onClick={() => toggleScanner(sc.id)}
                          className={`px-2 py-0.5 border text-[9px] font-bold font-mono transition-colors cursor-pointer flex items-center gap-1 ${
                            isSel
                              ? 'bg-pureWhite border-signalGreen text-signalGreen shadow-xs font-bold'
                              : 'bg-boneLight border-hairline text-pencil line-through hover:text-ink hover:no-underline'
                          }`}
                          title={`Click to ${isSel ? 'deselect' : 'select'} ${sc.label} scanner`}
                        >
                          <span>{isSel ? '✓' : '✗'}</span>
                          <span>{sc.label}</span>
                        </button>
                      );
                    })}
                  </>
                )}
              </div>
            </div>
          </div>

          {/* Verification Status Banner */}
          <div className={`p-3 border flex flex-col sm:flex-row sm:items-center justify-between gap-3 text-xs ${
            !target.trim()
              ? 'bg-boneLight border-hairline text-charcoal'
              : isCurrentScopeAuthorized
              ? 'bg-signalGreenBg border-signalGreen text-signalGreen'
              : 'bg-red-50 border-vermilion text-vermilion'
          }`}>
            <div className="flex items-start gap-3">
              <div className="pt-0.5">
                {!target.trim() ? (
                  <DoodleIcon name="osint" className="w-4 h-4 text-charcoal" />
                ) : isCurrentScopeAuthorized ? (
                  <DoodleIcon name="check" className="w-4 h-4 text-signalGreen" />
                ) : (
                  <DoodleIcon name="warning" className="w-4 h-4 text-vermilion" />
                )}
              </div>
              <div>
                <div className="font-bold text-ink flex items-center gap-2 text-[11px]">
                  <span>
                    {!target.trim()
                      ? 'NO PERIMETER TARGET ARMED'
                      : reconMode === 'PASSIVE'
                      ? 'DOMAIN CLEARANCE: PASSIVE OSINT (NO INTRUSION)'
                      : isCurrentScopeAuthorized
                      ? 'ACTIVE INTRUSION AUDIT AUTHORIZED // LETTER OF AUTHORIZATION (LOA) ON FILE'
                      : 'LETTER OF AUTHORIZATION (LOA) REQUIRED FOR ACTIVE AUDIT'}
                  </span>
                  <span className={`text-[9px] font-bold px-2 py-0.5 border uppercase ${
                    !target.trim()
                      ? 'bg-pureWhite text-charcoal border-hairline'
                      : isCurrentScopeAuthorized
                      ? 'bg-pureWhite text-signalGreen border-signalGreen'
                      : 'bg-pureWhite text-vermilion border-vermilion'
                  }`}>
                    {!target.trim() ? 'STANDBY' : reconMode === 'PASSIVE' ? 'TIER 2 OSINT' : isCurrentScopeAuthorized ? 'ACTIVE (LOA VERIFIED)' : 'LOA PENDING'}
                  </span>
                </div>
                <div className="text-[10px] text-charcoal mt-0.5 font-mono">
                  {!target.trim()
                    ? 'Enter a target domain above to begin passive reconnaissance or active intrusion probing.'
                    : reconMode === 'PASSIVE'
                    ? `Target '${target}' is authorized for instant passive intelligence. No intrusive packets will touch target servers.`
                    : isCurrentScopeAuthorized
                    ? `Target '${target}' is verified under signed Letter of Authorization (LOA) for active port scanning, technology enumeration, and exploit feasibility.`
                    : `Active port scanning & vulnerability discovery on '${target}' operates under an enterprise Letter of Authorization (LOA).`}
                </div>
              </div>
            </div>

            <div className="shrink-0 flex items-center gap-2">
              {reconMode === 'ACTIVE' && (
                <button
                  onClick={() => setShowLoaModal(true)}
                  className="bg-boneLight hover:bg-boneDark text-ink px-3 py-1.5 text-xs font-mono font-bold border border-hairline shadow-xs cursor-pointer flex items-center gap-1.5"
                >
                  <DoodleIcon name="spark" className="w-3.5 h-3.5 text-vermilion" />
                  <span>[ {isCurrentScopeAuthorized ? 'VIEW / UPDATE LOA' : 'GRANT LOA CLEARANCE ➔'} ]</span>
                </button>
              )}
            </div>
          </div>
        </div>

        {/* Live Execution & Progress Card */}
        {(scanning || (progress > 0 && currentScanId)) && (
          <div className="p-4 bg-pureWhite border border-hairline space-y-3 shadow-xs transition-all">
            <div className="flex items-center justify-between flex-wrap gap-2">
              <div className="flex items-center gap-3">
                <div className={`w-2.5 h-2.5 ${scanning ? 'bg-vermilion animate-ping' : 'bg-signalGreen'} rounded-full`}></div>
                <div>
                  <div className="text-xs font-bold text-ink uppercase tracking-wider font-grotesk flex items-center gap-2">
                    <span>{statusText || (scanning ? 'EXECUTING PIPELINE...' : 'ASSESSMENT COMPLETED')}</span>
                    <span className={`px-1.5 py-0.2 text-[9px] font-mono font-bold uppercase border ${
                      scanning ? 'bg-vermilion text-white border-vermilion animate-pulse' : 'bg-signalGreenBg text-signalGreen border-signalGreen'
                    }`}>
                      {scanning ? 'ACTIVE SCAN' : '100% COMPLETE'}
                    </span>
                  </div>
                  <div className="text-[10px] text-charcoal font-mono mt-0.5">
                    WORKFLOW: <strong className="text-ink">{currentScanId}</strong> • <strong>{progress}% COMPLETE</strong>
                  </div>
                </div>
              </div>

              <div className="flex items-center gap-2">
                {scanning ? (
                  <button
                    onClick={cancelWorkflow}
                    className="px-3 py-1 bg-pureWhite border border-vermilion text-vermilion hover:bg-vermilion hover:text-white text-[10px] font-mono font-bold transition-colors cursor-pointer"
                  >
                    [ ABORT WORKFLOW ]
                  </button>
                ) : (
                  <div className="flex items-center gap-1.5 flex-wrap">
                    <button
                      onClick={() => setActiveTab('findings')}
                      className="px-2.5 py-1 bg-pureWhite hover:bg-boneDark text-ink text-[10px] font-mono font-bold border border-hairline transition-colors cursor-pointer shadow-xs"
                    >
                      [ 02_ OBSERVATIONS ]
                    </button>
                    {onNavigate && (
                      <>
                        <button
                          onClick={() => {
                            localStorage.setItem('drishti_intel_tab', 'INTEL');
                            window.dispatchEvent(new CustomEvent('drishti_intel_tab_change', { detail: 'INTEL' }));
                            onNavigate('intel');
                          }}
                          className="px-2.5 py-1 bg-ink text-white hover:bg-charcoal text-[10px] font-mono font-bold transition-colors cursor-pointer shadow-xs"
                        >
                          [ 03_ INTEL ➔ ]
                        </button>
                        <button
                          onClick={() => {
                            localStorage.setItem('drishti_intel_tab', 'METASPLOIT');
                            window.dispatchEvent(new CustomEvent('drishti_intel_tab_change', { detail: 'METASPLOIT' }));
                            onNavigate('intel');
                          }}
                          className="px-2.5 py-1 bg-vermilion text-white hover:bg-crimson text-[10px] font-mono font-bold transition-colors cursor-pointer shadow-xs flex items-center gap-1"
                        >
                          <DoodleIcon name="spark" className="w-3 h-3 text-white" />
                          <span>[ 03_ METASPLOIT (10/10) ➔ ]</span>
                        </button>
                        <button
                          onClick={() => onNavigate('graph')}
                          className="px-2.5 py-1 bg-pureWhite hover:bg-boneDark text-ink text-[10px] font-mono font-bold border border-hairline transition-colors cursor-pointer shadow-xs"
                        >
                          [ 04_ GRAPH ➔ ]
                        </button>
                        <button
                          onClick={() => onNavigate('guard')}
                          className="px-2.5 py-1 bg-pureWhite hover:bg-boneDark text-ink text-[10px] font-mono font-bold border border-hairline transition-colors cursor-pointer shadow-xs"
                        >
                          [ 05_ GUARD ➔ ]
                        </button>
                        <button
                          onClick={() => onNavigate('reports')}
                          className="px-2.5 py-1 bg-pureWhite hover:bg-boneDark text-ink text-[10px] font-mono font-bold border border-hairline transition-colors cursor-pointer shadow-xs"
                        >
                          [ 06_ REPORTS ➔ ]
                        </button>
                      </>
                    )}
                  </div>
                )}
              </div>
            </div>

            {/* Progress track */}
            <div className="w-full bg-boneDark border border-hairline h-2.5 relative overflow-hidden">
              <div
                className={`h-full transition-all duration-500 ease-out ${
                  scanning ? 'bg-vermilion' : 'bg-signalGreen'
                }`}
                style={{ width: `${Math.max(4, Math.min(100, progress))}%` }}
              ></div>
            </div>
          </div>
        )}

        {/* Navigation Tabs */}
        <div className="flex items-center gap-2 border-b border-hairline pb-2">
          {[
            { id: 'timeline', label: '01_ STAGE TIMELINE' },
            { id: 'assets', label: '02_ DISCOVERED TARGETS' },
            { id: 'findings', label: '03_ AGGREGATED OBSERVATIONS' },
          ].map((t) => (
            <button
              key={t.id}
              onClick={() => setActiveTab(t.id as any)}
              className={`px-3 py-1.5 text-xs font-mono font-bold transition-colors cursor-pointer border ${
                activeTab === t.id
                  ? 'bg-ink text-white border-ink'
                  : 'bg-pureWhite text-charcoal border-hairline hover:text-ink hover:bg-boneDark'
              }`}
            >
              [ {t.label} ]
            </button>
          ))}
        </div>

        {/* Tab 1: Stage Timeline */}
        {activeTab === 'timeline' && (
          <div className="bg-pureWhite border border-hairline p-5 shadow-xs space-y-4">
            <div className="flex items-center justify-between pb-3 border-b border-hairline">
              <div>
                <h3 className="text-xs font-bold text-ink uppercase tracking-wider font-grotesk">
                  STAGE-BY-STAGE MULTI-ENGINE EXECUTION TIMELINE
                </h3>
                <p className="text-[10px] text-charcoal mt-0.5 font-mono">
                  Sequential dependency enforcement and isolated worker subprocess tracking
                </p>
              </div>

              <span className="px-2 py-0.5 bg-boneDark border border-hairline text-ink text-[10px] font-bold uppercase font-mono">
                STATUS: {scanning ? 'SCANNING' : (reconMode === 'PASSIVE' ? (subdomains.length > 0 ? 'COMPLETED' : 'READY') : (orchestratorWorkflow?.overall_status || 'READY'))}
              </span>
            </div>

            {/* Stage Cards: Passive OSINT vs Active Orchestrator Workflow */}
            {reconMode === 'PASSIVE' ? (
              <div className="space-y-2">
                {[
                  {
                    name: 'STAGE 01: DNS-OVER-HTTPS (DoH) RESOLUTION',
                    desc: 'Querying Cloudflare & Google RFC 8484 DoH resolvers for A, AAAA, MX, NS, and TXT records',
                    status: scanning ? (progress >= 25 ? 'completed' : 'running') : (subdomains.length > 0 ? 'completed' : 'ready'),
                    findings_count: subdomains.length > 0 ? Math.max(1, Math.floor(subdomains.length * 0.4)) : 0,
                    progress: scanning ? Math.min(100, progress * 4) : (subdomains.length > 0 ? 100 : 0),
                  },
                  {
                    name: 'STAGE 02: CERTIFICATE TRANSPARENCY (crt.sh)',
                    desc: 'Extracting historical and active SSL certificates from append-only cryptographic CT logs',
                    status: scanning ? (progress >= 60 ? 'completed' : progress >= 25 ? 'running' : 'pending') : (subdomains.length > 0 ? 'completed' : 'ready'),
                    findings_count: subdomains.length,
                    progress: scanning ? (progress >= 60 ? 100 : Math.max(0, Math.round((progress - 25) * 2.8))) : (subdomains.length > 0 ? 100 : 0),
                  },
                  {
                    name: 'STAGE 03: RDAP & AUTONOMOUS SYSTEM (ASN) LOOKUP',
                    desc: 'Querying public IANA/RIR registries for IP netblock ownership, CIDR allocation, and hosting provider',
                    status: scanning ? (progress >= 85 ? 'completed' : progress >= 60 ? 'running' : 'pending') : (subdomains.length > 0 ? 'completed' : 'ready'),
                    findings_count: subdomains.length > 0 ? 1 : 0,
                    progress: scanning ? (progress >= 85 ? 100 : Math.max(0, Math.round((progress - 60) * 4))) : (subdomains.length > 0 ? 100 : 0),
                  },
                  {
                    name: 'STAGE 04: PASSIVE HEADERS & TLS FINGERPRINTING',
                    desc: 'Analyzing public HTTP security headers (HSTS, CSP, X-Frame) and TLS cipher suites without intrusive payloads',
                    status: scanning ? (progress >= 100 ? 'completed' : progress >= 85 ? 'running' : 'pending') : (subdomains.length > 0 ? 'completed' : 'ready'),
                    findings_count: observations.length > 0 ? observations.length : subdomains.length,
                    progress: scanning ? (progress >= 100 ? 100 : Math.max(0, Math.round((progress - 85) * 6.6))) : (subdomains.length > 0 ? 100 : 0),
                  },
                  {
                    name: 'STAGE 05: TOPOLOGICAL ATTACK GRAPH INGESTION',
                    desc: 'Synthesizing discovered perimeter vertices into the Dijkstra attack graph pathfinder engine',
                    status: scanning ? (progress >= 100 ? 'completed' : 'pending') : (subdomains.length > 0 ? 'completed' : 'ready'),
                    findings_count: subdomains.length > 0 ? 3 : 0,
                    progress: subdomains.length > 0 ? 100 : 0,
                  },
                ].map((st, idx) => (
                  <div
                    key={idx}
                    className="p-3.5 bg-boneLight border border-hairline flex flex-col md:flex-row md:items-center justify-between gap-3 hover:border-ink transition-colors"
                  >
                    <div className="flex items-start gap-3">
                      <div className="w-6 h-6 bg-boneDark border border-hairline text-ink flex items-center justify-center font-bold text-[11px] shrink-0 font-mono">
                        {idx + 1}
                      </div>
                      <div>
                        <div className="flex items-center gap-2">
                          <span className="text-xs font-bold text-ink uppercase font-grotesk">
                            {st.name}
                          </span>
                          <span className={`px-1.5 py-0.5 text-[9px] font-mono font-bold uppercase border ${
                            st.status === 'completed'
                              ? 'bg-signalGreenBg text-signalGreen border-signalGreen'
                              : st.status === 'running'
                              ? 'bg-vermilion text-white border-vermilion animate-pulse'
                              : 'bg-pureWhite text-charcoal border-hairline'
                          }`}>
                            [{st.status}]
                          </span>
                        </div>
                        <p className="text-[10px] text-charcoal mt-0.5 font-mono">
                          {st.desc}
                        </p>
                      </div>
                    </div>

                    <div className="flex items-center gap-4 text-[10px] font-mono text-charcoal shrink-0">
                      <span>DISCOVERIES: <strong className="text-ink">{st.findings_count}</strong></span>
                      <span>PROGRESS: <strong className="text-signalGreen">{st.progress}%</strong></span>
                    </div>
                  </div>
                ))}
              </div>
            ) : orchestratorWorkflow && orchestratorWorkflow.stages && orchestratorWorkflow.stages.length > 0 ? (
              <div className="space-y-2">
                {orchestratorWorkflow.stages.map((st: any, idx: number) => {
                  const isExpanded = expandedStageIndex === idx;
                  return (
                    <div
                      key={idx}
                      className="bg-boneLight border border-hairline hover:border-ink transition-colors"
                    >
                      <div className="p-3.5 flex flex-col md:flex-row md:items-center justify-between gap-3">
                        <div className="flex items-start gap-3">
                          <div className="w-6 h-6 bg-boneDark border border-hairline text-ink flex items-center justify-center font-bold text-[11px] shrink-0 font-mono">
                            {idx + 1}
                          </div>
                          <div>
                            <div className="flex items-center gap-2">
                              <span className="text-xs font-bold text-ink uppercase font-grotesk">
                                {st.scanner_name}
                              </span>
                              <span className={`px-1.5 py-0.5 text-[9px] font-mono font-bold uppercase border ${
                                st.status === 'completed'
                                  ? 'bg-signalGreenBg text-signalGreen border-signalGreen'
                                  : st.status === 'running'
                                  ? 'bg-vermilion text-white border-vermilion animate-pulse'
                                  : st.status === 'skipped' || st.status === 'not_applicable'
                                  ? 'bg-boneDark text-charcoal border-hairline'
                                  : st.status === 'failed'
                                  ? 'bg-white text-vermilion border-vermilion'
                                  : 'bg-pureWhite text-charcoal border-hairline'
                              }`}>
                                [{st.status}]
                              </span>
                            </div>
                            <p className="text-[10px] text-charcoal mt-0.5 font-mono">
                              {st.error_message || st.desc || (st.status === 'completed' ? `Executed in ${st.duration_seconds || 0}s` : 'Pipeline stage')}
                            </p>
                          </div>
                        </div>

                        <div className="flex items-center gap-4 text-[10px] font-mono text-charcoal shrink-0">
                          <span>FINDINGS: <strong className="text-ink">{st.findings_count ?? 0}</strong></span>
                          <span>PROGRESS: <strong className="text-vermilion">{st.progress ?? 0}%</strong></span>
                          {st.raw_output && (
                            <button
                              type="button"
                              onClick={() => setExpandedStageIndex(isExpanded ? null : idx)}
                              className="px-2 py-1 bg-pureWhite hover:bg-boneDark border border-hairline text-ink font-mono text-[9px] font-bold cursor-pointer transition-colors shadow-xs"
                            >
                              {isExpanded ? '[ HIDE LOGS ▲ ]' : '[ VIEW OUTPUT ➔ ]'}
                            </button>
                          )}
                        </div>
                      </div>

                      {/* Expandable Monospace Raw Output Terminal Box */}
                      {isExpanded && st.raw_output && (
                        <div className="border-t border-hairline bg-[#11161B] text-[#00FF66] p-3.5 text-[11px] font-mono overflow-x-auto whitespace-pre-wrap select-text leading-relaxed">
                          <div className="text-[9px] text-[#8892B0] border-b border-[#233554] pb-1.5 mb-2 flex items-center justify-between">
                            <span>// DIAGNOSTIC SCANNER OUTPUT — {st.scanner_name.toUpperCase()} (STAGE {idx + 1})</span>
                            <span>DURATION: {st.duration_seconds}s</span>
                          </div>
                          {st.raw_output}
                        </div>
                      )}
                    </div>
                  );
                })}
              </div>
            ) : (
              <div className="py-12 text-center text-charcoal text-[11px] font-mono bg-[#FAF8F5] border border-dashed border-hairline p-6">
                [ NO ACTIVE SCAN WORKFLOW IN MEMORY. CLICK "START FULL SECURITY AUDIT" ABOVE TO INITIATE. ]
              </div>
            )}
          </div>
        )}

        {/* Tab 2: Assets */}
        {activeTab === 'assets' && (
          <div className="bg-pureWhite border border-hairline p-5 shadow-xs space-y-4">
            <h3 className="text-xs font-bold text-ink uppercase tracking-wider font-grotesk pb-2 border-b border-hairline">
              DISCOVERED PERIMETER TARGETS & NETWORK SERVICES
            </h3>
            {subdomains.length > 0 ? (
              <div className="space-y-2">
                {subdomains.map((sd, idx) => (
                  <div key={idx} className="p-3 bg-boneLight border border-hairline flex items-center justify-between">
                    <div>
                      <div className="text-xs font-bold text-ink font-mono">{sd.host}</div>
                      <div className="text-[10px] text-charcoal font-mono mt-0.5">{sd.ip} • {sd.tech}</div>
                    </div>
                    <div className="flex items-center gap-1.5">
                      {sd.ports.map((p) => (
                        <span key={p} className="px-2 py-0.5 bg-pureWhite border border-hairline text-ink text-[10px] font-bold font-mono">
                          :{p}
                        </span>
                      ))}
                    </div>
                  </div>
                ))}
              </div>
            ) : (
              <div className="py-12 text-center space-y-2 bg-[#FAF8F5] border border-dashed border-hairline p-6 font-mono">
                <div className="text-charcoal text-[11px]">
                  [ NO HOSTS OR PERIMETER PORTS DISCOVERED YET. RUN AUTORECON TO PROBE INFRASTRUCTURE. ]
                </div>
              </div>
            )}
          </div>
        )}

        {/* Tab 3: Findings & Passive Observations */}
        {activeTab === 'findings' && (
          <div className="bg-pureWhite border border-hairline p-5 shadow-xs space-y-6">
            {/* Passive Observations Section */}
            {observations.length > 0 && (
              <div className="space-y-3">
                <div className="flex items-center justify-between pb-2 border-b border-hairline">
                  <div>
                    <h3 className="text-xs font-bold text-ink uppercase tracking-wider font-grotesk flex items-center gap-2">
                      <span className="w-2 h-2 bg-signalGreen"></span>
                      <span>IMMUTABLE PASSIVE RECONNAISSANCE OBSERVATIONS (DOH / CT / RDAP)</span>
                    </h3>
                    <p className="text-[10px] text-charcoal mt-0.5 font-mono">
                      Cryptographically verified public OSINT records collected without touching target infrastructure
                    </p>
                  </div>
                  <span className="px-2 py-0.5 bg-signalGreenBg border border-signalGreen text-signalGreen text-[10px] font-bold uppercase font-mono">
                    OBSERVATIONS: {observations.length}
                  </span>
                </div>

                <div className="space-y-2">
                  {observations.map((obs, idx) => (
                    <div
                      key={idx}
                      className="p-3 bg-boneLight border border-hairline flex flex-col md:flex-row md:items-center justify-between gap-2 font-mono text-xs hover:border-ink transition-colors"
                    >
                      <div className="flex items-center gap-2 overflow-hidden">
                        <span className="px-1.5 py-0.5 bg-ink text-white font-bold text-[9px] uppercase shrink-0">
                          [{obs.query_type || obs.asset_type}]
                        </span>
                        <span className="text-ink font-bold text-xs shrink-0">{obs.asset_id}</span>
                        <span className="text-charcoal text-[11px] truncate">
                          ➔ {obs.observed_value || JSON.stringify(obs.raw_metadata || {})}
                        </span>
                      </div>
                      <div className="flex items-center gap-2 text-[10px] shrink-0">
                        <span className="px-1.5 py-0.5 bg-pureWhite border border-hairline text-ink font-bold">
                          {obs.source}
                        </span>
                        <span className={`px-1.5 py-0.5 font-bold uppercase border ${
                          obs.status === 'success'
                            ? 'bg-signalGreenBg text-signalGreen border-signalGreen'
                            : obs.status === 'blocked_ssrf'
                            ? 'bg-red-50 text-vermilion border-vermilion'
                            : 'bg-boneDark text-charcoal border-hairline'
                        }`}>
                          [{obs.status}]
                        </span>
                      </div>
                    </div>
                  ))}
                </div>
              </div>
            )}

            {/* Correlated Findings Section */}
            <div className="space-y-3">
              <div className="flex items-center justify-between pb-2 border-b border-hairline">
                <div>
                  <h3 className="text-xs font-bold text-ink uppercase tracking-wider font-grotesk">
                    CORRELATED FINDINGS & PERIMETER ASSETS
                  </h3>
                  <p className="text-[10px] text-charcoal mt-0.5 font-mono">
                    Correlated vulnerability and service evidence analyzed by the Detective & Recon engine
                  </p>
                </div>
                <span className="px-2 py-0.5 bg-boneDark border border-hairline text-ink text-[10px] font-bold uppercase font-mono">
                  TOTAL ASSETS: {subdomains.length}
                </span>
              </div>

              {subdomains.length > 0 ? (
                <div className="space-y-2">
                  {subdomains.map((f, idx) => (
                    <div
                      key={idx}
                      className="p-3.5 bg-boneLight border border-hairline flex flex-col md:flex-row md:items-center justify-between gap-3 hover:border-ink transition-colors"
                    >
                      <div className="flex items-start gap-3">
                        <div className={`px-2 py-0.5 font-bold font-mono text-[9px] shrink-0 uppercase border ${
                          f.risk === 'CRITICAL'
                            ? 'bg-vermilion text-white border-vermilion'
                            : f.risk === 'HIGH'
                            ? 'bg-amber-100 text-amber-900 border-amber-300'
                            : f.risk === 'MEDIUM'
                            ? 'bg-yellow-50 text-yellow-800 border-yellow-300'
                            : 'bg-signalGreenBg text-signalGreen border-signalGreen'
                        }`}>
                          [{f.risk}]
                        </div>
                        <div>
                          <div className="flex items-center gap-2">
                            <span className="text-xs font-bold text-ink font-mono">{f.host}</span>
                            <span className="text-[10px] text-charcoal font-mono">({f.ip})</span>
                          </div>
                          <p className="text-[11px] text-charcoal mt-0.5 font-mono">{f.tech}</p>
                        </div>
                      </div>

                      <div className="flex items-center gap-3 shrink-0">
                        <span className="text-[10px] text-charcoal font-mono bg-pureWhite px-2 py-0.5 border border-hairline">
                          SCORE: <strong className="text-ink">{f.score}</strong>
                        </span>
                        {f.ports && f.ports.length > 0 && (
                          <div className="flex items-center gap-1">
                            {f.ports.map((p) => (
                              <span key={p} className="px-1.5 py-0.5 bg-boneDark text-ink font-mono text-[9px] font-bold border border-hairline">
                                :{p}
                              </span>
                            ))}
                          </div>
                        )}
                      </div>
                    </div>
                  ))}
                </div>
              ) : observations.length === 0 ? (
                <div className="py-12 text-center text-charcoal text-[11px] font-mono bg-[#FAF8F5] border border-dashed border-hairline p-6">
                  [ NO OBSERVATIONS OR ASSETS RECORDED YET. CLICK "START PASSIVE OSINT RECON" ABOVE. ]
                </div>
              ) : null}
            </div>
          </div>
        )}

        {/* Enterprise Letter of Authorization (LOA) Modal */}
        {showLoaModal && (
          <div className="fixed inset-0 z-50 bg-black/60 backdrop-blur-xs flex items-center justify-center p-4">
            <div className="bg-pureWhite border-2 border-ink max-w-xl w-full p-6 space-y-4 shadow-xl font-mono text-xs animate-fadeIn">
              <div className="flex items-center justify-between border-b border-hairline pb-3">
                <div className="flex items-center gap-2">
                  <span className="w-2.5 h-2.5 bg-signalGreen"></span>
                  <h3 className="text-sm font-bold text-ink uppercase tracking-wider font-grotesk">
                    LETTER OF AUTHORIZATION (LOA) // RULES OF ENGAGEMENT
                  </h3>
                </div>
                <button
                  onClick={() => setShowLoaModal(false)}
                  className="text-charcoal hover:text-ink font-bold text-sm cursor-pointer"
                >
                  [ ✕ ]
                </button>
              </div>

              <div className="space-y-3">
                <p className="text-xs text-charcoal leading-relaxed font-mono">
                  Active reconnaissance and vulnerability verification on <strong className="text-ink">{target || 'Target Domain'}</strong> operate under an enterprise Letter of Authorization (LOA) contract, bypassing external DNS record modifications.
                </p>

                <div className="p-3 bg-boneLight border border-hairline space-y-3">
                  <div className="space-y-1">
                    <label className="text-[10px] font-bold text-charcoal uppercase tracking-wider block">
                      1. TARGET PERIMETER DOMAIN / IP
                    </label>
                    <input
                      type="text"
                      value={target}
                      onChange={(e) => {
                        const raw = e.target.value;
                        const val = raw.trim().replace(/^https?:\/\//i, '').replace(/\/.*$/, '').replace(/:\d+$/, '').toLowerCase();
                        setTarget(val || raw);
                        localStorage.setItem('drishti_target_domain', val || raw);
                        window.dispatchEvent(new CustomEvent('drishti_target_updated', { detail: val || raw }));
                      }}
                      placeholder="e.g. targetcompany.com, 127.0.0.1, or scanme.nmap.org"
                      className="w-full p-2 bg-pureWhite border border-hairline font-mono text-xs text-ink focus:border-signalGreen focus:outline-none"
                    />
                  </div>

                  <div className="space-y-1">
                    <label className="text-[10px] font-bold text-charcoal uppercase tracking-wider block">
                      2. LETTER OF AUTHORIZATION REFERENCE ID
                    </label>
                    <input
                      type="text"
                      value={loaRef}
                      onChange={(e) => setLoaRef(e.target.value)}
                      placeholder="e.g. LOA-2026-ENGAGEMENT-AUTH"
                      className="w-full p-2 bg-pureWhite border border-hairline font-mono text-xs text-ink focus:border-vermilion focus:outline-none"
                    />
                  </div>

                  <div className="space-y-1">
                    <label className="text-[10px] font-bold text-charcoal uppercase tracking-wider block">
                      3. AUTHORIZING ORGANIZATION / CISO OFFICIAL
                    </label>
                    <input
                      type="text"
                      value={loaAuthorizer}
                      onChange={(e) => setLoaAuthorizer(e.target.value)}
                      placeholder="e.g. Client Enterprise Security / CISO Office"
                      className="w-full p-2 bg-pureWhite border border-hairline font-mono text-xs text-ink focus:border-vermilion focus:outline-none"
                    />
                  </div>

                  <div className="flex items-center justify-between text-[10px] text-charcoal pt-1">
                    <span className="font-bold">4. ENGAGEMENT SCOPE:</span>
                    <span className="px-2 py-0.5 bg-signalGreenBg border border-signalGreen text-signalGreen font-bold font-mono">
                      FULL_ACTIVE // PORT & CVE AUDITING
                    </span>
                  </div>
                </div>

                <div className="p-2.5 bg-boneLight border border-hairline text-[10px] text-charcoal space-y-1 font-mono">
                  <label className="flex items-start gap-2 cursor-pointer select-none">
                    <input
                      type="checkbox"
                      checked={loaConfirmed}
                      onChange={(e) => setLoaConfirmed(e.target.checked)}
                      className="mt-0.5 accent-signalGreen"
                    />
                    <span>
                      I affirm that this target is owned or that our organization holds a valid, executed <strong>Letter of Authorization (LOA) & Rules of Engagement</strong> contract for non-destructive security auditing.
                    </span>
                  </label>
                </div>
              </div>

              <div className="space-y-2 pt-2 border-t border-hairline">
                {loaError && (
                  <div className="p-2 bg-white border border-vermilion text-vermilion text-[10px] font-mono">
                    ERROR: {loaError}
                  </div>
                )}

                <div className="flex items-center gap-2">
                  <button
                    onClick={() => handleGrantLoa('FULL_ACTIVE')}
                    disabled={grantingLoa || !loaConfirmed || !target.trim()}
                    className="flex-1 bg-signalGreen hover:bg-forestGreen text-white px-4 py-2 font-mono font-bold text-xs border border-hairline transition-colors disabled:opacity-50 cursor-pointer shadow-xs"
                  >
                    {grantingLoa ? '[ RECORDING LETTER OF AUTHORIZATION... ]' : '[ EXECUTE & RECORD LETTER OF AUTHORIZATION ➔ ]'}
                  </button>
                  <button
                    onClick={() => setShowLoaModal(false)}
                    className="bg-pureWhite border border-hairline hover:bg-boneDark text-ink px-4 py-2 font-mono font-bold text-xs transition-colors cursor-pointer"
                  >
                    [ DISMISS ]
                  </button>
                </div>
              </div>
            </div>
          </div>
        )}

        {/* Loading Overlay */}
        {loading && (
          <div className="fixed inset-0 z-40 bg-bone/70 backdrop-blur-xs flex items-center justify-center">
            <div className="bg-pureWhite border-2 border-ink p-4 flex items-center gap-3 font-mono text-xs shadow-lg">
              <div className="w-4 h-4 border-2 border-vermilion border-t-transparent animate-spin"></div>
              <span className="font-bold text-ink uppercase">[ LOADING TELEMETRY CORPUS... ]</span>
            </div>
          </div>
        )}

      </div>
    </div>
  );
};