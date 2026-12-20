import { motion, useReducedMotion } from 'motion/react';
import { useState } from 'react';
import { clock, words } from './ui.js';

// The fifteen phases of a run, as eight steps a person can follow.
const PHASES = [
  ['Read', ['SOURCE_RECEIVED', 'SOURCE_ANALYSIS_STARTED', 'APPLICATION_BLUEPRINT_CREATED']],
  ['Build decoy', ['TWIN_GENERATION_STARTED', 'TWIN_GENERATED', 'TWIN_VALIDATION_STARTED', 'TWIN_VALIDATION_PASSED']],
  ['Go live', ['HONEYPOT_ACTIVE']],
  ['Detect', ['SUSPICIOUS_EVENT_RECEIVED', 'DETECTIVE_ANALYSIS_STARTED', 'HYPOTHESIS_CREATED', 'THREAT_INTELLIGENCE_RETRIEVED']],
  ['Audit', ['AUDIT_STARTED', 'VULNERABILITY_CONFIRMED', 'VULNERABILITY_NOT_CONFIRMED', 'AUDIT_INCONCLUSIVE']],
  ['Patch', ['REMEDIATION_STARTED', 'PATCH_CREATED']],
  ['Verify', ['VERIFICATION_STARTED', 'VERIFICATION_PASSED', 'VERIFICATION_FAILED', 'HUMAN_INTERVENTION_REQUIRED']],
  ['Propose', ['PULL_REQUEST_CREATED', 'LOCAL_PATCH_SAVED', 'AWAITING_HUMAN_APPROVAL', 'PATCH_APPROVED', 'PATCH_REJECTED', 'EVOLUTION_ANALYSIS_STARTED', 'EVOLUTION_RECOMMENDATION_CREATED']],
];
const STOPPED = { VULNERABILITY_NOT_CONFIRMED: 'safe', AUDIT_INCONCLUSIVE: 'stopped', HUMAN_INTERVENTION_REQUIRED: 'stopped' };

/** Where a workflow is, as a row of cells. Filled means done and outlined means still to come. */
export function Phases({ workflow }) {
  const still = useReducedMotion();
  const states = workflow?.timeline?.map((t) => t.state) ?? [];
  // An investigation on a decoy that was already live starts at "Go live"; the first two steps happened in an earlier run.
  const earlier = states[0] === 'HONEYPOT_ACTIVE';
  const reached = PHASES.map(([, list], i) => (earlier && i < 2) || list.some((s) => states.includes(s)));
  const last = reached.lastIndexOf(true);
  const failed = workflow?.state === 'FAILED';
  const live = workflow?.status === 'RUNNING';
  return (
    <ol className="grid grid-cols-4 gap-x-2 gap-y-5 md:grid-cols-8">
      {PHASES.map(([name], i) => {
        const here = i === last;
        const bad = here && (failed || STOPPED[workflow?.state] === 'stopped');
        const fill = bad ? 'bg-bad' : reached[i] ? 'bg-honey' : 'bg-line';
        const note = !reached[i] ? 'To do' : earlier && i < 2 ? 'Earlier run' : bad ? 'Stopped' : here && live ? 'Working' : here && STOPPED[workflow?.state] === 'safe' ? 'Not vulnerable' : 'Done';
        return (
          <li key={name} className="grid justify-items-center gap-1.5 text-center" aria-current={here ? 'step' : undefined}>
            <motion.span
              className={`hex grid h-12 w-[2.6rem] place-items-center ${fill}`}
              animate={here && live && !still ? { opacity: [1, 0.55, 1] } : { opacity: 1 }}
              transition={{ duration: 1.4, repeat: here && live && !still ? Infinity : 0 }}
              aria-hidden
            >
              <span className={`hex grid h-[2.65rem] w-[2.3rem] place-items-center text-sm font-bold ${reached[i] && !bad ? 'bg-honey text-ground' : 'bg-panel text-ink'}`}>{i + 1}</span>
            </motion.span>
            <span className={`text-sm font-medium ${reached[i] ? '' : 'text-dim'}`}>{name}</span>
            <span className={`text-xs ${bad ? 'text-bad' : 'text-dim'}`}>{note}</span>
          </li>
        );
      })}
    </ol>
  );
}

export const AGENT_NAMES = {
  TWIN_GENERATOR: 'Digital Twin Generator',
  DETECTIVE: 'Detective',
  THREAT_INTELLIGENCE: 'Threat Intelligence',
  AUDITOR: 'Auditor',
  REMEDIATION: 'Remediation',
  VERIFICATION: 'Verification',
  EVOLUTION: 'Evolution',
  ORCHESTRATOR: 'Orchestrator',
};

/** Every recorded transition, newest last, each with its evidence. */
export default function Timeline({ steps }) {
  const still = useReducedMotion();
  const [open, setOpen] = useState(null);
  return (
    <ol className="px-5 py-3">
      {steps.map((step) => {
        const bad = /FAILED|CONFIRMED$|INCONCLUSIVE|REQUIRED|REJECTED/.test(step.state) && step.state !== 'VULNERABILITY_NOT_CONFIRMED';
        const expanded = open === step.id;
        return (
          <motion.li key={step.id} initial={still ? false : { opacity: 0, y: 6 }} animate={{ opacity: 1, y: 0 }} className="relative grid grid-cols-[1.25rem_minmax(0,1fr)] gap-x-3 pb-4 last:pb-1">
            <span className="absolute top-4 bottom-[-0.35rem] left-[0.56rem] w-px bg-line" aria-hidden />
            <span className={`hex relative mt-1 h-5 w-[1.1rem] ${bad ? 'bg-bad' : 'bg-honey'}`} aria-hidden />
            <div className="min-w-0">
              <p className="flex flex-wrap items-baseline gap-x-3">
                <span className="font-medium">{words(step.state)}</span>
                <span className="text-[0.8125rem] text-dim">
                  {AGENT_NAMES[step.agent] ?? words(step.agent)}, {clock(step.created_at)}
                </span>
              </p>
              <p className="text-dim">{step.message}</p>
              {step.evidence?.length > 0 && (
                <>
                  <button type="button" className="mt-0.5 text-[0.8125rem] text-dim underline underline-offset-4 hover:text-ink" aria-expanded={expanded} onClick={() => setOpen(expanded ? null : step.id)}>
                    {expanded ? 'Hide details' : `Show details (${step.evidence.length})`}
                  </button>
                  {expanded && (
                    <ul className="mt-2 grid gap-1 rounded-md bg-raised px-4 py-3 text-[0.8125rem]">
                      {step.evidence.map((e, i) => (
                        <li key={i} className="break-words">
                          {e}
                        </li>
                      ))}
                    </ul>
                  )}
                </>
              )}
            </div>
          </motion.li>
        );
      })}
    </ol>
  );
}
