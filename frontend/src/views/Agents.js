import '@xyflow/react/dist/style.css';
import { Background, Handle, MarkerType, Position, ReactFlow } from '@xyflow/react';
import { useMemo, useState } from 'react';
import { clock, Empty, Facts, Loading, Mono, PageHead, Panel, Problem, Resource, Status, Tabs } from '../components/ui.js';
import { useLive } from '../lib/live.js';

// Every message passes through the orchestrator, so it sits in the middle.
const PLACES = {
  TWIN_GENERATOR: [0, 0, 'Generator'],
  DETECTIVE: [250, 0, 'Detective'],
  THREAT_INTELLIGENCE: [500, 0, 'Threat Intelligence'],
  AUDITOR: [750, 0, 'Auditor'],
  ORCHESTRATOR: [375, 150, 'Orchestrator'],
  EVOLUTION: [125, 300, 'Evolution'],
  VERIFICATION: [375, 300, 'Verification'],
  REMEDIATION: [625, 300, 'Remediation'],
};
const DOT = { WORKING: 'bg-honey', READY: 'bg-good', FAILED: 'bg-bad' };

function AgentNode({ data }) {
  return (
    <div className={`w-48 rounded-md border bg-panel px-3 py-2 text-left ${data.chosen ? 'border-honey' : 'border-line'}`}>
      <Handle type="target" position={data.top ? Position.Bottom : Position.Top} id="in" className="opacity-0" />
      <p className="flex items-center gap-2 font-medium">
        <span className={`hex h-3 w-[0.65rem] ${DOT[data.status]}`} aria-hidden />
        {data.label}
      </p>
      <p className="text-xs text-dim">
        {data.status === 'WORKING' ? 'Working' : data.status === 'FAILED' ? 'Last run failed' : 'Ready'}, {data.runs} {data.runs === 1 ? 'run' : 'runs'}
      </p>
      <Handle type="source" position={data.top ? Position.Bottom : Position.Top} id="out" className="opacity-0" />
      {data.centre && <Handle type="source" position={Position.Bottom} id="down" className="opacity-0" />}
    </div>
  );
}
const TYPES = { agent: AgentNode };

function Map({ agents, chosen, onChoose }) {
  const { nodes, edges } = useMemo(() => {
    const made = agents.map((a) => {
      const [x, y, label] = PLACES[a.id];
      return { id: a.id, type: 'agent', position: { x, y }, data: { label, status: a.status, runs: a.executions, chosen: a.id === chosen, top: y === 0, centre: a.id === 'ORCHESTRATOR' } };
    });
    const links = agents
      .filter((a) => a.id !== 'ORCHESTRATOR')
      .map((a) => ({
        id: a.id,
        source: 'ORCHESTRATOR',
        sourceHandle: PLACES[a.id][1] === 0 ? 'out' : 'down',
        target: a.id,
        targetHandle: 'in',
        animated: a.status === 'WORKING',
        markerStart: { type: MarkerType.ArrowClosed, color: '#5b6b86' },
        markerEnd: { type: MarkerType.ArrowClosed, color: '#5b6b86' },
        style: { stroke: a.status === 'WORKING' ? '#f5b301' : '#5b6b86' },
      }));
    return { nodes: made, edges: links };
  }, [agents, chosen]);
  return (
    <div className="h-[25rem]">
      <ReactFlow
        nodes={nodes}
        edges={edges}
        nodeTypes={TYPES}
        onNodeClick={(_, node) => onChoose(node.id)}
        nodesDraggable={false}
        nodesConnectable={false}
        zoomOnScroll={false}
        preventScrolling={false}
        panOnDrag={false}
        fitView
        colorMode="dark"
        style={{ background: 'transparent' }}
        proOptions={{ hideAttribution: false }}
      >
        <Background bgColor="transparent" color="#26334a" gap={24} />
      </ReactFlow>
    </div>
  );
}

function History({ id }) {
  const runs = useLive(`/agents/${id}/executions?limit=30`);
  return (
    <Resource of={runs} empty="This agent has not run yet.">
      {(rows) => (
        <div className="max-h-[30rem] overflow-auto">
          <table className="data">
            <thead>
              <tr>
                <th>Started</th>
                <th>Task</th>
                <th>Received</th>
                <th>Result</th>
                <th>Took</th>
                <th>Reasoning</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((r) => (
                <tr key={r.id}>
                  <td className="tabular-nums">{clock(r.created_at)}</td>
                  <td>{r.task}</td>
                  <td className="text-dim">{r.input_summary}</td>
                  <td>{r.error ? <span className="text-bad">{r.error}</span> : r.status === 'RUNNING' ? <Status value="RUNNING" /> : r.output_summary}</td>
                  <td className="whitespace-nowrap tabular-nums">{r.duration_ms === null ? '' : r.duration_ms < 1000 ? `${r.duration_ms} ms` : `${(r.duration_ms / 1000).toFixed(1)} s`}</td>
                  <td>{r.reasoning === 'rules' ? 'Built-in rules' : 'Language model and rules'}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </Resource>
  );
}

function Logs({ id }) {
  const logs = useLive(`/agents/${id}/logs`);
  return (
    <Resource of={logs} empty="Nothing has been logged yet.">
      {(rows) => (
        <ul className="max-h-[30rem] overflow-y-auto px-5 py-3 font-mono text-[0.8125rem]">
          {rows.map((l) => (
            <li key={l.id} className={`grid grid-cols-[4.5rem_minmax(0,1fr)] gap-3 py-0.5 ${l.level === 'ERROR' ? 'text-bad' : l.level === 'WARNING' ? 'text-honey' : ''}`}>
              <span className="text-dim">{clock(l.created_at)}</span>
              <span className="break-words">{l.message}</span>
            </li>
          ))}
        </ul>
      )}
    </Resource>
  );
}

export default function Agents() {
  const { data: agents, error } = useLive('/dashboard/agents');
  const [chosen, setChosen] = useState('TWIN_GENERATOR');
  if (error) return <Problem>{error}</Problem>;
  if (!agents) return <Loading lines={5} />;
  const agent = agents.find((a) => a.id === chosen);
  return (
    <>
      <PageHead title="AI agents">Eight agents with one job each. They never talk to each other directly: the orchestrator passes every message and records every run.</PageHead>
      <Panel title="How they work together" aside={<span className="text-dim">Choose an agent to see its work</span>} flush>
        <Map agents={agents} chosen={chosen} onChoose={setChosen} />
      </Panel>
      <div className="flex flex-wrap gap-2" role="group" aria-label="Agent">
        {agents.map((a) => (
          <button key={a.id} type="button" aria-pressed={a.id === chosen} onClick={() => setChosen(a.id)} className={`rounded-md border px-3 py-1.5 text-sm font-medium ${a.id === chosen ? 'border-honey bg-raised' : 'border-line text-dim hover:text-ink'}`}>
            {a.name}
          </button>
        ))}
      </div>
      <Panel title={agent.name} aside={<Status value={agent.status} />} flush>
        <Tabs tabs={['Run history', 'Log', 'Role and limits']}>
          {(tab) => (
            <>
              {tab === 'Run history' && <History id={chosen} />}
              {tab === 'Log' && <Logs id={chosen} />}
              {tab === 'Role and limits' && (
                <div className="p-5">
                  <Facts
                    items={[
                      ['Role', agent.role],
                      ['Receives', agent.receives],
                      ['Returns', agent.returns],
                      ['Instructions', agent.instructions],
                      ['Allowed tools', agent.tools.length ? <Mono key="t">{agent.tools.join(', ')}</Mono> : 'None. It only reasons about what it is given.'],
                      ['Runs', `${agent.executions}, of which ${agent.failures} failed`],
                    ]}
                  />
                  {!agent.tools.length && <Empty>Tools are checked on every call, and a refused call is recorded.</Empty>}
                </div>
              )}
            </>
          )}
        </Tabs>
      </Panel>
    </>
  );
}
